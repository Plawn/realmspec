//! Context-aware LSP autocompletion engine for RealmSpec.
//!
//! Organized by domain:
//! - [`cursor`]: single-pass lexer-backed cursor context analysis
//! - [`schema_meta`]: typed attribute enum/bool/duration metadata
//! - [`paths`]: dotted reference paths (`var.`, `role.`, `client.`, `group.`, `flow.`, `realm.`, `auth.`, `cond.`, `builtin.`, extern IdP/claim paths)
//! - [`calls`]: parenthesized call & option lists (`cond.user_role(...)`, `map ... (...)`, `var x: map(...)`)
//! - [`statements`]: block headers (`:`, `idp from`), flow steps, `map`, `claim`, & `gate` statements
//! - [`values`]: typed attribute RHS values and targeted string-enum completions
//! - [`blocks`]: block-scoped attributes (filtered & prioritized with snippets) and child block keywords

mod blocks;
mod calls;
mod cursor;
mod paths;
mod schema_meta;
mod statements;
mod values;

use std::collections::BTreeSet;

use realmspec_hir::{Program, Realm};

use crate::protocol::{
    CompletionItem, CompletionItemKind, Documentation, InsertTextFormat, MarkupContent, MarkupKind,
    TextDocumentPositionParams,
};
use crate::server::LspServer;
use cursor::{CursorContext, analyze_cursor};

/// Shared immutable context passed to every completion sub-handler.
pub(crate) struct CompletionEnv<'a> {
    pub(crate) program: &'a Program,
    pub(crate) ctx: &'a CursorContext,
    pub(crate) effective_block: Option<&'a str>,
    pub(crate) target_realms: Vec<&'a Realm>,
}

impl<'a> CompletionEnv<'a> {
    pub(crate) fn current_realm(&self) -> Option<&'a Realm> {
        self.ctx
            .enclosing_realm
            .as_deref()
            .and_then(|name| self.program.realms.get(name))
    }
}

/// Deduplicating, priority-aware builder for LSP `CompletionItem`s.
pub(crate) struct CompletionList {
    items: Vec<CompletionItem>,
    seen: BTreeSet<String>,
    snippets: bool,
}

impl CompletionList {
    pub(crate) fn new(snippets: bool) -> Self {
        Self {
            items: Vec::new(),
            seen: BTreeSet::new(),
            snippets,
        }
    }

    pub(crate) fn simple(
        &mut self,
        label: impl Into<String>,
        kind: CompletionItemKind,
        tier: u8,
        detail: Option<String>,
        doc: Option<String>,
    ) {
        self.add(label, kind, tier, detail, doc, None, false);
    }

    pub(crate) fn snippet(
        &mut self,
        label: impl Into<String>,
        kind: CompletionItemKind,
        tier: u8,
        detail: Option<String>,
        doc: Option<String>,
        snippet: impl Into<String>,
    ) {
        self.add(label, kind, tier, detail, doc, Some(snippet.into()), false);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add(
        &mut self,
        label: impl Into<String>,
        kind: CompletionItemKind,
        tier: u8,
        detail: Option<String>,
        doc: Option<String>,
        snippet: Option<String>,
        preselect: bool,
    ) {
        let label = label.into();
        if !self.seen.insert(label.clone()) {
            return;
        }
        let sort_text = Some(format!("{tier}_{label}"));
        let (insert_text, insert_text_format) = match snippet {
            Some(snip) if self.snippets => (Some(snip), Some(InsertTextFormat::SNIPPET)),
            _ => (None, None),
        };
        self.items.push(CompletionItem {
            label,
            kind: Some(kind),
            detail,
            documentation: doc.map(|value| {
                Documentation::MarkupContent(MarkupContent {
                    kind: MarkupKind::Markdown,
                    value,
                })
            }),
            sort_text,
            insert_text,
            insert_text_format,
            preselect: preselect.then_some(true),
            ..Default::default()
        });
    }

    pub(crate) fn finish(self) -> Vec<CompletionItem> {
        self.items
    }
}

impl LspServer {
    pub(crate) fn handle_completion(
        &self,
        params: &TextDocumentPositionParams,
    ) -> Vec<CompletionItem> {
        let Some((fid, offset)) = self.resolve_position(&params.text_document.uri, params.position)
        else {
            return Vec::new();
        };
        let Some(snap) = self.snapshot.as_ref() else {
            return Vec::new();
        };
        let Some(file) = snap.db.get(fid) else {
            return Vec::new();
        };

        let ctx = analyze_cursor(&file.text, offset);

        if ctx.in_comment || ctx.in_raw_hcl {
            return Vec::new();
        }

        let effective_block = match (
            ctx.block.as_deref(),
            ctx.enclosing_idp_extern_source.as_deref(),
        ) {
            (Some("idp"), Some(ext_name))
                if snap
                    .program
                    .extern_idps
                    .get(ext_name)
                    .is_some_and(|e| e.kind == "saml") =>
            {
                Some("saml_idp")
            }
            (other, _) => other,
        };

        let target_realms: Vec<&Realm> = match ctx
            .enclosing_realm
            .as_deref()
            .and_then(|name| snap.program.realms.get(name))
        {
            Some(r) => vec![r],
            None => snap.program.realms.values().collect(),
        };

        let env = CompletionEnv {
            program: &snap.program,
            ctx: &ctx,
            effective_block,
            target_realms,
        };
        let mut out = CompletionList::new(self.snippet_support);

        if ctx.in_string {
            values::complete_inside_string(&env, &mut out);
            return out.finish();
        }

        if let Some(qual) = ctx.dotted_qualifier.as_deref()
            && paths::complete_dotted_path(&env, qual, &mut out)
        {
            return out.finish();
        }

        if let Some(call) = ctx.paren_call.as_ref()
            && calls::complete_paren_call(&env, call, &mut out)
        {
            return out.finish();
        }

        if statements::complete_statement_or_header(&env, &mut out) {
            return out.finish();
        }

        if let Some(rhs) = ctx.assign_rhs.as_ref() {
            values::complete_assign_rhs(&env, rhs, &mut out);
            return out.finish();
        }

        blocks::complete_block_body(&env, &mut out);
        out.finish()
    }
}
