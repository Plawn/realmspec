use realmspec_hir::catalogue::{
    BUILTIN_OIDC_SCOPES, CLIENT_ARCHETYPES, format_keycloak_duration, lookup_authenticator,
    lookup_claim_value_type, lookup_idp_kind, lookup_standard_claim, lookup_var_type,
};
use realmspec_hir::{AttrType, BlockKind, Symbol, SymbolKind};
use realmspec_source::SourceDb;
use realmspec_syntax::token::parse_duration_str;

use crate::ast_query::{
    enclosing_block_kind, enclosing_list_attr, extract_dotted_word, extract_prefix_before_cursor,
    is_attr_key_at, is_inside_string,
};
use crate::protocol::{
    DocumentSymbol, DocumentSymbolParams, Hover, Location, LspSymbolKind, ReferenceParams,
    TextDocumentPositionParams, hover_markdown,
};
use crate::server::LspServer;
use crate::util::{span_to_location, span_to_lsp_range, uri_to_path};

impl LspServer {
    pub(crate) fn handle_definition(
        &self,
        params: &TextDocumentPositionParams,
    ) -> Option<Location> {
        let (fid, offset) = self.resolve_position(&params.text_document.uri, params.position)?;
        let snap = self.snapshot.as_ref()?;
        let sym = snap.program.symbols.symbol_at(fid, offset)?;
        span_to_location(&snap.db, sym.def_span)
    }

    pub(crate) fn handle_references(&self, params: &ReferenceParams) -> Vec<Location> {
        let Some((fid, offset)) = self.resolve_position(
            &params.text_document_position.text_document.uri,
            params.text_document_position.position,
        ) else {
            return Vec::new();
        };
        let Some(snap) = self.snapshot.as_ref() else {
            return Vec::new();
        };
        let Some(sym) = snap.program.symbols.symbol_at(fid, offset) else {
            return Vec::new();
        };

        let mut locs = Vec::new();
        if params.context.include_declaration {
            if let Some(loc) = span_to_location(&snap.db, sym.def_span) {
                locs.push(loc);
            }
        }
        for &rspan in &sym.references {
            if let Some(loc) = span_to_location(&snap.db, rspan) {
                locs.push(loc);
            }
        }
        locs
    }

    pub(crate) fn handle_hover(&self, params: &TextDocumentPositionParams) -> Option<Hover> {
        let (fid, offset) = self.resolve_position(&params.text_document.uri, params.position)?;
        let snap = self.snapshot.as_ref()?;
        let file = snap.db.get(fid)?;

        // 1. Symbol hover (definitions & references)
        if let Some(sym) = snap.program.symbols.symbol_at(fid, offset) {
            let mut md = format!("```realmspec\n({:?}) {}\n```", sym.kind, sym.qualified_name);
            if let Some(doc) = &sym.doc {
                md.push_str(&format!("\n\n{doc}"));
            }
            if let Some((rname, cid)) = sym.client_key() {
                if let Some(client) = snap
                    .program
                    .realms
                    .get(rname)
                    .and_then(|r| r.clients.get(cid))
                {
                    if !client.web_origins.is_empty() {
                        md.push_str(&format!(
                            "\n\n**web_origins**: `{}`",
                            client.web_origins.join("`, `")
                        ));
                    }
                }
            }
            md.push_str(&format!("\n\n*{} reference(s)*", sym.references.len()));
            return Some(hover_markdown(md));
        }

        let word = extract_dotted_word(&file.text, offset);
        if word.is_empty() {
            return None;
        }

        // 2. Attribute key hover FIRST when cursor is on the LHS of `key = ...` / `key += ...`
        //    so attributes named `email`, `roles`, `profile`, etc. don't collide with OIDC scope docs.
        let ast = snap.asts.get(&fid);
        let block = ast.and_then(|a| enclosing_block_kind(a, &file.text, offset));
        if is_attr_key_at(&file.text, offset)
            && let Some(block_kind) = block
            && let Some(spec) = block_kind.lookup_attr(&word)
        {
            return Some(format_attr_hover(block_kind, spec));
        }

        // 3. Token-based hover (authenticators, durations, archetypes, IdP kinds, types, OIDC scopes)
        if let Some(spec) = lookup_authenticator(&word) {
            let mut md = format!(
                "**Authenticator** `{}` → Keycloak `{}`\n\n{}",
                spec.dsl_path, spec.keycloak_id, spec.doc
            );
            if !spec.params.is_empty() {
                md.push_str("\n\n**Parameters:**\n");
                for p in spec.params {
                    md.push_str(&format!(
                        "- `{}` (Keycloak `{}`): {}\n",
                        p.dsl_name, p.keycloak_key, p.doc
                    ));
                }
            }
            return Some(hover_markdown(md));
        }

        if let Some(dur_secs) = parse_duration_str(&word) {
            let formatted = format_keycloak_duration(dur_secs);
            return Some(hover_markdown(format!(
                "Duration `{word}` → Keycloak `\"{formatted}\"` ({dur_secs}s)"
            )));
        }

        let line_prefix = extract_prefix_before_cursor(&file.text, offset);
        if line_prefix.trim_start().starts_with("extern idp ") {
            if let Some(doc) = lookup_idp_kind(&word) {
                return Some(hover_markdown(format!(
                    "**Identity Provider kind** `{word}`\n\n{doc}"
                )));
            }
        }

        if let Some((_, doc)) = CLIENT_ARCHETYPES.iter().find(|(a, _)| *a == word) {
            return Some(hover_markdown(format!(
                "**Client archetype** `{word}`\n\n{doc}"
            )));
        }

        if let Some(doc) = lookup_idp_kind(&word) {
            return Some(hover_markdown(format!(
                "**Identity Provider kind** `{word}`\n\n{doc}"
            )));
        }

        if let Some(doc) = lookup_var_type(&word) {
            return Some(hover_markdown(format!("**Type** `{word}`\n\n{doc}")));
        }

        if let Some(doc) = lookup_claim_value_type(&word) {
            return Some(hover_markdown(format!(
                "**Claim value type** `{word}`\n\n{doc}"
            )));
        }

        if !is_inside_string(&file.text, offset)
            && ast
                .and_then(|a| enclosing_list_attr(a, &file.text, offset))
                .and_then(|attr| block.and_then(|b| b.lookup_attr(&attr.path.as_dotted())))
                .is_some_and(|spec| spec.ty == AttrType::ScopeList)
        {
            if let Some((_, doc)) = BUILTIN_OIDC_SCOPES.iter().find(|(s, _)| *s == word) {
                return Some(hover_markdown(format!(
                    "**Built-in OIDC scope** `{word}`\n\n{doc}"
                )));
            }
        }

        if line_prefix.contains("claim ") {
            if let Some(doc) = lookup_standard_claim(&word) {
                return Some(hover_markdown(format!(
                    "**Standard OIDC claim** `{word}`\n\n{doc}"
                )));
            }
        }

        // 4. Fallback attribute hover (e.g. cursor on attr name before `=` is typed)
        if let Some(block_kind) = block
            && let Some(spec) = block_kind.lookup_attr(&word)
        {
            return Some(format_attr_hover(block_kind, spec));
        }

        None
    }

    pub(crate) fn handle_document_symbols(
        &self,
        params: &DocumentSymbolParams,
    ) -> Vec<DocumentSymbol> {
        let Some(snap) = self.snapshot.as_ref() else {
            return Vec::new();
        };
        let Some(path) = uri_to_path(&params.text_document.uri) else {
            return Vec::new();
        };
        let Some(&fid) = snap.path_to_file.get(&path) else {
            return Vec::new();
        };

        snap.program
            .symbols
            .symbols_in_file(fid)
            .into_iter()
            .map(|s| symbol_to_document_symbol(&snap.db, s))
            .collect()
    }
}

fn format_attr_hover(block: BlockKind, spec: &realmspec_hir::AttrSpec) -> Hover {
    let mut md = format!("**`{block}.{}`**\n\n{}", spec.canonical, spec.doc);
    if !spec.aliases.is_empty() {
        md.push_str(&format!("\n\n*Aliases:* `{}`", spec.aliases.join("`, `")));
    }
    hover_markdown(md)
}

#[allow(deprecated)]
fn symbol_to_document_symbol(db: &SourceDb, sym: &Symbol) -> DocumentSymbol {
    let kind = match sym.kind {
        SymbolKind::Realm => LspSymbolKind::MODULE,
        SymbolKind::Var => LspSymbolKind::VARIABLE,
        SymbolKind::Let => LspSymbolKind::CONSTANT,
        SymbolKind::ExternScope => LspSymbolKind::STRUCT,
        SymbolKind::ExternClaim => LspSymbolKind::FIELD,
        SymbolKind::ExternClaimValue => LspSymbolKind::ENUM_MEMBER,
        SymbolKind::ExternIdp => LspSymbolKind::INTERFACE,
        SymbolKind::RealmTemplate | SymbolKind::ClientTemplate | SymbolKind::FlowTemplate => {
            LspSymbolKind::INTERFACE
        }
        SymbolKind::Client => LspSymbolKind::CLASS,
        SymbolKind::ClientScope | SymbolKind::AuthzScope => LspSymbolKind::STRUCT,
        SymbolKind::AuthzResource => LspSymbolKind::FIELD,
        SymbolKind::AuthzPolicy => LspSymbolKind::INTERFACE,
        SymbolKind::Group => LspSymbolKind::NAMESPACE,
        SymbolKind::RealmRole | SymbolKind::ClientRole => LspSymbolKind::ENUM_MEMBER,
        SymbolKind::Flow => LspSymbolKind::FUNCTION,
        SymbolKind::Idp => LspSymbolKind::FIELD,
    };
    let range = span_to_lsp_range(db, sym.def_span);
    DocumentSymbol {
        name: sym.qualified_name.clone(),
        detail: Some(sym.doc.clone().unwrap_or_default()),
        kind,
        tags: None,
        deprecated: None,
        range,
        selection_range: range,
        children: None,
    }
}
