use realmspec_hir::catalogue::{
    CLIENT_ARCHETYPES, lookup_authenticator, lookup_claim_value_type, lookup_idp_kind,
    lookup_var_type,
};
use realmspec_hir::{SymbolKind, lookup_attr_doc};
use realmspec_source::{FileId, Span};
use realmspec_syntax::token::{TokenKind, lex};
use serde_json::{Value, json};

use crate::server::LspServer;
use crate::util::{enclosing_block_kind, extract_doc_path};

pub(crate) const SEMANTIC_TOKEN_TYPES: &[&str] = &[
    "namespace",  // 0: realm, group
    "type",       // 1: template, mixin, flow template
    "class",      // 2: client, client_scope
    "enumMember", // 3: realm role, client role
    "variable",   // 4: var
    "function",   // 5: flow, authenticator
    "property",   // 6: idp, typed attribute
    "number",     // 7: duration literal
    "keyword",    // 8: builtin namespace
];

pub(crate) const SEMANTIC_TOKEN_MODIFIERS: &[&str] = &[
    "declaration",    // bit 0 (1)
    "definition",     // bit 1 (2)
    "readonly",       // bit 2 (4)
    "defaultLibrary", // bit 3 (8)
];

const TOK_NAMESPACE: u32 = 0;
const TOK_TYPE: u32 = 1;
const TOK_CLASS: u32 = 2;
const TOK_ENUM_MEMBER: u32 = 3;
const TOK_VARIABLE: u32 = 4;
const TOK_FUNCTION: u32 = 5;
const TOK_PROPERTY: u32 = 6;
const TOK_NUMBER: u32 = 7;
const TOK_KEYWORD: u32 = 8;

const MOD_DECLARATION: u32 = 1 << 0;
const MOD_DEFINITION: u32 = 1 << 1;
const MOD_READONLY: u32 = 1 << 2;
const MOD_DEFAULT_LIBRARY: u32 = 1 << 3;

#[derive(Debug, Clone, Copy)]
struct RawSemToken {
    line: u32,
    start: u32,
    length: u32,
    token_type: u32,
    modifiers: u32,
    /// Lower priority number wins on overlapping spans (symbols = 0, lexer = 1).
    priority: u8,
}

impl LspServer {
    pub(crate) fn handle_semantic_tokens_full(&self, params: &Value) -> Value {
        let Some(snap) = self.snapshot.as_ref() else {
            return json!({ "data": [] });
        };
        let Some(path) = extract_doc_path(params) else {
            return json!({ "data": [] });
        };
        let Some(&fid) = snap.path_to_file.get(&path) else {
            return json!({ "data": [] });
        };
        let Some(file) = snap.db.get(fid) else {
            return json!({ "data": [] });
        };

        let mut raw: Vec<RawSemToken> = Vec::new();

        // 1. Resolved symbol definitions & references
        for sym in &snap.program.symbols.symbols {
            let (tok_type, base_mod) = symbol_kind_token(sym.kind);
            if sym.def_span.file == fid && !sym.def_span.is_dummy() {
                push_span_token(
                    &mut raw,
                    &file.lines,
                    &file.text,
                    sym.def_span,
                    tok_type,
                    base_mod | MOD_DECLARATION | MOD_DEFINITION,
                    0,
                );
            }
            for &rspan in &sym.references {
                if rspan.file == fid && !rspan.is_dummy() {
                    push_span_token(
                        &mut raw,
                        &file.lines,
                        &file.text,
                        rspan,
                        tok_type,
                        base_mod,
                        0,
                    );
                }
            }
        }

        // 2. Lexer-level semantic tokens (durations, built-in authenticators, typed attributes)
        collect_lexer_tokens(fid, &file.lines, &file.text, &mut raw);

        // Sort by position, symbols first on ties, drop overlapping tokens
        raw.sort_by_key(|t| (t.line, t.start, t.priority));

        let mut data: Vec<u32> = Vec::with_capacity(raw.len() * 5);
        let mut prev_line = 0u32;
        let mut prev_start = 0u32;
        let mut last_end: Option<(u32, u32)> = None;

        for tok in raw {
            if tok.length == 0 {
                continue;
            }
            if let Some((ll, le)) = last_end {
                if tok.line == ll && tok.start < le {
                    continue;
                }
            }
            let delta_line = tok.line - prev_line;
            let delta_start = if delta_line == 0 {
                tok.start - prev_start
            } else {
                tok.start
            };
            data.push(delta_line);
            data.push(delta_start);
            data.push(tok.length);
            data.push(tok.token_type);
            data.push(tok.modifiers);

            prev_line = tok.line;
            prev_start = tok.start;
            last_end = Some((tok.line, tok.start + tok.length));
        }

        json!({ "data": data })
    }
}

fn symbol_kind_token(kind: SymbolKind) -> (u32, u32) {
    match kind {
        SymbolKind::Realm | SymbolKind::Group => (TOK_NAMESPACE, 0),
        SymbolKind::Var => (TOK_VARIABLE, MOD_READONLY),
        SymbolKind::RealmTemplate | SymbolKind::ClientMixin | SymbolKind::FlowTemplate => {
            (TOK_TYPE, 0)
        }
        SymbolKind::Client | SymbolKind::ClientScope => (TOK_CLASS, 0),
        SymbolKind::RealmRole | SymbolKind::ClientRole => (TOK_ENUM_MEMBER, 0),
        SymbolKind::Flow => (TOK_FUNCTION, 0),
        SymbolKind::Idp => (TOK_PROPERTY, 0),
    }
}

fn push_span_token(
    out: &mut Vec<RawSemToken>,
    lines: &realmspec_source::LineIndex,
    text: &str,
    span: Span,
    token_type: u32,
    modifiers: u32,
    priority: u8,
) {
    if span.start >= span.end || span.end > text.len() {
        return;
    }
    let (sl, sc) = lines.utf16_line_col(span.start, text);
    let (el, ec) = lines.utf16_line_col(span.end, text);
    // Standard LSP semantic tokens are single-line
    if sl != el || ec <= sc {
        return;
    }
    out.push(RawSemToken {
        line: sl,
        start: sc,
        length: ec - sc,
        token_type,
        modifiers,
        priority,
    });
}

fn collect_lexer_tokens(
    fid: FileId,
    lines: &realmspec_source::LineIndex,
    text: &str,
    out: &mut Vec<RawSemToken>,
) {
    let (tokens, _) = lex(fid, text);
    let mut i = 0;
    while i < tokens.len() {
        let tok = &tokens[i];
        match &tok.kind {
            TokenKind::Duration { .. } => {
                push_span_token(out, lines, text, tok.span, TOK_NUMBER, 0, 1);
            }
            TokenKind::String(_) => {
                // Quoted HCL type expression in `var "..." { type = "map(string)" }`
                if i >= 2
                    && matches!(tokens.get(i - 1).map(|t| &t.kind), Some(TokenKind::Eq))
                    && matches!(
                        tokens.get(i - 2).map(|t| &t.kind),
                        Some(TokenKind::Ident(k)) if k == "type"
                    )
                    && enclosing_block_kind(text, tok.span.start).as_deref() == Some("var")
                {
                    push_span_token(out, lines, text, tok.span, TOK_TYPE, MOD_DEFAULT_LIBRARY, 1);
                }
            }
            TokenKind::Ident(ident) => {
                // `builtin.*` reference prefix
                if ident == "builtin"
                    && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Dot))
                {
                    push_span_token(
                        out,
                        lines,
                        text,
                        tok.span,
                        TOK_KEYWORD,
                        MOD_DEFAULT_LIBRARY,
                        1,
                    );
                }
                // `auth.<name>` / `cond.<name>` built-in authenticators
                else if (ident == "auth" || ident == "cond")
                    && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Dot))
                {
                    if let Some(next_tok) = tokens.get(i + 2) {
                        if let TokenKind::Ident(name) = &next_tok.kind {
                            let full = format!("{ident}.{name}");
                            if lookup_authenticator(&full).is_some() {
                                push_span_token(
                                    out,
                                    lines,
                                    text,
                                    next_tok.span,
                                    TOK_FUNCTION,
                                    MOD_DEFAULT_LIBRARY,
                                    1,
                                );
                            }
                        }
                    }
                }
                // Typed attribute key before `=` or `+=`
                else if matches!(
                    tokens.get(i + 1).map(|t| &t.kind),
                    Some(TokenKind::Eq | TokenKind::PlusEq)
                ) {
                    if let Some(block) = enclosing_block_kind(text, tok.span.start) {
                        if lookup_attr_doc(&block, ident).is_some() {
                            push_span_token(out, lines, text, tok.span, TOK_PROPERTY, 0, 1);
                        }
                    }
                }
                // Type values (`type = string`, `type = map(string)`, `type = list(map(string))`),
                // client archetypes (`: spa`), and IdP kinds (`: oidc`)
                else {
                    let in_var_block =
                        enclosing_block_kind(text, tok.span.start).as_deref() == Some("var");
                    let is_var_type_ident = in_var_block && lookup_var_type(ident).is_some();
                    let is_claim_type_val = i >= 2
                        && matches!(tokens.get(i - 1).map(|t| &t.kind), Some(TokenKind::Eq))
                        && matches!(
                            tokens.get(i - 2).map(|t| &t.kind),
                            Some(TokenKind::Ident(k)) if k == "type" || k == "claim_value_type"
                        )
                        && lookup_claim_value_type(ident).is_some();
                    let is_base_type = i >= 1
                        && matches!(
                            tokens.get(i - 1).map(|t| &t.kind),
                            Some(TokenKind::Colon | TokenKind::Comma)
                        )
                        && (CLIENT_ARCHETYPES.iter().any(|(a, _)| a == ident)
                            || lookup_idp_kind(ident).is_some());
                    if is_var_type_ident || is_claim_type_val || is_base_type {
                        push_span_token(
                            out,
                            lines,
                            text,
                            tok.span,
                            TOK_TYPE,
                            MOD_DEFAULT_LIBRARY,
                            1,
                        );
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
}
