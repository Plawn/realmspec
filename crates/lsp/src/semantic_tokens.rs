use realmspec_hir::catalogue::{
    CLIENT_ARCHETYPES, is_builtin_scope, lookup_authenticator, lookup_claim_value_type,
    lookup_idp_kind, lookup_var_type,
};
use realmspec_hir::{BlockKind, SymbolKind};
use realmspec_source::{FileId, Span};
use realmspec_syntax::ast::FileAst;
use realmspec_syntax::token::{TokenKind, lex};

use crate::ast_query::enclosing_block_kind;
use crate::protocol::{SemanticToken, SemanticTokens, SemanticTokensParams};
use crate::server::LspServer;
use crate::util::uri_to_path;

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
    pub(crate) fn handle_semantic_tokens_full(
        &self,
        params: &SemanticTokensParams,
    ) -> SemanticTokens {
        let Some(snap) = self.snapshot.as_ref() else {
            return SemanticTokens::default();
        };
        let Some(path) = uri_to_path(&params.text_document.uri) else {
            return SemanticTokens::default();
        };
        let Some(&fid) = snap.path_to_file.get(&path) else {
            return SemanticTokens::default();
        };
        let Some(file) = snap.db.get(fid) else {
            return SemanticTokens::default();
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

        // 2. AST-scoped lexical semantic tokens
        if let Some(ast) = snap.asts.get(&fid) {
            collect_lexer_tokens(fid, ast, &file.lines, &file.text, &mut raw);
        }

        // Sort by position, symbols first on ties, drop overlapping tokens
        raw.sort_by_key(|t| (t.line, t.start, t.priority));

        let mut data: Vec<SemanticToken> = Vec::with_capacity(raw.len());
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
            data.push(SemanticToken {
                delta_line,
                delta_start,
                length: tok.length,
                token_type: tok.token_type,
                token_modifiers_bitset: tok.modifiers,
            });

            prev_line = tok.line;
            prev_start = tok.start;
            last_end = Some((tok.line, tok.start + tok.length));
        }

        SemanticTokens {
            result_id: None,
            data,
        }
    }
}

fn symbol_kind_token(kind: SymbolKind) -> (u32, u32) {
    match kind {
        SymbolKind::Realm | SymbolKind::Group => (TOK_NAMESPACE, 0),
        SymbolKind::Var | SymbolKind::Let => (TOK_VARIABLE, MOD_READONLY),
        SymbolKind::ExternScope => (TOK_CLASS, MOD_READONLY),
        SymbolKind::ExternClaim => (TOK_PROPERTY, MOD_READONLY),
        SymbolKind::ExternClaimValue => (TOK_ENUM_MEMBER, MOD_READONLY),
        SymbolKind::ExternIdp => (TOK_TYPE, MOD_READONLY),
        SymbolKind::RealmTemplate | SymbolKind::ClientTemplate | SymbolKind::FlowTemplate => {
            (TOK_TYPE, 0)
        }
        SymbolKind::Client | SymbolKind::ClientScope | SymbolKind::AuthzScope => (TOK_CLASS, 0),
        SymbolKind::AuthzResource => (TOK_PROPERTY, 0),
        SymbolKind::AuthzPolicy => (TOK_TYPE, 0),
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
    ast: &FileAst,
    lines: &realmspec_source::LineIndex,
    text: &str,
    out: &mut Vec<RawSemToken>,
) {
    let (tokens, _) = lex(fid, text);

    let mut in_var_type = false;
    let mut var_type_paren_depth: usize = 0;
    let mut bracket_depth: usize = 0;

    for (i, tok) in tokens.iter().enumerate() {
        let block = enclosing_block_kind(ast, text, tok.span.start);
        match &tok.kind {
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
            TokenKind::Colon
                if i >= 2 && matches!(&tokens[i - 2].kind, TokenKind::Ident(kw) if kw == "var") =>
            {
                in_var_type = true;
                var_type_paren_depth = 0;
            }
            TokenKind::LParen if in_var_type => {
                var_type_paren_depth += 1;
            }
            TokenKind::RParen if in_var_type => {
                var_type_paren_depth = var_type_paren_depth.saturating_sub(1);
                if var_type_paren_depth == 0 {
                    in_var_type = false;
                }
            }
            TokenKind::Eq if in_var_type && var_type_paren_depth == 0 => {
                in_var_type = false;
            }
            TokenKind::Duration { .. } => {
                in_var_type = false;
                push_span_token(out, lines, text, tok.span, TOK_NUMBER, 0, 1);
            }
            TokenKind::Ident(ident) => {
                if in_var_type {
                    if lookup_var_type(ident).is_some() {
                        push_span_token(
                            out,
                            lines,
                            text,
                            tok.span,
                            TOK_TYPE,
                            MOD_DEFAULT_LIBRARY,
                            1,
                        );
                        let next_opens_call =
                            matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::LParen));
                        if var_type_paren_depth == 0 && !next_opens_call {
                            in_var_type = false;
                        }
                        continue;
                    } else if var_type_paren_depth == 0 {
                        in_var_type = false;
                    }
                }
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
                } else if (ident == "auth" || ident == "cond")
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
                } else if matches!(
                    tokens.get(i + 1).map(|t| &t.kind),
                    Some(TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq)
                ) {
                    if let Some(block_kind) = block
                        && block_kind.lookup_attr(ident).is_some()
                    {
                        push_span_token(out, lines, text, tok.span, TOK_PROPERTY, 0, 1);
                    }
                } else {
                    let is_claim_type_val = i >= 2
                        && matches!(tokens.get(i - 1).map(|t| &t.kind), Some(TokenKind::Eq))
                        && matches!(
                            tokens.get(i - 2).map(|t| &t.kind),
                            Some(TokenKind::Ident(k)) if k == "type"
                        )
                        && lookup_claim_value_type(ident).is_some();
                    let is_base_type = i >= 1
                        && matches!(
                            tokens.get(i - 1).map(|t| &t.kind),
                            Some(TokenKind::Colon | TokenKind::Comma)
                        )
                        && (CLIENT_ARCHETYPES.iter().any(|(a, _)| a == ident)
                            || lookup_idp_kind(ident).is_some());
                    let is_claim_sym = i >= 1
                        && matches!(
                            tokens.get(i - 1).map(|t| &t.kind),
                            Some(TokenKind::Ident(k)) if k == "claim"
                        );
                    let is_builtin_scope_sym = bracket_depth > 0
                        && matches!(
                            block,
                            Some(
                                BlockKind::Client
                                    | BlockKind::TemplateClient
                                    | BlockKind::Idp
                                    | BlockKind::ExternIdp
                            )
                        )
                        && is_builtin_scope(ident)
                        && !matches!(tokens.get(i - 1).map(|t| &t.kind), Some(TokenKind::Dot))
                        && !matches!(
                            tokens.get(i + 1).map(|t| &t.kind),
                            Some(
                                TokenKind::Dot
                                    | TokenKind::LBrace
                                    | TokenKind::Eq
                                    | TokenKind::PlusEq
                                    | TokenKind::MinusEq
                            )
                        );
                    if is_claim_type_val || is_base_type {
                        push_span_token(
                            out,
                            lines,
                            text,
                            tok.span,
                            TOK_TYPE,
                            MOD_DEFAULT_LIBRARY,
                            1,
                        );
                    } else if is_claim_sym {
                        push_span_token(
                            out,
                            lines,
                            text,
                            tok.span,
                            TOK_PROPERTY,
                            MOD_DEFAULT_LIBRARY,
                            1,
                        );
                    } else if is_builtin_scope_sym {
                        push_span_token(
                            out,
                            lines,
                            text,
                            tok.span,
                            TOK_CLASS,
                            MOD_DEFAULT_LIBRARY,
                            1,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}
