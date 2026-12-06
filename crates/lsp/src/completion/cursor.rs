//! Single-pass cursor analysis specialized for LSP autocompletion.

use std::collections::BTreeSet;

use realmspec_hir::{BlockKind, ClientArchetype};
use realmspec_source::FileId;
use realmspec_syntax::token::{Token, TokenKind, lex};

use crate::context::{
    BlockFrame, classify_block_header, is_attr_key_at, scan_line_comment_and_string,
};

/// Attribute assignment RHS context (`attr = <cursor>` or `attr = [..., <cursor>]`).
#[derive(Debug, Clone)]
pub(crate) struct AssignRhsContext {
    pub(crate) attr: String,
    pub(crate) in_list: bool,
    /// Items already present strictly before the cursor inside `[...]`.
    pub(crate) existing_list_items: BTreeSet<String>,
}

/// Client protocol mapper source keyword (`map <source> -> claim ... (...)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MapperSourceKind {
    RealmRoles,
    ClientRoles,
    Groups,
    UserAttribute,
    UserProperty,
    Hardcoded,
}

impl MapperSourceKind {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "realm_roles" => Some(Self::RealmRoles),
            "client_roles" => Some(Self::ClientRoles),
            "groups" => Some(Self::Groups),
            "user_attribute" => Some(Self::UserAttribute),
            "user_property" => Some(Self::UserProperty),
            "hardcoded" => Some(Self::Hardcoded),
            _ => None,
        }
    }
}

/// Parenthesized call / option list kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ParenCallKind {
    /// Flow authenticator call (`cond.user_role(...)`, `auth.deny(...)`, etc.).
    Authenticator(String),
    /// Protocol mapper options (`map groups -> claim g (...)`), with optional mapper source kind.
    ClientMapper(Option<MapperSourceKind>),
    /// Identity Provider mapper options (`map ... -> ... (sync = ...)`).
    IdpMapper,
    /// Other parenthesized construct (e.g., `var x: map(...)` or `template flow foo(...)`).
    Other,
}

/// Parenthesized call/option context when the cursor is inside `(...)`.
#[derive(Debug, Clone)]
pub(crate) struct ParenCallContext {
    pub(crate) kind: ParenCallKind,
    /// If the cursor is after `param = `, holds `param`.
    pub(crate) named_arg: Option<String>,
    /// Flags or named argument keys already present inside `(...)`.
    pub(crate) existing_args: BTreeSet<String>,
}

/// Complete single-pass cursor analysis for LSP completion.
#[derive(Debug, Clone)]
pub(crate) struct CursorContext {
    pub(crate) in_comment: bool,
    pub(crate) in_raw_hcl: bool,
    pub(crate) in_string: bool,
    pub(crate) block: Option<BlockKind>,
    pub(crate) enclosing_realm: Option<String>,
    pub(crate) enclosing_client: Option<String>,
    pub(crate) enclosing_client_archetype: Option<ClientArchetype>,
    pub(crate) enclosing_idp_extern_source: Option<String>,
    pub(crate) enclosing_idp_realm_source: Option<String>,
    pub(crate) enclosing_flow_params: Vec<String>,
    /// Attribute keys already assigned at depth 0 of the innermost enclosing block
    /// (excluding the cursor's current line).
    pub(crate) defined_attrs: BTreeSet<String>,
    /// Child block kinds already declared at depth 0 of the innermost enclosing block.
    pub(crate) defined_child_blocks: BTreeSet<BlockKind>,
    /// Scopes already listed in `default_scopes` and `optional_scopes` of the enclosing block.
    pub(crate) default_scope_items: BTreeSet<String>,
    pub(crate) optional_scope_items: BTreeSet<String>,
    /// Active attribute RHS assignment context, if cursor is on the value side of `=`/`+=`/`-=`.
    pub(crate) assign_rhs: Option<AssignRhsContext>,
    /// Active parenthesized call/option context, if cursor is inside `(...)`.
    pub(crate) paren_call: Option<ParenCallContext>,
    /// True if text after the identifier under cursor begins with `=` / `+=` / `-=`.
    pub(crate) has_assign_after_cursor: bool,
    /// Current line slice before cursor.
    pub(crate) line_prefix: String,
    /// Current line slice before the trailing partial identifier word.
    pub(crate) prefix_before_partial: String,
    /// Dotted qualifier segments before the trailing `.` (e.g. `["realm", "core", "client"]`
    /// for `realm.core.client.gr` or `realm.core.client.`).
    pub(crate) dotted_qualifier: Option<Vec<String>>,
}

/// Single-pass lexer-backed cursor analysis used by LSP completion.
pub(crate) fn analyze_cursor(text: &str, offset: usize) -> CursorContext {
    let pos = offset.min(text.len());
    let line_start = text[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_prefix = text[line_start..pos].to_string();

    let (in_comment, in_string) = scan_line_comment_and_string(&line_prefix);

    let partial_len = line_prefix
        .bytes()
        .rev()
        .take_while(|b| is_ident_byte(*b))
        .count();
    let prefix_before_partial = line_prefix[..line_prefix.len() - partial_len].to_string();
    let dotted_qualifier = extract_dotted_qualifier(&line_prefix);
    let has_assign_after_cursor = is_attr_key_at(text, pos);

    let (tokens, _) = lex(FileId(0), text);

    let in_raw_hcl = tokens.iter().any(|tok| {
        if let TokenKind::RawBlock(_) = tok.kind {
            if tok.span.start < pos && pos < tok.span.end {
                return true;
            }
            if tok.span.start < pos
                && pos == tok.span.end
                && text.as_bytes().get(tok.span.end.saturating_sub(1)) != Some(&b'}')
            {
                return true;
            }
        }
        false
    });

    let mut stack: Vec<BlockFrame> = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        if tok.span.start >= pos {
            break;
        }
        match &tok.kind {
            TokenKind::LBrace => {
                let parent_kind = stack.last().and_then(|f| f.kind);
                stack.push(classify_block_header(&tokens, i, parent_kind));
            }
            TokenKind::RBrace => {
                stack.pop();
            }
            _ => {}
        }
    }

    let block = stack.last().and_then(|f| f.kind);
    let enclosing_realm = stack.iter().rev().find_map(|f| f.realm_name.clone());
    let enclosing_client = stack.iter().rev().find_map(|f| f.client_id.clone());
    let enclosing_client_archetype = stack.iter().rev().find_map(|f| f.client_archetype);
    let enclosing_idp_extern_source = stack.iter().rev().find_map(|f| f.extern_idp_name.clone());
    let enclosing_idp_realm_source = stack.iter().rev().find_map(|f| f.realm_idp_source.clone());
    let enclosing_flow_params = stack
        .iter()
        .rev()
        .find(|f| !f.flow_params.is_empty())
        .map(|f| f.flow_params.clone())
        .unwrap_or_default();

    let block_scan_start = stack.last().map(|f| f.open_brace_idx + 1).unwrap_or(0);

    let (defined_attrs, defined_child_blocks, default_scope_items, optional_scope_items) =
        scan_enclosing_block_contents(&tokens, block_scan_start, block, line_start, pos);

    let (assign_rhs, paren_call) =
        scan_active_assign_and_paren(&tokens, block_scan_start, text, pos, block);

    CursorContext {
        in_comment,
        in_raw_hcl,
        in_string,
        block,
        enclosing_realm,
        enclosing_client,
        enclosing_client_archetype,
        enclosing_idp_extern_source,
        enclosing_idp_realm_source,
        enclosing_flow_params,
        defined_attrs,
        defined_child_blocks,
        default_scope_items,
        optional_scope_items,
        assign_rhs,
        paren_call,
        has_assign_after_cursor,
        line_prefix,
        prefix_before_partial,
        dotted_qualifier,
    }
}

fn scan_enclosing_block_contents(
    tokens: &[Token],
    start_idx: usize,
    parent_kind: Option<BlockKind>,
    cursor_line_start: usize,
    cursor_offset: usize,
) -> (
    BTreeSet<String>,
    BTreeSet<BlockKind>,
    BTreeSet<String>,
    BTreeSet<String>,
) {
    let mut defined_attrs = BTreeSet::new();
    let mut defined_child_blocks = BTreeSet::new();
    let mut default_scope_items = BTreeSet::new();
    let mut optional_scope_items = BTreeSet::new();

    let mut depth = 0isize;
    let mut paren_depth = 0isize;
    let mut i = start_idx;
    while i < tokens.len() {
        match &tokens[i].kind {
            TokenKind::LBrace => {
                if depth == 0 {
                    let child = classify_block_header(tokens, i, parent_kind);
                    if let Some(kind) = child.kind {
                        defined_child_blocks.insert(kind);
                    }
                }
                depth += 1;
            }
            TokenKind::RBrace => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            TokenKind::LParen if depth == 0 => paren_depth += 1,
            TokenKind::RParen if depth == 0 => paren_depth = (paren_depth - 1).max(0),
            TokenKind::Ident(name) if depth == 0 && paren_depth == 0 => {
                if matches!(
                    tokens.get(i + 1).map(|t| &t.kind),
                    Some(TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq)
                ) {
                    let on_cursor_line = tokens[i].span.start >= cursor_line_start
                        && tokens[i].span.start <= cursor_offset;
                    if !on_cursor_line {
                        defined_attrs.insert(name.clone());
                    }
                    if matches!(name.as_str(), "default_scopes" | "optional_scopes")
                        && matches!(
                            tokens.get(i + 1).map(|t| &t.kind),
                            Some(TokenKind::Eq | TokenKind::PlusEq)
                        )
                        && matches!(
                            tokens.get(i + 2).map(|t| &t.kind),
                            Some(TokenKind::LBracket)
                        )
                    {
                        let target = if name == "default_scopes" {
                            &mut default_scope_items
                        } else {
                            &mut optional_scope_items
                        };
                        let mut k = i + 3;
                        while k < tokens.len() {
                            match &tokens[k].kind {
                                TokenKind::RBracket | TokenKind::LBrace | TokenKind::RBrace => {
                                    break;
                                }
                                TokenKind::Ident(s) => {
                                    target.insert(s.clone());
                                }
                                _ => {}
                            }
                            k += 1;
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    (
        defined_attrs,
        defined_child_blocks,
        default_scope_items,
        optional_scope_items,
    )
}

fn scan_active_assign_and_paren(
    tokens: &[Token],
    start_idx: usize,
    text: &str,
    offset: usize,
    block: Option<BlockKind>,
) -> (Option<AssignRhsContext>, Option<ParenCallContext>) {
    let mut brace_depth = 0isize;
    let mut bracket_depth = 0isize;
    let mut active_assign: Option<(String, usize, Option<usize>)> = None;
    let mut paren_stack: Vec<(usize, ParenCallKind)> = Vec::new();

    for (i, tok) in tokens.iter().enumerate().skip(start_idx) {
        if tok.span.start >= offset {
            break;
        }
        match &tok.kind {
            TokenKind::LBrace => brace_depth += 1,
            TokenKind::RBrace => {
                brace_depth = (brace_depth - 1).max(0);
                if brace_depth == 0 {
                    active_assign = None;
                    bracket_depth = 0;
                    paren_stack.clear();
                }
            }
            TokenKind::LBracket if brace_depth == 0 => {
                bracket_depth += 1;
                if bracket_depth == 1
                    && let Some((_, _, ref mut lb_idx)) = active_assign
                    && lb_idx.is_none()
                {
                    *lb_idx = Some(i);
                }
            }
            TokenKind::RBracket if brace_depth == 0 => {
                bracket_depth = (bracket_depth - 1).max(0);
                if bracket_depth == 0 {
                    active_assign = None;
                }
            }
            TokenKind::LParen if brace_depth == 0 => {
                let kind = classify_paren_call(tokens, i, block);
                paren_stack.push((i, kind));
            }
            TokenKind::RParen if brace_depth == 0 => {
                paren_stack.pop();
            }
            TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq
                if brace_depth == 0 && bracket_depth == 0 && paren_stack.is_empty() =>
            {
                if let Some(prev) = i.checked_sub(1).and_then(|idx| tokens.get(idx))
                    && let TokenKind::Ident(attr) = &prev.kind
                {
                    active_assign = Some((attr.clone(), tok.span.end, None));
                }
            }
            _ => {}
        }
    }

    let paren_call = paren_stack.last().map(|(open_idx, kind)| {
        let (named_arg, existing_args) = scan_paren_arguments(tokens, *open_idx + 1, offset);
        ParenCallContext {
            kind: kind.clone(),
            named_arg,
            existing_args,
        }
    });

    let assign_rhs = active_assign.and_then(|(attr, op_end, lb_idx)| {
        if bracket_depth > 0 {
            let existing_list_items = lb_idx
                .map(|idx| collect_list_items_before(tokens, idx + 1, offset))
                .unwrap_or_default();
            Some(AssignRhsContext {
                attr,
                in_list: true,
                existing_list_items,
            })
        } else if paren_stack.is_empty() {
            let between = &text[op_end.min(text.len())..offset.min(text.len())];
            if !between.contains('\n') {
                Some(AssignRhsContext {
                    attr,
                    in_list: false,
                    existing_list_items: BTreeSet::new(),
                })
            } else {
                None
            }
        } else {
            None
        }
    });

    (assign_rhs, paren_call)
}

fn classify_paren_call(
    tokens: &[Token],
    lparen_idx: usize,
    block: Option<BlockKind>,
) -> ParenCallKind {
    if lparen_idx >= 3
        && let TokenKind::Ident(name) = &tokens[lparen_idx - 1].kind
        && matches!(tokens[lparen_idx - 2].kind, TokenKind::Dot)
        && let TokenKind::Ident(ns) = &tokens[lparen_idx - 3].kind
        && matches!(ns.as_str(), "auth" | "cond" | "raw")
    {
        return ParenCallKind::Authenticator(format!("{ns}.{name}"));
    }

    let mut k = lparen_idx;
    while k > 0 {
        k -= 1;
        match &tokens[k].kind {
            TokenKind::LBrace | TokenKind::RBrace | TokenKind::RParen | TokenKind::RBracket => {
                break;
            }
            TokenKind::Ident(kw) if kw == "map" => {
                return match block {
                    Some(
                        BlockKind::Client | BlockKind::TemplateClient | BlockKind::ClientScope,
                    ) => {
                        let source = tokens.get(k + 1).and_then(|t| match &t.kind {
                            TokenKind::Ident(s) => MapperSourceKind::parse(s),
                            _ => None,
                        });
                        ParenCallKind::ClientMapper(source)
                    }
                    Some(BlockKind::Idp | BlockKind::SamlIdp) => ParenCallKind::IdpMapper,
                    _ => ParenCallKind::Other,
                };
            }
            _ => {}
        }
    }

    ParenCallKind::Other
}

fn scan_paren_arguments(
    tokens: &[Token],
    start_idx: usize,
    offset: usize,
) -> (Option<String>, BTreeSet<String>) {
    let mut existing = BTreeSet::new();
    let mut last_sep = start_idx;
    let mut nested = 0isize;

    for (i, tok) in tokens.iter().enumerate().skip(start_idx) {
        if tok.span.start >= offset {
            break;
        }
        match &tok.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => nested += 1,
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                nested = (nested - 1).max(0);
            }
            TokenKind::Comma if nested == 0 => {
                if let Some(first) = tokens.get(last_sep)
                    && let TokenKind::Ident(name) = &first.kind
                {
                    existing.insert(name.clone());
                }
                last_sep = i + 1;
            }
            _ => {}
        }
    }

    let mut named_arg = None;
    if let Some(first) = tokens.get(last_sep)
        && first.span.start < offset
        && let TokenKind::Ident(key) = &first.kind
        && let Some(eq_tok) = tokens.get(last_sep + 1)
        && eq_tok.span.start < offset
        && matches!(eq_tok.kind, TokenKind::Eq)
    {
        named_arg = Some(key.clone());
        existing.insert(key.clone());
    }

    (named_arg, existing)
}

fn collect_list_items_before(
    tokens: &[Token],
    start_idx: usize,
    offset: usize,
) -> BTreeSet<String> {
    let mut items = BTreeSet::new();
    let mut cur = String::new();
    let mut cur_touches_offset = false;

    for tok in tokens.iter().skip(start_idx) {
        if tok.span.start >= offset {
            break;
        }
        match &tok.kind {
            TokenKind::Comma => {
                if !cur.is_empty() && !cur_touches_offset {
                    items.insert(std::mem::take(&mut cur));
                } else {
                    cur.clear();
                }
                cur_touches_offset = false;
            }
            TokenKind::Ident(s) => {
                cur.push_str(s);
                if tok.span.end >= offset {
                    cur_touches_offset = true;
                }
            }
            TokenKind::Dot => {
                cur.push('.');
                if tok.span.end >= offset {
                    cur_touches_offset = true;
                }
            }
            TokenKind::String(s) if tok.span.end < offset => {
                items.insert(s.clone());
            }
            _ => {}
        }
    }
    if !cur.is_empty() && !cur_touches_offset {
        items.insert(cur);
    }
    items
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn extract_dotted_qualifier(line_prefix: &str) -> Option<Vec<String>> {
    let bytes = line_prefix.as_bytes();
    let mut start = bytes.len();
    while start > 0 && (is_ident_byte(bytes[start - 1]) || bytes[start - 1] == b'.') {
        start -= 1;
    }
    let chain = &line_prefix[start..];
    if !chain.contains('.') {
        return None;
    }
    let parts: Vec<&str> = chain.split('.').collect();
    if parts.len() < 2 || parts[0].is_empty() {
        return None;
    }
    let qual: Vec<String> = parts[..parts.len() - 1]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if qual.iter().any(|s| s.is_empty()) {
        return None;
    }
    Some(qual)
}
