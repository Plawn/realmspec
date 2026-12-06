//! AST-backed cursor context analysis for LSP autocompletion.

use std::collections::BTreeSet;

use realmspec_hir::{AttrId, BlockKind, ClientArchetype, IdpKind, Program};
use realmspec_source::FileId;
use realmspec_syntax::ast::FileAst;
use realmspec_syntax::token::{Token, TokenKind, lex};

use crate::ast_query::{ancestors_at, in_raw_hcl, is_attr_key_at, scan_line_comment_and_string};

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

/// Cursor context derived directly from the parsed [`FileAst`] + current-line prefix.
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
    /// Typed attributes already assigned at depth 0 of the innermost enclosing block
    /// (excluding the cursor's current line).
    pub(crate) defined_attrs: BTreeSet<AttrId>,
    /// True when `composite = [...]` is already assigned inside a `roles { x { ... } }` body.
    pub(crate) role_body_has_composite: bool,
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
    /// Dotted qualifier segments before the trailing `.` (e.g. `["realm", "core", "client"]`).
    pub(crate) dotted_qualifier: Option<Vec<String>>,
}

/// Analyze cursor context directly from the parsed [`FileAst`] plus current-line prefix.
pub(crate) fn analyze_cursor(
    ast: &FileAst,
    program: &Program,
    text: &str,
    offset: usize,
) -> CursorContext {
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

    let in_raw = in_raw_hcl(ast, text, pos);
    let ancestors = ancestors_at(ast, text, pos);
    let enclosing_realm = ancestors.enclosing_realm().map(str::to_string);
    let (enclosing_client, enclosing_client_archetype) = match ancestors.enclosing_client() {
        Some((cid, arch)) => (Some(cid.to_string()), arch),
        None => (None, None),
    };
    let enclosing_idp_extern_source = ancestors.enclosing_idp_extern_source().map(str::to_string);
    let enclosing_idp_realm_source = ancestors.enclosing_idp_realm_source().map(str::to_string);
    let enclosing_flow_params = ancestors.enclosing_flow_params();

    let block = match (
        ancestors.block_kind(),
        enclosing_idp_extern_source.as_deref(),
    ) {
        (Some(BlockKind::Idp), Some(ext_name))
            if program
                .extern_idps
                .get(ext_name)
                .is_some_and(|e| e.kind == IdpKind::Saml) =>
        {
            Some(BlockKind::SamlIdp)
        }
        (other, _) => other,
    };

    let mut defined_attrs = BTreeSet::new();
    let mut role_body_has_composite = false;
    for a in ancestors.innermost().attrs() {
        if a.path.span.start >= line_start && a.path.span.start <= pos {
            continue;
        }
        let key = a.path.as_dotted();
        if block == Some(BlockKind::RoleBody) && key == "composite" {
            role_body_has_composite = true;
        } else if let Some(spec) = block.and_then(|b| b.lookup_attr(&key)) {
            defined_attrs.insert(spec.id);
        }
    }
    let defined_child_blocks = ancestors.innermost().defined_child_blocks();
    let (default_scope_items, optional_scope_items) = ancestors.scope_list_items();

    let paren_call = scan_line_paren_call(&line_prefix, block);
    let assign_rhs = if paren_call.is_some() {
        None
    } else {
        ancestors
            .active_assign_rhs(text, pos)
            .map(|(attr, in_list, existing_list_items)| AssignRhsContext {
                attr: attr.path.as_dotted(),
                in_list,
                existing_list_items,
            })
    };

    CursorContext {
        in_comment,
        in_raw_hcl: in_raw,
        in_string,
        block,
        enclosing_realm,
        enclosing_client,
        enclosing_client_archetype,
        enclosing_idp_extern_source,
        enclosing_idp_realm_source,
        enclosing_flow_params,
        defined_attrs,
        role_body_has_composite,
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

/// Detect an open parenthesized call/option list on the current line (`cond.user_role(...)`,
/// `map ... (...)`, `var x: map(...)`).
fn scan_line_paren_call(line_prefix: &str, block: Option<BlockKind>) -> Option<ParenCallContext> {
    if !line_prefix.contains('(') {
        return None;
    }
    let (tokens, _) = lex(FileId(0), line_prefix);
    let mut stack: Vec<(usize, ParenCallKind)> = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        match &tok.kind {
            TokenKind::LParen => stack.push((i, classify_paren_call(&tokens, i, block))),
            TokenKind::RParen => {
                stack.pop();
            }
            _ => {}
        }
    }
    let (open_idx, kind) = stack.pop()?;
    let (named_arg, existing_args) = scan_paren_arguments(&tokens, open_idx + 1, line_prefix.len());
    Some(ParenCallContext {
        kind,
        named_arg,
        existing_args,
    })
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

    for k in (0..lparen_idx).rev() {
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

/// Extract dotted qualifier segments before a trailing `.` (with optional trailing partial word).
fn extract_dotted_qualifier(line_prefix: &str) -> Option<Vec<String>> {
    let bytes = line_prefix.as_bytes();
    let mut i = bytes.len();
    while i > 0 && is_ident_byte(bytes[i - 1]) {
        i -= 1;
    }
    if i == 0 || bytes[i - 1] != b'.' {
        return None;
    }
    let before_dot = &line_prefix[..i - 1];
    let mut start = before_dot.len();
    let bbytes = before_dot.as_bytes();
    while start > 0 && (is_ident_byte(bbytes[start - 1]) || bbytes[start - 1] == b'.') {
        start -= 1;
    }
    let chain = &before_dot[start..];
    if chain.is_empty() {
        return None;
    }
    let segs: Vec<String> = chain
        .split('.')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    (!segs.is_empty()).then_some(segs)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
