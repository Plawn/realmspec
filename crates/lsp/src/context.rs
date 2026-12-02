//! Lexer-backed block & line context analysis for LSP completion, hover, and semantic tokens.
//!
//! Uses `realmspec_syntax::token::lex` so strings, `//` comments, and balanced
//! `hcl { ... }` blocks never corrupt brace depth or block detection.

use realmspec_source::FileId;
use realmspec_syntax::token::{Token, TokenKind, lex};

/// Enclosing block entry tracked on a single-pass lexer stack.
#[derive(Debug, Clone)]
pub(crate) struct BlockFrame {
    pub(crate) kind: String,
    pub(crate) open_brace_idx: usize,
    /// Realm name when `kind == "realm"`.
    pub(crate) realm_name: Option<String>,
    /// Client ID when `kind == "client" | "saml_client"`.
    pub(crate) client_id: Option<String>,
    /// First built-in client archetype (`web`, `spa`, `service`, `broker`, `saml`).
    pub(crate) client_archetype: Option<String>,
    /// Referenced `extern idp <name>` when `kind == "idp"` and header has `from <name>`.
    pub(crate) extern_idp_name: Option<String>,
    /// Referenced source realm when `kind == "idp"` and header has `from realm.<src>`.
    pub(crate) realm_idp_source: Option<String>,
    /// Parameter names when inside `template flow name(p1, p2) { ... }`.
    pub(crate) flow_params: Vec<String>,
}

/// Determine the block kind for every token index in O(N).
pub(crate) fn block_context_per_token(tokens: &[Token]) -> Vec<Option<String>> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut stack: Vec<BlockFrame> = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        out.push(stack.last().map(|f| f.kind.clone()));
        match &tok.kind {
            TokenKind::LBrace => {
                let parent_kind = stack.last().map(|f| f.kind.as_str());
                stack.push(classify_block_header(tokens, i, parent_kind));
            }
            TokenKind::RBrace => {
                stack.pop();
            }
            _ => {}
        }
    }
    out
}

/// Find the innermost enclosing block kind and enclosing realm name at byte `offset`.
/// Distinguishes `client "x" : saml` -> `"saml_client"` and `idp "x" : saml` -> `"saml_idp"`.
pub(crate) fn enclosing_context(text: &str, offset: usize) -> (Option<String>, Option<String>) {
    let (tokens, _) = lex(FileId(0), text);
    let mut stack: Vec<BlockFrame> = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        if tok.span.start >= offset {
            break;
        }
        match &tok.kind {
            TokenKind::LBrace => {
                let parent_kind = stack.last().map(|f| f.kind.as_str());
                stack.push(classify_block_header(&tokens, i, parent_kind));
            }
            TokenKind::RBrace => {
                stack.pop();
            }
            _ => {}
        }
    }
    let block = stack.last().map(|f| f.kind.clone());
    let realm = stack.iter().rev().find_map(|f| f.realm_name.clone());
    (block, realm)
}

pub(crate) fn enclosing_block_kind(text: &str, offset: usize) -> Option<String> {
    enclosing_context(text, offset).0
}

/// When the cursor is inside a list value belonging to an attribute assignment
/// (e.g. `default_scopes = [profile, <cursor>]`), return that attribute name.
pub(crate) fn enclosing_list_assign_attr(text: &str, offset: usize) -> Option<String> {
    let (tokens, _) = lex(FileId(0), text);
    let mut bracket_depth = 0isize;
    let mut last_attr: Option<String> = None;
    for (i, tok) in tokens.iter().enumerate() {
        if tok.span.start >= offset {
            break;
        }
        match &tok.kind {
            TokenKind::LBrace | TokenKind::RBrace => {
                bracket_depth = 0;
                last_attr = None;
            }
            TokenKind::LBracket => bracket_depth += 1,
            TokenKind::RBracket => {
                bracket_depth = (bracket_depth - 1).max(0);
                if bracket_depth == 0 {
                    last_attr = None;
                }
            }
            TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq if bracket_depth == 0 => {
                if let Some(prev) = i.checked_sub(1).and_then(|idx| tokens.get(idx))
                    && let TokenKind::Ident(name) = &prev.kind
                {
                    last_attr = Some(name.clone());
                }
            }
            _ => {}
        }
    }
    if bracket_depth > 0 { last_attr } else { None }
}

/// Classify the header immediately preceding an opening `{` at `tokens[brace_idx]`.
pub(crate) fn classify_block_header(
    tokens: &[Token],
    brace_idx: usize,
    parent_kind: Option<&str>,
) -> BlockFrame {
    let mut start = brace_idx;
    while start > 0 {
        match &tokens[start - 1].kind {
            TokenKind::LBrace
            | TokenKind::RBrace
            | TokenKind::Eq
            | TokenKind::PlusEq
            | TokenKind::MinusEq
            | TokenKind::RBracket
            | TokenKind::RawBlock(_)
            | TokenKind::DocComment(_) => break,
            _ => {
                if start >= 2
                    && matches!(
                        tokens[start - 2].kind,
                        TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq
                    )
                {
                    break;
                }
                start -= 1;
            }
        }
    }

    let slice = &tokens[start..brace_idx];
    let mut kw_pos = None;
    for (idx, t) in slice.iter().enumerate() {
        if let TokenKind::Ident(s) = &t.kind {
            if !is_block_keyword(s) {
                continue;
            }
            let next_is_dot = matches!(slice.get(idx + 1).map(|n| &n.kind), Some(TokenKind::Dot));
            let prev_is_dot = idx > 0 && matches!(slice[idx - 1].kind, TokenKind::Dot);
            let prev_is_compound_head = idx > 0
                && matches!(
                    &slice[idx - 1].kind,
                    TokenKind::Ident(p)
                        if (p == "template" && matches!(s.as_str(), "realm" | "client" | "flow"))
                            || (p == "extern" && s.as_str() == "idp")
                );
            if !next_is_dot && !prev_is_dot && !prev_is_compound_head {
                kw_pos = Some(idx);
            }
        }
    }

    let Some(pos) = kw_pos else {
        // Inside `roles { admin "Desc" { ... } }`, the inner `{ ... }` is a role body.
        let kind = if parent_kind == Some("roles") {
            "role_body".to_string()
        } else {
            String::new()
        };
        return BlockFrame {
            kind,
            open_brace_idx: brace_idx,
            realm_name: None,
            client_id: None,
            client_archetype: None,
            extern_idp_name: None,
            realm_idp_source: None,
            flow_params: Vec::new(),
        };
    };

    let header = &slice[pos..];
    let first = match &header[0].kind {
        TokenKind::Ident(s) => s.as_str(),
        _ => "",
    };

    let realm_name = if first == "realm" {
        header.get(1).and_then(|t| match &t.kind {
            TokenKind::String(s) => Some(s.clone()),
            _ => None,
        })
    } else {
        None
    };

    let client_id = if first == "client" {
        header.get(1).and_then(|t| match &t.kind {
            TokenKind::String(s) => Some(s.clone()),
            _ => None,
        })
    } else {
        None
    };

    let client_archetype = if first == "client" {
        header.iter().skip(1).find_map(|t| match &t.kind {
            TokenKind::Ident(s)
                if matches!(s.as_str(), "web" | "spa" | "service" | "broker" | "saml") =>
            {
                Some(s.clone())
            }
            _ => None,
        })
    } else {
        None
    };

    let extern_idp_name = if first == "idp" {
        header.windows(6).find_map(|w| {
            if matches!(&w[0].kind, TokenKind::Ident(k) if k == "from")
                && matches!(&w[1].kind, TokenKind::Ident(e) if e == "extern")
                && matches!(w[2].kind, TokenKind::Dot)
                && matches!(&w[3].kind, TokenKind::Ident(i) if i == "idp")
                && matches!(w[4].kind, TokenKind::Dot)
                && let TokenKind::Ident(name) = &w[5].kind
            {
                Some(name.clone())
            } else {
                None
            }
        })
    } else {
        None
    };

    let realm_idp_source = if first == "idp" {
        header.windows(4).find_map(|w| {
            if matches!(&w[0].kind, TokenKind::Ident(k) if k == "from")
                && matches!(&w[1].kind, TokenKind::Ident(r) if r == "realm")
                && matches!(w[2].kind, TokenKind::Dot)
                && let TokenKind::Ident(src) = &w[3].kind
            {
                Some(src.clone())
            } else {
                None
            }
        })
    } else {
        None
    };

    let flow_params = if first == "template"
        && matches!(header.get(1).map(|t| &t.kind), Some(TokenKind::Ident(s)) if s == "flow")
    {
        extract_flow_template_params(header)
    } else {
        Vec::new()
    };

    let has_saml_base = header
        .iter()
        .skip(1)
        .any(|t| matches!(&t.kind, TokenKind::Ident(s) if s == "saml"));

    let kind = match first {
        "client" if has_saml_base => "saml_client".to_string(),
        "idp" if has_saml_base => "saml_idp".to_string(),
        "extern" => match header.get(1).map(|t| &t.kind) {
            Some(TokenKind::Ident(sub)) if sub == "idp" => {
                if has_saml_base {
                    "extern_saml_idp".to_string()
                } else {
                    "extern_idp".to_string()
                }
            }
            _ => "extern_claim".to_string(),
        },
        "template" => match header.get(1).map(|t| &t.kind) {
            Some(TokenKind::Ident(sub)) if sub == "client" => "template_client".to_string(),
            Some(TokenKind::Ident(sub)) if sub == "flow" => "flow".to_string(),
            _ => "template_realm".to_string(),
        },
        other => other.to_string(),
    };

    BlockFrame {
        kind,
        open_brace_idx: brace_idx,
        realm_name,
        client_id,
        client_archetype,
        extern_idp_name,
        realm_idp_source,
        flow_params,
    }
}

fn extract_flow_template_params(header: &[Token]) -> Vec<String> {
    let mut params = Vec::new();
    let mut inside = false;
    for tok in header {
        match &tok.kind {
            TokenKind::LParen => inside = true,
            TokenKind::RParen => break,
            TokenKind::Ident(p) if inside => params.push(p.clone()),
            _ => {}
        }
    }
    params
}

fn is_block_keyword(kw: &str) -> bool {
    matches!(
        kw,
        "provider"
            | "moved"
            | "import"
            | "extern"
            | "template"
            | "realm"
            | "tokens"
            | "themes"
            | "roles"
            | "group"
            | "client"
            | "client_scope"
            | "flow"
            | "subflow"
            | "flow_bindings"
            | "required_action"
            | "access_gate"
            | "gate"
            | "idp"
            | "smtp"
            | "password_policy"
            | "otp_policy"
            | "brute_force"
            | "webauthn"
            | "webauthn_passwordless"
            | "events"
            | "user_profile"
            | "attribute"
            | "localization"
            | "locale"
            | "organization"
            | "ldap"
            | "sync_groups"
            | "user"
            | "authorization"
            | "resource"
            | "role_policy"
            | "permission"
            | "hcl"
            | "hcl_resource"
    )
}

pub(crate) fn scan_line_comment_and_string(prefix: &str) -> (bool, bool) {
    let bytes = prefix.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && in_str {
            escaped = true;
        } else if b == b'"' {
            in_str = !in_str;
        } else if !in_str && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return (true, false);
        }
        i += 1;
    }
    (false, in_str)
}

/// Return true if byte `offset` lies inside a quoted string on the current line (outside comments).
pub(crate) fn is_inside_string(text: &str, offset: usize) -> bool {
    scan_line_comment_and_string(extract_prefix_before_cursor(text, offset)).1
}

/// Return true when the identifier at `offset` is immediately followed by `=`, `+=`, or `-=`
/// (i.e. an attribute key on the LHS of an assignment).
pub(crate) fn is_attr_key_at(text: &str, offset: usize) -> bool {
    let bytes = text.as_bytes();
    let pos = offset.min(bytes.len());
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.';
    let mut end = pos;
    while end < bytes.len() && is_word(bytes[end]) {
        end += 1;
    }
    let rest = text[end..].trim_start_matches([' ', '\t']);
    (rest.starts_with('=') && !rest.starts_with("=="))
        || rest.starts_with("+=")
        || rest.starts_with("-=")
}

pub(crate) fn extract_dotted_word(text: &str, offset: usize) -> String {
    let bytes = text.as_bytes();
    let pos = offset.min(bytes.len());
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.';
    let mut start = pos;
    while start > 0 && is_word(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = pos;
    while end < bytes.len() && is_word(bytes[end]) {
        end += 1;
    }
    text[start..end].to_string()
}

pub(crate) fn extract_prefix_before_cursor(text: &str, offset: usize) -> &str {
    let pos = offset.min(text.len());
    let line_start = text[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
    &text[line_start..pos]
}
