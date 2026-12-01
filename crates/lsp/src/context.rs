//! Lexer-backed cursor & block context analysis for LSP completion, hover, and semantic tokens.
//!
//! Uses `realmspec_syntax::token::lex` so strings, `#`/`//` comments, and balanced
//! `hcl { ... }` blocks never corrupt brace depth or block detection.

use realmspec_source::FileId;
use realmspec_syntax::token::{Token, TokenKind, lex};

/// Enclosing block entry tracked on a single-pass lexer stack.
#[derive(Debug, Clone)]
struct BlockFrame {
    kind: String,
    /// Realm name when `kind == "realm"`.
    realm_name: Option<String>,
    /// Referenced `extern idp <name>` when `kind == "idp"` and header has `from <name>`.
    extern_idp_name: Option<String>,
}

/// Determine the block kind (and optional enclosing realm) for every token index in O(N).
pub(crate) fn block_context_per_token(tokens: &[Token]) -> Vec<Option<String>> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut stack: Vec<BlockFrame> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let current = stack.last().map(|f| f.kind.clone());
        out.push(current);
        match &tokens[i].kind {
            TokenKind::LBrace => {
                let frame = classify_block_header(tokens, i);
                stack.push(frame);
            }
            TokenKind::RBrace => {
                stack.pop();
            }
            _ => {}
        }
        i += 1;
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
                stack.push(classify_block_header(&tokens, i));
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

/// If the cursor is inside `idp "..." from <ext> { ... }`, return `<ext>`.
pub(crate) fn enclosing_idp_extern_source(text: &str, offset: usize) -> Option<String> {
    let (tokens, _) = lex(FileId(0), text);
    let mut stack: Vec<BlockFrame> = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        if tok.span.start >= offset {
            break;
        }
        match &tok.kind {
            TokenKind::LBrace => {
                stack.push(classify_block_header(&tokens, i));
            }
            TokenKind::RBrace => {
                stack.pop();
            }
            _ => {}
        }
    }
    stack.iter().rev().find_map(|f| f.extern_idp_name.clone())
}

/// Classify the header immediately preceding an opening `{` at `tokens[brace_idx]`.
fn classify_block_header(tokens: &[Token], brace_idx: usize) -> BlockFrame {
    // Walk back to the start of the header (after previous `;`, `{`, `}`, `=`, `+=`, `-=`, or EOF)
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
            // Stop at newline boundaries unless it's a continuation token
            _ => {
                // Keep scanning within the current statement header: stop when we hit
                // a token that belongs to a previous attribute assignment (e.g. `foo = bar\nclient "x" {`)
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

    // Narrow to the last block-opening keyword in `tokens[start..brace_idx]`,
    // ignoring dotted path segments (`client.foo`, `realm.core`) and compound header
    // second words (`template realm`, `template client`, `template flow`).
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
        return BlockFrame {
            kind: String::new(),
            realm_name: None,
            extern_idp_name: None,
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

    let extern_idp_name = if first == "idp" {
        header.windows(2).enumerate().find_map(|(idx, w)| {
            if matches!(&w[0].kind, TokenKind::Ident(k) if k == "from")
                && let TokenKind::Ident(name) = &w[1].kind
                && !matches!(header.get(idx + 2).map(|t| &t.kind), Some(TokenKind::Dot))
                && name != "realm"
            {
                Some(name.clone())
            } else {
                None
            }
        })
    } else {
        None
    };

    // Distinguish `client "x" : saml`, `idp "x" : saml`, and `extern idp x : saml`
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
        realm_name,
        extern_idp_name,
    }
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

/// Return true if byte `offset` lies inside a `#` or `//` line comment.
pub(crate) fn is_in_comment(text: &str, offset: usize) -> bool {
    let prefix = extract_prefix_before_cursor(text, offset);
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
        } else if !in_str && (b == b'#' || (b == b'/' && bytes.get(i + 1) == Some(&b'/'))) {
            return true;
        }
        i += 1;
    }
    false
}

/// Return true if byte `offset` lies inside a quoted string on the current line (outside comments).
pub(crate) fn is_inside_string(text: &str, offset: usize) -> bool {
    if is_in_comment(text, offset) {
        return false;
    }
    let prefix = extract_prefix_before_cursor(text, offset);
    let mut in_str = false;
    let mut escaped = false;
    for b in prefix.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_str {
            escaped = true;
        } else if b == b'"' {
            in_str = !in_str;
        }
    }
    in_str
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
                if let Some(prev) = i.checked_sub(1).and_then(|idx| tokens.get(idx)) {
                    if let TokenKind::Ident(name) = &prev.kind {
                        last_attr = Some(name.clone());
                    }
                }
            }
            _ => {}
        }
    }
    if bracket_depth > 0 { last_attr } else { None }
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
