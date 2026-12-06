//! Parser-first AST cursor queries for LSP completion, hover, and semantic tokens.
//!
//! Instead of maintaining a second hand-rolled token stack to guess enclosing blocks,
//! this module walks the parsed [`FileAst`] produced by `realmspec-syntax` using exact
//! source [`Span`]s.

mod walk;

use std::collections::BTreeSet;

use realmspec_hir::attrs::ClientAttr;
use realmspec_hir::{BlockKind, ClientArchetype, IdpKind};
use realmspec_syntax::ast::*;

pub(crate) use walk::{ancestors_at, in_raw_hcl};
use walk::{
    client_item_attrs, collect_client_child_blocks, collect_realm_child_blocks, in_bracket_list,
    realm_item_attrs,
};

/// Strongly-typed AST node on the ancestor chain enclosing a byte offset.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AstNode<'a> {
    File(&'a FileAst),
    Provider(&'a ProviderDecl),
    Realm(&'a RealmDecl),
    RealmTemplate(&'a RealmTemplateDecl),
    Client(&'a ClientDecl),
    ClientTemplate(&'a ClientTemplateDecl),
    ClientScope(&'a ClientScopeDecl),
    Idp(&'a IdpDecl),
    ExternIdp(&'a ExternIdpDecl),
    ExternClaim,
    Flow,
    FlowTemplate(&'a FlowTemplateDecl),
    Subflow,
    Group(&'a GroupDecl),
    Roles,
    RoleBody(&'a RoleEntry),
    AccessGate(&'a AccessGateDecl),
    Gate(&'a GateEntry),
    Ldap(&'a LdapDecl),
    UserProfile(&'a UserProfileDecl),
    Localization(&'a LocalizationDecl),
    Authorization(&'a AuthorizationDecl),
    NamedBlock(BlockKind, &'a NamedBlockDecl),
    BlockAttrs(BlockKind, &'a BlockAttrs),
    RequiredAction(&'a RequiredActionDecl),
    Migration(BlockKind, &'a MigrationBlock),
}

impl<'a> AstNode<'a> {
    pub(crate) fn block_kind(self) -> Option<BlockKind> {
        match self {
            Self::File(_) => None,
            Self::Provider(_) => Some(BlockKind::Provider),
            Self::Realm(_) => Some(BlockKind::Realm),
            Self::RealmTemplate(_) => Some(BlockKind::TemplateRealm),
            Self::Client(c) => {
                let is_saml = c
                    .bases
                    .iter()
                    .any(|b| ClientArchetype::parse(&b.value) == Some(ClientArchetype::Saml));
                Some(if is_saml {
                    BlockKind::SamlClient
                } else {
                    BlockKind::Client
                })
            }
            Self::ClientTemplate(_) => Some(BlockKind::TemplateClient),
            Self::ClientScope(_) => Some(BlockKind::ClientScope),
            Self::Idp(_) => Some(BlockKind::Idp),
            Self::ExternIdp(e) => Some(if IdpKind::parse(&e.kind.value) == Some(IdpKind::Saml) {
                BlockKind::ExternSamlIdp
            } else {
                BlockKind::ExternIdp
            }),
            Self::ExternClaim => Some(BlockKind::ExternClaim),
            Self::Flow | Self::FlowTemplate(_) => Some(BlockKind::Flow),
            Self::Subflow => Some(BlockKind::Subflow),
            Self::Group(_) => Some(BlockKind::Group),
            Self::Roles => Some(BlockKind::Roles),
            Self::RoleBody(_) => Some(BlockKind::RoleBody),
            Self::AccessGate(_) => Some(BlockKind::AccessGate),
            Self::Gate(_) => Some(BlockKind::Gate),
            Self::Ldap(_) => Some(BlockKind::Ldap),
            Self::UserProfile(_) => Some(BlockKind::UserProfile),
            Self::Localization(_) => Some(BlockKind::Localization),
            Self::Authorization(_) => Some(BlockKind::Authorization),
            Self::NamedBlock(kind, _) | Self::BlockAttrs(kind, _) | Self::Migration(kind, _) => {
                Some(kind)
            }
            Self::RequiredAction(_) => Some(BlockKind::RequiredAction),
        }
    }

    /// Direct attribute declarations inside this block (depth 0).
    pub(crate) fn attrs(self) -> Vec<&'a Attr> {
        match self {
            Self::Provider(p) => p.attrs.iter().collect(),
            Self::Realm(r) => realm_item_attrs(&r.items),
            Self::RealmTemplate(t) => realm_item_attrs(&t.items),
            Self::Client(c) => client_item_attrs(&c.items),
            Self::ClientTemplate(t) => client_item_attrs(&t.items),
            Self::ClientScope(cs) => client_item_attrs(&cs.items),
            Self::Idp(idp) => idp
                .items
                .iter()
                .filter_map(|it| match it {
                    IdpItem::Attr(a) => Some(a),
                    _ => None,
                })
                .collect(),
            Self::ExternIdp(e) => e
                .items
                .iter()
                .filter_map(|it| match it {
                    ExternIdpItem::Attr(a) => Some(a),
                    _ => None,
                })
                .collect(),
            Self::Group(g) => g.roles_attrs.iter().collect(),
            Self::RoleBody(r) => r.composite_attr.iter().collect(),
            Self::AccessGate(ag) => ag.attrs.iter().collect(),
            Self::Gate(g) => g.options.iter().collect(),
            Self::Ldap(l) => l.attrs.iter().collect(),
            Self::UserProfile(up) => up.attrs.iter().collect(),
            Self::Localization(loc) => loc.attrs.iter().collect(),
            Self::Authorization(az) => az.attrs.iter().collect(),
            Self::NamedBlock(_, b) => b.attrs.iter().collect(),
            Self::BlockAttrs(_, b) => b.attrs.iter().collect(),
            Self::RequiredAction(ra) => ra.attrs.iter().collect(),
            Self::Migration(_, m) => m.attrs.iter().collect(),
            Self::File(_)
            | Self::ExternClaim
            | Self::Flow
            | Self::FlowTemplate(_)
            | Self::Subflow
            | Self::Roles => Vec::new(),
        }
    }

    /// Direct child block kinds already declared inside this block.
    pub(crate) fn defined_child_blocks(self) -> BTreeSet<BlockKind> {
        let mut out = BTreeSet::new();
        match self {
            Self::File(file) => {
                for item in &file.items {
                    match &item.value {
                        TopItem::Provider(_) => {
                            out.insert(BlockKind::Provider);
                        }
                        TopItem::Realm(_) => {
                            out.insert(BlockKind::Realm);
                        }
                        TopItem::Moved(_) => {
                            out.insert(BlockKind::Moved);
                        }
                        TopItem::Import(_) => {
                            out.insert(BlockKind::Import);
                        }
                        TopItem::Hcl(_) => {
                            out.insert(BlockKind::Hcl);
                        }
                        _ => {}
                    }
                }
            }
            Self::Realm(r) => collect_realm_child_blocks(&r.items, &mut out),
            Self::RealmTemplate(t) => collect_realm_child_blocks(&t.items, &mut out),
            Self::Client(c) => collect_client_child_blocks(&c.items, &mut out),
            Self::ClientTemplate(t) => collect_client_child_blocks(&t.items, &mut out),
            Self::ClientScope(cs) => collect_client_child_blocks(&cs.items, &mut out),
            Self::Ldap(l) if l.sync_groups.is_some() => {
                out.insert(BlockKind::SyncGroups);
            }
            _ => {}
        }
        out
    }
}

/// Ancestor stack from file root to the innermost AST block containing `offset`.
pub(crate) struct AstAncestors<'a> {
    pub(super) nodes: Vec<AstNode<'a>>,
}

impl<'a> AstAncestors<'a> {
    pub(crate) fn innermost(&self) -> AstNode<'a> {
        *self
            .nodes
            .last()
            .expect("AstAncestors always contains at least AstNode::File")
    }

    pub(crate) fn block_kind(&self) -> Option<BlockKind> {
        self.innermost().block_kind()
    }

    pub(crate) fn enclosing_realm(&self) -> Option<&'a str> {
        self.nodes.iter().rev().find_map(|n| match n {
            AstNode::Realm(r) => Some(r.name.value.as_str()),
            _ => None,
        })
    }

    pub(crate) fn enclosing_client(&self) -> Option<(&'a str, Option<ClientArchetype>)> {
        self.nodes.iter().rev().find_map(|n| match n {
            AstNode::Client(c) => {
                let arch = c
                    .bases
                    .iter()
                    .find_map(|b| ClientArchetype::parse(&b.value));
                Some((c.id.value.as_str(), arch))
            }
            _ => None,
        })
    }

    pub(crate) fn enclosing_idp_extern_source(&self) -> Option<&'a str> {
        self.nodes.iter().rev().find_map(|n| match n {
            AstNode::Idp(idp) => match &idp.origin {
                IdpOrigin::ExternIdp(name) => Some(name.value.as_str()),
                IdpOrigin::Realm(_) => None,
            },
            _ => None,
        })
    }

    pub(crate) fn enclosing_idp_realm_source(&self) -> Option<&'a str> {
        self.nodes.iter().rev().find_map(|n| match n {
            AstNode::Idp(idp) => match &idp.origin {
                IdpOrigin::Realm(p) if p.segments.len() >= 2 => Some(p.segments[1].value.as_str()),
                _ => None,
            },
            _ => None,
        })
    }

    pub(crate) fn enclosing_flow_params(&self) -> Vec<String> {
        self.nodes
            .iter()
            .rev()
            .find_map(|n| match n {
                AstNode::FlowTemplate(ft) => {
                    Some(ft.params.iter().map(|p| p.value.clone()).collect())
                }
                _ => None,
            })
            .unwrap_or_default()
    }

    /// Collect `default_scopes` and `optional_scopes` items already declared on the innermost block.
    pub(crate) fn scope_list_items(&self) -> (BTreeSet<String>, BTreeSet<String>) {
        let mut defaults = BTreeSet::new();
        let mut optionals = BTreeSet::new();
        for attr in self.innermost().attrs() {
            if !matches!(attr.op, AssignOp::Set | AssignOp::Append) {
                continue;
            }
            let target = match ClientAttr::from_path(&attr.path) {
                Some(ClientAttr::DefaultScopes) => &mut defaults,
                Some(ClientAttr::OptionalScopes) => &mut optionals,
                _ => continue,
            };
            if let Expr::List(items) = &attr.value.value {
                for it in items {
                    if let Expr::Path(p) = &it.value {
                        target.insert(p.as_dotted());
                    }
                }
            }
        }
        (defaults, optionals)
    }

    /// If `offset` lies on the RHS of an attribute assignment in the innermost block
    /// (either inside `[...]` or on the same line after `=`/`+=`/`-=`), return
    /// `(attr, in_list, existing_list_items)`.
    pub(crate) fn active_assign_rhs(
        &self,
        text: &str,
        offset: usize,
    ) -> Option<(&'a Attr, bool, BTreeSet<String>)> {
        let pos = offset.min(text.len());
        let mut best_line_attr: Option<&'a Attr> = None;

        for attr in self.innermost().attrs() {
            if pos < attr.op_span.end {
                continue;
            }
            if let Expr::List(items) = &attr.value.value
                && in_bracket_list(text, attr.value.span, pos)
            {
                let mut existing = BTreeSet::new();
                for it in items {
                    if it.span.end < pos
                        && let Some(s) = expr_list_item_text(&it.value)
                    {
                        existing.insert(s);
                    }
                }
                return Some((attr, true, existing));
            }
            let between = &text[attr.op_span.end.min(text.len())..pos];
            if !between.contains('\n') {
                best_line_attr = Some(attr);
            }
        }

        best_line_attr.map(|a| (a, false, BTreeSet::new()))
    }
}

/// Return the innermost [`BlockKind`] enclosing `offset` according to the parsed AST.
pub(crate) fn enclosing_block_kind(ast: &FileAst, text: &str, offset: usize) -> Option<BlockKind> {
    ancestors_at(ast, text, offset).block_kind()
}

/// If `offset` lies inside a list-valued attribute assignment (`attr = [..., <offset>]`),
/// return that attribute's AST node.
pub(crate) fn enclosing_list_attr<'a>(
    ast: &'a FileAst,
    text: &str,
    offset: usize,
) -> Option<&'a Attr> {
    let ancestors = ancestors_at(ast, text, offset);
    let (attr, in_list, _) = ancestors.active_assign_rhs(text, offset)?;
    in_list.then_some(attr)
}

fn expr_list_item_text(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) => Some(p.as_dotted()),
        Expr::String(s) => Some(s.clone()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Single-line cursor helpers (partial tokens not yet represented in the AST)
// ---------------------------------------------------------------------------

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

/// Return true when the identifier at `offset` is immediately followed by `=`, `+=`, or `-=`.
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
