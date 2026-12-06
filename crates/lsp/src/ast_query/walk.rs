//! AST traversal and span containment helpers backing [`super::ancestors_at`] and [`super::in_raw_hcl`].

use std::collections::BTreeSet;

use realmspec_hir::BlockKind;
use realmspec_source::Span;
use realmspec_syntax::ast::*;

use super::{AstAncestors, AstNode};

/// Walk `ast` to find the chain of enclosing blocks whose `{ ... }` body contains `offset`.
pub(crate) fn ancestors_at<'a>(ast: &'a FileAst, text: &str, offset: usize) -> AstAncestors<'a> {
    let pos = offset.min(text.len());
    let mut nodes = vec![AstNode::File(ast)];
    for item in &ast.items {
        if !in_body(text, item.span, pos) {
            continue;
        }
        match &item.value {
            TopItem::Provider(p) => nodes.push(AstNode::Provider(p)),
            TopItem::ExternIdp(e) => nodes.push(AstNode::ExternIdp(e)),
            TopItem::ExternClaim(_) => nodes.push(AstNode::ExternClaim),
            TopItem::RealmTemplate(t) => {
                nodes.push(AstNode::RealmTemplate(t));
                walk_realm_items(&t.items, text, pos, &mut nodes);
            }
            TopItem::ClientTemplate(t) => {
                nodes.push(AstNode::ClientTemplate(t));
                walk_client_items(&t.items, text, pos, &mut nodes);
            }
            TopItem::FlowTemplate(ft) => {
                nodes.push(AstNode::FlowTemplate(ft));
                walk_flow_steps(&ft.steps, text, pos, &mut nodes);
            }
            TopItem::Realm(r) => {
                nodes.push(AstNode::Realm(r));
                walk_realm_items(&r.items, text, pos, &mut nodes);
            }
            TopItem::Moved(m) => nodes.push(AstNode::Migration(BlockKind::Moved, m)),
            TopItem::Import(m) => nodes.push(AstNode::Migration(BlockKind::Import, m)),
            TopItem::Var(_) | TopItem::Let(_) | TopItem::ExternScope(_) | TopItem::Hcl(_) => {}
        }
        break;
    }
    AstAncestors { nodes }
}

/// Return true if `offset` lies inside any raw `hcl { ... }` or `hcl_resource { ... }` block.
pub(crate) fn in_raw_hcl(ast: &FileAst, text: &str, offset: usize) -> bool {
    let pos = offset.min(text.len());
    for item in &ast.items {
        if pos < item.span.start || pos > item.span.end {
            continue;
        }
        match &item.value {
            TopItem::Hcl(h) => return in_body(text, h.span, pos),
            TopItem::Realm(r) => return realm_items_in_raw_hcl(&r.items, text, pos),
            TopItem::RealmTemplate(t) => return realm_items_in_raw_hcl(&t.items, text, pos),
            TopItem::ClientTemplate(t) => return client_items_in_raw_hcl(&t.items, text, pos),
            _ => {}
        }
    }
    false
}

fn realm_items_in_raw_hcl(items: &[RealmItem], text: &str, pos: usize) -> bool {
    for item in items {
        match item {
            RealmItem::Hcl(h) | RealmItem::HclResource(h) if in_body(text, h.span, pos) => {
                return true;
            }
            RealmItem::Client(c)
                if pos >= c.span.start
                    && pos <= c.span.end
                    && client_items_in_raw_hcl(&c.items, text, pos) =>
            {
                return true;
            }
            RealmItem::ClientScope(cs)
                if pos >= cs.span.start
                    && pos <= cs.span.end
                    && client_items_in_raw_hcl(&cs.items, text, pos) =>
            {
                return true;
            }
            RealmItem::Idp(idp) if pos >= idp.span.start && pos <= idp.span.end => {
                for it in &idp.items {
                    if let IdpItem::Hcl(h) = it
                        && in_body(text, h.span, pos)
                    {
                        return true;
                    }
                }
            }
            RealmItem::Group(g)
                if pos >= g.span.start && pos <= g.span.end && group_in_raw_hcl(g, text, pos) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn client_items_in_raw_hcl(items: &[ClientItem], text: &str, pos: usize) -> bool {
    items
        .iter()
        .any(|it| matches!(it, ClientItem::Hcl(h) if in_body(text, h.span, pos)))
}

fn group_in_raw_hcl(g: &GroupDecl, text: &str, pos: usize) -> bool {
    g.hcl_blocks.iter().any(|h| in_body(text, h.span, pos))
        || g.children
            .iter()
            .any(|c| pos >= c.span.start && pos <= c.span.end && group_in_raw_hcl(c, text, pos))
}

fn walk_realm_items<'a>(
    items: &'a [RealmItem],
    text: &str,
    pos: usize,
    nodes: &mut Vec<AstNode<'a>>,
) {
    for item in items {
        match item {
            RealmItem::Section { kind, block } if in_body(text, block.span, pos) => {
                nodes.push(AstNode::BlockAttrs((*kind).into(), block));
            }
            RealmItem::Roles(rb) if in_body(text, rb.span, pos) => {
                nodes.push(AstNode::Roles);
                for r in &rb.roles {
                    if in_body(text, r.span, pos) {
                        nodes.push(AstNode::RoleBody(r));
                        break;
                    }
                }
            }
            RealmItem::Group(g) if in_body(text, g.span, pos) => {
                walk_group(g, text, pos, nodes);
            }
            RealmItem::Client(c) if in_body(text, c.span, pos) => {
                nodes.push(AstNode::Client(c));
                walk_client_items(&c.items, text, pos, nodes);
            }
            RealmItem::ClientScope(cs) if in_body(text, cs.span, pos) => {
                nodes.push(AstNode::ClientScope(cs));
                walk_client_items(&cs.items, text, pos, nodes);
            }
            RealmItem::Flow(f) if in_body(text, f.span, pos) => {
                nodes.push(AstNode::Flow);
                walk_flow_steps(&f.steps, text, pos, nodes);
            }
            RealmItem::RequiredAction(ra) if in_body(text, ra.span, pos) => {
                nodes.push(AstNode::RequiredAction(ra));
            }
            RealmItem::UserProfile(up) if in_body(text, up.span, pos) => {
                nodes.push(AstNode::UserProfile(up));
                for a in &up.attributes {
                    if in_body(text, a.span, pos) {
                        nodes.push(AstNode::NamedBlock(BlockKind::UserProfileAttribute, a));
                        break;
                    }
                }
            }
            RealmItem::Localization(loc) if in_body(text, loc.span, pos) => {
                nodes.push(AstNode::Localization(loc));
                for l in &loc.locales {
                    if in_body(text, l.span, pos) {
                        nodes.push(AstNode::NamedBlock(BlockKind::Locale, l));
                        break;
                    }
                }
            }
            RealmItem::Organization(o) if in_body(text, o.span, pos) => {
                nodes.push(AstNode::NamedBlock(BlockKind::Organization, o));
            }
            RealmItem::Ldap(l) if in_body(text, l.span, pos) => {
                nodes.push(AstNode::Ldap(l));
                if let Some(sg) = &l.sync_groups
                    && in_body(text, sg.span, pos)
                {
                    nodes.push(AstNode::BlockAttrs(BlockKind::SyncGroups, sg));
                }
            }
            RealmItem::User(u) if in_body(text, u.span, pos) => {
                nodes.push(AstNode::NamedBlock(BlockKind::User, u));
            }
            RealmItem::AccessGate(ag) if in_body(text, ag.span, pos) => {
                nodes.push(AstNode::AccessGate(ag));
                for entry in &ag.entries {
                    if in_body(text, entry.span, pos) {
                        nodes.push(AstNode::Gate(entry));
                        break;
                    }
                }
            }
            RealmItem::Idp(idp) if in_body(text, idp.span, pos) => {
                nodes.push(AstNode::Idp(idp));
            }
            RealmItem::Moved(m) if in_body(text, m.span, pos) => {
                nodes.push(AstNode::Migration(BlockKind::Moved, m));
            }
            RealmItem::Import(m) if in_body(text, m.span, pos) => {
                nodes.push(AstNode::Migration(BlockKind::Import, m));
            }
            _ => continue,
        }
        return;
    }
}

fn walk_client_items<'a>(
    items: &'a [ClientItem],
    text: &str,
    pos: usize,
    nodes: &mut Vec<AstNode<'a>>,
) {
    for item in items {
        match item {
            ClientItem::Roles(rb) if in_body(text, rb.span, pos) => {
                nodes.push(AstNode::Roles);
                for r in &rb.roles {
                    if in_body(text, r.span, pos) {
                        nodes.push(AstNode::RoleBody(r));
                        break;
                    }
                }
                return;
            }
            ClientItem::Authorization(az) if in_body(text, az.span, pos) => {
                nodes.push(AstNode::Authorization(az));
                for r in &az.resources {
                    if in_body(text, r.span, pos) {
                        nodes.push(AstNode::NamedBlock(BlockKind::Resource, r));
                        return;
                    }
                }
                for p in &az.role_policies {
                    if in_body(text, p.span, pos) {
                        nodes.push(AstNode::NamedBlock(BlockKind::RolePolicy, p));
                        return;
                    }
                }
                for p in &az.permissions {
                    if in_body(text, p.span, pos) {
                        nodes.push(AstNode::NamedBlock(BlockKind::Permission, p));
                        return;
                    }
                }
                return;
            }
            _ => {}
        }
    }
}

fn walk_group<'a>(g: &'a GroupDecl, text: &str, pos: usize, nodes: &mut Vec<AstNode<'a>>) {
    nodes.push(AstNode::Group(g));
    for child in &g.children {
        if in_body(text, child.span, pos) {
            walk_group(child, text, pos, nodes);
            return;
        }
    }
}

fn walk_flow_steps<'a>(
    steps: &'a [FlowStep],
    text: &str,
    pos: usize,
    nodes: &mut Vec<AstNode<'a>>,
) {
    for step in steps {
        if let FlowStep::Subflow {
            steps: inner, span, ..
        } = step
            && in_body(text, *span, pos)
        {
            nodes.push(AstNode::Subflow);
            walk_flow_steps(inner, text, pos, nodes);
            return;
        }
    }
}

pub(super) fn realm_item_attrs(items: &[RealmItem]) -> Vec<&Attr> {
    items
        .iter()
        .filter_map(|it| match it {
            RealmItem::Attr(a) => Some(a),
            _ => None,
        })
        .collect()
}

pub(super) fn client_item_attrs(items: &[ClientItem]) -> Vec<&Attr> {
    items
        .iter()
        .filter_map(|it| match it {
            ClientItem::Attr(a) => Some(a),
            _ => None,
        })
        .collect()
}

pub(super) fn collect_realm_child_blocks(items: &[RealmItem], out: &mut BTreeSet<BlockKind>) {
    for item in items {
        let kind = match item {
            RealmItem::Section { kind, .. } => (*kind).into(),
            RealmItem::Roles(_) => BlockKind::Roles,
            RealmItem::Group(_) => BlockKind::Group,
            RealmItem::Client(_) => BlockKind::Client,
            RealmItem::ClientScope(_) => BlockKind::ClientScope,
            RealmItem::Flow(_) => BlockKind::Flow,
            RealmItem::RequiredAction(_) => BlockKind::RequiredAction,
            RealmItem::UserProfile(_) => BlockKind::UserProfile,
            RealmItem::Localization(_) => BlockKind::Localization,
            RealmItem::Organization(_) => BlockKind::Organization,
            RealmItem::Ldap(_) => BlockKind::Ldap,
            RealmItem::User(_) => BlockKind::User,
            RealmItem::AccessGate(_) => BlockKind::AccessGate,
            RealmItem::Idp(_) => BlockKind::Idp,
            RealmItem::Moved(_) => BlockKind::Moved,
            RealmItem::Import(_) => BlockKind::Import,
            RealmItem::Hcl(_) => BlockKind::Hcl,
            RealmItem::HclResource(_) => BlockKind::HclResource,
            RealmItem::Let(_) | RealmItem::Attr(_) => continue,
        };
        out.insert(kind);
    }
}

pub(super) fn collect_client_child_blocks(items: &[ClientItem], out: &mut BTreeSet<BlockKind>) {
    for item in items {
        let kind = match item {
            ClientItem::Roles(_) => BlockKind::Roles,
            ClientItem::Authorization(_) => BlockKind::Authorization,
            ClientItem::Hcl(_) => BlockKind::Hcl,
            ClientItem::Attr(_) | ClientItem::Map(_) => continue,
        };
        out.insert(kind);
    }
}

/// True if `pos` lies inside the `{ ... }` body of a node with `span`.
fn in_body(text: &str, span: Span, pos: usize) -> bool {
    if span.is_dummy() || pos < span.start || pos > span.end {
        return false;
    }
    let Some(lbrace) = find_first_lbrace(text, span.start, span.end) else {
        return false;
    };
    if pos <= lbrace {
        return false;
    }
    let closed_by_rbrace = text.as_bytes().get(span.end.saturating_sub(1)) == Some(&b'}');
    if closed_by_rbrace {
        pos < span.end
    } else {
        pos <= span.end
    }
}

/// True if `pos` lies inside a `[ ... ]` list expression span.
pub(super) fn in_bracket_list(text: &str, span: Span, pos: usize) -> bool {
    if span.is_dummy() || pos <= span.start || pos > span.end {
        return false;
    }
    let closed_by_rbracket = text.as_bytes().get(span.end.saturating_sub(1)) == Some(&b']');
    if closed_by_rbracket {
        pos < span.end
    } else {
        pos <= span.end
    }
}

/// Find the byte index of the first `{` in `text[start..end]` outside string literals and comments.
fn find_first_lbrace(text: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let end = end.min(bytes.len());
    let mut i = start.min(end);
    let mut in_str = false;
    let mut escaped = false;
    while i < end {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if in_str {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < end && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'{' {
            return Some(i);
        }
        i += 1;
    }
    None
}
