use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use realmspec_source::{Diagnostic, DiagnosticBag};

use crate::ids::{ClientId, RealmName, RoleName};
use crate::lower::LowerCtx;
use crate::model::{Realm, RoleRef, SymbolKind};

impl LowerCtx {
    pub(super) fn check_unused_externs(&mut self) {
        for sym in &self.program.symbols.symbols {
            let is_top_or_realm_extern = match sym.kind {
                SymbolKind::ExternIdp | SymbolKind::Let => true,
                SymbolKind::ExternScope | SymbolKind::ExternClaim => {
                    !sym.qualified_name.starts_with("extern.idp.")
                }
                _ => false,
            };
            if is_top_or_realm_extern && sym.references.is_empty() && !sym.def_span.is_dummy() {
                let label = match sym.kind {
                    SymbolKind::ExternScope => "extern scope",
                    SymbolKind::ExternClaim => "extern claim",
                    SymbolKind::ExternIdp => "extern idp",
                    SymbolKind::Let => "let binding",
                    _ => unreachable!(),
                };
                let short = sym
                    .qualified_name
                    .rsplit('.')
                    .next()
                    .unwrap_or(&sym.qualified_name);
                let ref_hint = match sym.kind {
                    SymbolKind::Let => format!("let.{short}"),
                    SymbolKind::ExternIdp => format!("extern.idp.{short}"),
                    _ => short.to_string(),
                };
                self.diags.push(
                    Diagnostic::warning(
                        "W402",
                        format!("{label} `{short}` is declared but never referenced"),
                        sym.def_span,
                    )
                    .with_help(format!(
                        "reference `{ref_hint}`, remove the unused `{label}`, or suppress with `// realmspec:allow(W402)`"
                    )),
                );
            }
        }
    }

    pub(super) fn check_unused_vars(&mut self) {
        // Collect all raw HCL blocks across the program so vars referenced only in raw HCL aren't flagged
        let mut raw_blocks: Vec<&str> = Vec::new();
        for blk in &self.program.hcl_blocks {
            raw_blocks.push(blk.as_str());
        }
        for realm in self.program.realms.values() {
            raw_blocks.extend(realm.hcl_blocks.iter().map(String::as_str));
            raw_blocks.extend(realm.hcl_resources.iter().map(String::as_str));
            for g in realm.groups.values() {
                raw_blocks.extend(g.hcl_blocks.iter().map(String::as_str));
            }
            for sc in realm.client_scopes.values() {
                raw_blocks.extend(sc.hcl_blocks.iter().map(String::as_str));
            }
            for c in realm.clients.values() {
                raw_blocks.extend(c.hcl_blocks.iter().map(String::as_str));
            }
            for sc in realm.saml_clients.values() {
                raw_blocks.extend(sc.hcl_blocks.iter().map(String::as_str));
            }
            for idp in realm.idps.values() {
                raw_blocks.extend(idp.hcl_blocks.iter().map(String::as_str));
            }
            for sidp in realm.saml_idps.values() {
                raw_blocks.extend(sidp.hcl_blocks.iter().map(String::as_str));
            }
        }

        for sym in &self.program.symbols.symbols {
            if sym.kind == SymbolKind::Var && sym.references.is_empty() && !sym.def_span.is_dummy()
            {
                let vname = sym
                    .qualified_name
                    .strip_prefix("var.")
                    .unwrap_or(&sym.qualified_name);
                if !raw_blocks.iter().any(|blk| contains_var_ref(blk, vname)) {
                    self.diags.push(
                        Diagnostic::warning(
                            "W401",
                            format!("variable `var.{vname}` is declared but never referenced"),
                            sym.def_span,
                        )
                        .with_help("remove the unused `var` declaration or suppress with `// realmspec:allow(W401)`"),
                    );
                }
            }
        }
    }

    pub(super) fn check_unused_realm_symbols(
        &mut self,
        realm_name: &RealmName,
        realm: &Realm,
        used_scopes: &BTreeSet<&str>,
        used_flows: &BTreeSet<&str>,
    ) {
        for (scope_name, scope) in &realm.client_scopes {
            if !scope.span.is_dummy() && !used_scopes.contains(scope_name.as_str()) {
                self.warn_help(
                    "W402",
                    format!(
                        "client_scope `{realm_name}/{scope_name}` is declared but never attached to any client's `default_scopes` or `optional_scopes`"
                    ),
                    scope.span,
                    "attach it to a client, remove it, or suppress with `// realmspec:allow(W402)`",
                );
            }
        }

        for (flow_alias, flow) in &realm.flows {
            if !flow.span.is_dummy() && !used_flows.contains(flow_alias.as_str()) {
                self.warn_help(
                    "W402",
                    format!(
                        "flow `{realm_name}/{flow_alias}` is declared but never bound via `flow_bindings`, `browser_flow`, or `first_broker_login_flow`"
                    ),
                    flow.span,
                    "bind it in `flow_bindings { ... }` or a client's `browser_flow`, or suppress with `// realmspec:allow(W402)`",
                );
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RoleNode {
    Realm(RoleName),
    Client(ClientId, RoleName),
}

impl fmt::Display for RoleNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Realm(r) => f.write_str(r.as_str()),
            Self::Client(cid, r) => f.write_str(&cid.role_expr(r)),
        }
    }
}

pub(super) fn check_composite_role_cycles(
    realm_name: &RealmName,
    realm: &Realm,
    diags: &mut DiagnosticBag,
) {
    let mut adj: BTreeMap<RoleNode, Vec<RoleNode>> = BTreeMap::new();
    let collect_children = |roles: &[RoleRef]| -> Vec<RoleNode> {
        roles
            .iter()
            .filter_map(|rr| match rr {
                RoleRef::RealmRole { name, .. } => Some(RoleNode::Realm(name.clone())),
                RoleRef::ClientRole {
                    client_id, name, ..
                } => Some(RoleNode::Client(client_id.clone(), name.clone())),
                RoleRef::BuiltinClientRole { .. } => None,
            })
            .collect()
    };

    for (name, role) in &realm.roles {
        let children = collect_children(&role.composite_roles);
        if !children.is_empty() {
            adj.insert(RoleNode::Realm(name.clone()), children);
        }
    }
    for (cid, client) in &realm.clients {
        for (name, role) in &client.roles {
            let children = collect_children(&role.composite_roles);
            if !children.is_empty() {
                adj.insert(RoleNode::Client(cid.clone(), name.clone()), children);
            }
        }
    }

    // 0 = unvisited, 1 = visiting (on stack), 2 = done
    let mut state: BTreeMap<RoleNode, u8> = BTreeMap::new();
    let mut stack: Vec<RoleNode> = Vec::new();
    let mut reported: BTreeSet<String> = BTreeSet::new();

    fn dfs(
        node: &RoleNode,
        adj: &BTreeMap<RoleNode, Vec<RoleNode>>,
        state: &mut BTreeMap<RoleNode, u8>,
        stack: &mut Vec<RoleNode>,
        cycles: &mut Vec<(RoleNode, Vec<String>)>,
    ) {
        state.insert(node.clone(), 1);
        stack.push(node.clone());
        if let Some(neighbors) = adj.get(node) {
            for next in neighbors {
                match state.get(next).copied().unwrap_or(0) {
                    1 => {
                        if let Some(pos) = stack.iter().position(|n| n == next) {
                            let mut path: Vec<String> =
                                stack[pos..].iter().map(ToString::to_string).collect();
                            path.push(next.to_string());
                            cycles.push((next.clone(), path));
                        }
                    }
                    0 => dfs(next, adj, state, stack, cycles),
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node.clone(), 2);
    }

    let mut cycles = Vec::new();
    let starts: Vec<RoleNode> = adj.keys().cloned().collect();
    for start in &starts {
        if state.get(start).copied().unwrap_or(0) == 0 {
            dfs(start, &adj, &mut state, &mut stack, &mut cycles);
        }
    }

    for (node, path) in cycles {
        let sig = path.join(" -> ");
        if reported.insert(sig.clone()) {
            let span = match &node {
                RoleNode::Realm(r) => realm.roles.get(r).map(|x| x.span),
                RoleNode::Client(cid, r) => realm
                    .clients
                    .get(cid)
                    .and_then(|c| c.roles.get(r))
                    .map(|x| x.span),
            }
            .unwrap_or(realm.span);
            diags.push(
                Diagnostic::error(
                    "E207",
                    format!("cyclic composite role in realm `{realm_name}`: `{sig}`"),
                    span,
                )
                .with_help(
                    "break the composite role cycle — Keycloak rejects circular role inheritance",
                ),
            );
        }
    }
}

/// Check if a raw HCL block contains an exact identifier reference `var.<vname>`
/// (ensuring `var.foobar` does not match `var.foo`).
fn contains_var_ref(haystack: &str, vname: &str) -> bool {
    let needle = format!("var.{vname}");
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(&needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !is_ident_char(bytes[idx - 1]);
        let after_idx = idx + needle.len();
        let after_ok = after_idx >= bytes.len() || !is_ident_char(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}
