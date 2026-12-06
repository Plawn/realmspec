//! Dotted reference path completions (`auth.`, `cond.`, `var.`, `realm.`, `role.`, `client.`,
//! `client.<id>.role.`, `group.`, `flow.`, `builtin.`, `<extern_idp>.group.`, `<extern_claim>.`).

use std::collections::BTreeSet;

use realmspec_hir::catalogue::{AUTHENTICATORS, AuthenticatorSpec};
use realmspec_hir::{AttrType, Realm, VarType, lookup_attr_doc};

use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

/// Built-in Keycloak client roles for `builtin.<client>.<role>` completion.
#[rustfmt::skip]
pub(crate) const BUILTIN_CLIENTS: &[(&str, &str, &[&str])] = &[
    ("realm-management", "Keycloak realm administration built-in client", &[
        "realm-admin", "manage-realm", "view-realm", "manage-users", "view-users",
        "query-users", "manage-clients", "view-clients", "query-clients", "create-client",
        "manage-events", "view-events", "manage-identity-providers", "view-identity-providers",
        "manage-authorization", "view-authorization", "impersonation", "query-groups", "query-realms",
    ]),
    ("account", "Keycloak Account Console built-in client", &[
        "manage-account", "manage-account-links", "view-profile", "delete-account",
        "view-applications", "view-consent", "manage-consent", "view-groups",
    ]),
    ("broker", "Keycloak Identity Broker built-in client", &["read-token"]),
    ("security-admin-console", "Keycloak Admin Console built-in client", &["admin"]),
];

/// Handle completion after a dotted qualifier (works both immediately after `.` and mid-word).
/// Returns `true` if the qualifier was recognized and handled.
pub(crate) fn complete_dotted_path(
    env: &CompletionEnv<'_>,
    qual: &[String],
    out: &mut CompletionList,
) -> bool {
    let q: Vec<&str> = qual.iter().map(String::as_str).collect();
    match q.as_slice() {
        ["auth"] | ["cond"] => {
            let ns = format!("{}.", q[0]);
            for spec in AUTHENTICATORS {
                if let Some(short) = spec.dsl_path.strip_prefix(&ns) {
                    out.add(
                        short,
                        CompletionItemKind::FUNCTION,
                        0,
                        Some(format!("Keycloak `{}`", spec.keycloak_id)),
                        Some(format_authenticator_doc(spec)),
                        authenticator_snippet(short, spec),
                        false,
                    );
                }
            }
            true
        }

        ["var"] => {
            complete_var_names(env, out);
            true
        }

        ["let"] => {
            complete_let_names(env, out);
            true
        }

        ["var", vname] => {
            let Some(v) = env.program.variables.get(*vname) else {
                return false;
            };
            if !v.var_type.is_map() {
                return false;
            }
            let mut seen = BTreeSet::new();
            if let Some(cid) = env.ctx.enclosing_client.as_deref() {
                seen.insert(cid.to_string());
                out.add(
                    cid,
                    CompletionItemKind::PROPERTY,
                    0,
                    Some(format!("current client ID in `var.{vname}`")),
                    None,
                    None,
                    true,
                );
            }
            for k in &v.required_keys {
                if seen.insert(k.clone()) {
                    out.simple(
                        k,
                        CompletionItemKind::PROPERTY,
                        0,
                        Some(format!("key of `var.{vname}`")),
                        None,
                    );
                }
            }
            for r in env.program.realms.values() {
                for c in r.clients.values() {
                    if !c.public && seen.insert(c.id.to_string()) {
                        out.simple(
                            c.id.as_str(),
                            CompletionItemKind::PROPERTY,
                            1,
                            Some(format!("client ID in realm `{}`", r.name)),
                            c.name.clone(),
                        );
                    }
                }
            }
            true
        }

        ["realm"] => {
            let in_idp_from = env
                .ctx
                .prefix_before_partial
                .trim_start()
                .starts_with("idp ");
            for r in env.program.realms.values() {
                let is_self = env.ctx.enclosing_realm.as_deref() == Some(r.name.as_str());
                let tier = if in_idp_from && is_self { 2 } else { 0 };
                out.simple(
                    r.name.as_str(),
                    CompletionItemKind::MODULE,
                    tier,
                    Some(r.display_name.clone().unwrap_or_else(|| "realm".into())),
                    None,
                );
            }
            true
        }

        ["realm", rname] => {
            if !env.program.realms.contains_key(*rname) {
                return false;
            }
            out.simple(
                "client",
                CompletionItemKind::KEYWORD,
                0,
                Some(format!("clients in realm `{rname}`")),
                None,
            );
            out.simple(
                "group",
                CompletionItemKind::KEYWORD,
                0,
                Some(format!("groups in realm `{rname}`")),
                None,
            );
            true
        }

        ["realm", rname, "client"] => {
            let Some(r) = env.program.realms.get(*rname) else {
                return false;
            };
            let prefer_broker = env
                .ctx
                .assign_rhs
                .as_ref()
                .is_some_and(|a| a.attr == "broker_client");
            for c in r.clients.values() {
                let kind_label = client_kind_label(c.is_broker, c.public);
                let tier = if prefer_broker && c.is_broker { 0 } else { 1 };
                out.add(
                    c.id.as_str(),
                    CompletionItemKind::CLASS,
                    tier,
                    Some(format!("{kind_label} client in `{}`", r.name)),
                    c.name.clone(),
                    None,
                    prefer_broker && c.is_broker,
                );
            }
            true
        }

        ["realm", rname, "group", rest @ ..] => {
            let Some(r) = env.program.realms.get(*rname) else {
                return false;
            };
            complete_groups_in_realms(env, &[r], rest, Some(*rname), out);
            true
        }

        ["role"] => {
            for r in &env.target_realms {
                for role in r.roles.values() {
                    if !is_already_in_list(env, &format!("role.{}", role.name)) {
                        out.simple(
                            role.name.as_str(),
                            CompletionItemKind::ENUM_MEMBER,
                            0,
                            Some(format!("realm `{}` role", r.name)),
                            role.description.clone(),
                        );
                    }
                }
            }
            true
        }

        ["client"] => {
            for r in &env.target_realms {
                for c in r.clients.values() {
                    let kind_label = client_kind_label(c.is_broker, c.public);
                    out.simple(
                        c.id.as_str(),
                        CompletionItemKind::CLASS,
                        0,
                        Some(format!("{kind_label} client in `{}`", r.name)),
                        c.name.clone(),
                    );
                }
                for sc in r.saml_clients.values() {
                    out.simple(
                        sc.id.as_str(),
                        CompletionItemKind::CLASS,
                        1,
                        Some(format!("SAML client in `{}`", r.name)),
                        sc.name.clone(),
                    );
                }
            }
            true
        }

        ["client", cid] => {
            let has_roles = env
                .target_realms
                .iter()
                .filter_map(|r| r.clients.get(*cid))
                .any(|c| !c.roles.is_empty());
            if has_roles {
                out.add(
                    "role",
                    CompletionItemKind::KEYWORD,
                    0,
                    Some(format!("client-scoped roles of `{cid}`")),
                    None,
                    None,
                    true,
                );
                return true;
            }
            false
        }

        ["client", cid, "role"] => {
            for r in &env.target_realms {
                if let Some(c) = r.clients.get(*cid) {
                    for role in c.roles.values() {
                        if !is_already_in_list(env, &format!("client.{cid}.role.{}", role.name)) {
                            out.simple(
                                role.name.as_str(),
                                CompletionItemKind::ENUM_MEMBER,
                                0,
                                Some(format!("client `{cid}` role in `{}`", r.name)),
                                role.description.clone(),
                            );
                        }
                    }
                }
            }
            true
        }

        ["group", rest @ ..] => {
            complete_groups_in_realms(env, &env.target_realms, rest, None, out);
            true
        }

        ["flow"] => {
            for r in &env.target_realms {
                for f in r.flows.values() {
                    out.simple(
                        f.alias.as_str(),
                        CompletionItemKind::FUNCTION,
                        0,
                        Some(format!("flow in `{}`", r.name)),
                        f.description.clone(),
                    );
                }
            }
            true
        }

        ["builtin"] => {
            for &(client_id, doc, _) in BUILTIN_CLIENTS {
                out.add(
                    client_id,
                    CompletionItemKind::CLASS,
                    0,
                    Some("built-in Keycloak client".to_string()),
                    Some(doc.to_string()),
                    None,
                    client_id == "realm-management",
                );
            }
            true
        }

        ["builtin", client_id] => {
            for &(cid, doc, roles) in BUILTIN_CLIENTS {
                if cid == *client_id {
                    for &role in roles {
                        if !is_already_in_list(env, &format!("builtin.{cid}.{role}")) {
                            out.simple(
                                role,
                                CompletionItemKind::ENUM_MEMBER,
                                if role == "realm-admin" { 0 } else { 1 },
                                Some(format!("built-in `{cid}` role")),
                                Some(doc.to_string()),
                            );
                        }
                    }
                    return true;
                }
            }
            false
        }

        ["extern"] => {
            out.add(
                "idp",
                CompletionItemKind::KEYWORD,
                0,
                Some("External IdP contracts (`extern.idp.<name>`)".into()),
                None,
                None,
                true,
            );
            true
        }

        ["extern", "idp"] => {
            for ext in env.program.extern_idps.values() {
                out.simple(
                    &ext.name,
                    CompletionItemKind::INTERFACE,
                    0,
                    Some(format!("extern idp : {}", ext.kind)),
                    ext.doc.clone(),
                );
            }
            true
        }

        ["extern", "idp", ext_name] => {
            if env
                .program
                .extern_idps
                .get(*ext_name)
                .is_some_and(|e| !e.groups.is_empty())
            {
                out.add(
                    "group",
                    CompletionItemKind::KEYWORD,
                    0,
                    Some(format!("groups in `extern idp {ext_name}`")),
                    None,
                    None,
                    true,
                );
                return true;
            }
            false
        }

        ["extern", "idp", ext_name, "group"] => {
            let Some(ext) = env.program.extern_idps.get(*ext_name) else {
                return false;
            };
            for gp in ext.groups.keys() {
                out.simple(
                    gp.replace('/', "."),
                    CompletionItemKind::STRUCT,
                    0,
                    Some(format!("group `/{gp}` in `extern idp {ext_name}`")),
                    None,
                );
            }
            true
        }

        ["idp"] => {
            for r in &env.target_realms {
                for idp in r.idps.values() {
                    out.simple(
                        idp.alias.as_str(),
                        CompletionItemKind::PROPERTY,
                        0,
                        Some(format!("OIDC IdP in `{}`", r.name)),
                        idp.display_name.clone(),
                    );
                }
                for idp in r.saml_idps.values() {
                    out.simple(
                        idp.alias.as_str(),
                        CompletionItemKind::PROPERTY,
                        0,
                        Some(format!("SAML IdP in `{}`", r.name)),
                        idp.display_name.clone(),
                    );
                }
            }
            true
        }

        ["resource"] => {
            let Some(authz) = super::values::enclosing_client_authz(env) else {
                return false;
            };
            for r in &authz.resources {
                if !is_already_in_list(env, &format!("resource.{}", r.name)) {
                    out.simple(
                        &r.name,
                        CompletionItemKind::PROPERTY,
                        0,
                        Some("authorization resource".into()),
                        None,
                    );
                }
            }
            true
        }

        ["policy"] => {
            let Some(authz) = super::values::enclosing_client_authz(env) else {
                return false;
            };
            for p in &authz.role_policies {
                if !is_already_in_list(env, &format!("policy.{}", p.name)) {
                    out.simple(
                        &p.name,
                        CompletionItemKind::INTERFACE,
                        0,
                        Some("authorization role_policy".into()),
                        None,
                    );
                }
            }
            true
        }

        // `<extern_claim>.<cursor>` -> typed enum values on an `extern claim`
        [alias] => {
            let idp_ext = env
                .ctx
                .enclosing_idp_extern_source
                .as_deref()
                .and_then(|e| env.program.extern_idps.get(e))
                .and_then(|e| e.claims.get(*alias));
            let Some(ext) = idp_ext.or_else(|| env.program.extern_claims.get(*alias)) else {
                return false;
            };
            if ext.values.is_empty() {
                return false;
            }
            for v in ext.values.values() {
                out.simple(
                    &v.name,
                    CompletionItemKind::ENUM_MEMBER,
                    0,
                    Some(format!("\"{}\"", v.wire_value)),
                    v.doc.clone(),
                );
            }
            true
        }

        _ => false,
    }
}

fn complete_groups_in_realms(
    env: &CompletionEnv<'_>,
    realms: &[&Realm],
    rest: &[&str],
    cross_realm: Option<&str>,
    out: &mut CompletionList,
) {
    let prefix = (!rest.is_empty()).then(|| format!("{}.", rest.join(".")));
    for r in realms {
        for g in r.groups.values() {
            let dotted = g.path.replace('/', ".");
            if let Some(pfx) = prefix.as_deref() {
                if let Some(sub) = dotted.strip_prefix(pfx) {
                    out.simple(
                        sub,
                        CompletionItemKind::STRUCT,
                        0,
                        Some(format!("group `/{}` in `{}`", g.path, r.name)),
                        None,
                    );
                }
            } else {
                let full = match cross_realm {
                    Some(rn) => format!("realm.{rn}.group.{dotted}"),
                    None => format!("group.{dotted}"),
                };
                if !is_already_in_list(env, &full) {
                    out.simple(
                        dotted,
                        CompletionItemKind::STRUCT,
                        0,
                        Some(format!("group `/{}` in `{}`", g.path, r.name)),
                        None,
                    );
                }
            }
        }
    }
}

/// Suggest in-scope `let.<name>` compile-time constants (realm-local first, then global).
pub(crate) fn complete_let_names(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    if let Some(realm) = env.current_realm() {
        for b in realm.lets.values() {
            out.simple(
                b.name.as_str(),
                CompletionItemKind::CONSTANT,
                0,
                Some(format!("= {} (realm)", b.value_preview)),
                b.doc.clone(),
            );
        }
    }
    for b in env.program.lets.values() {
        out.simple(
            b.name.as_str(),
            CompletionItemKind::CONSTANT,
            1,
            Some(format!("= {}", b.value_preview)),
            b.doc.clone(),
        );
    }
}

/// Suggest `var.<name>` members, prioritizing variables whose type matches the enclosing RHS attribute.
pub(crate) fn complete_var_names(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    let expected = env
        .ctx
        .assign_rhs
        .as_ref()
        .and_then(|a| {
            env.effective_block
                .and_then(|b| lookup_attr_doc(b, &a.attr))
        })
        .map(|s| s.ty);

    for v in env.program.variables.values() {
        let tier = match expected {
            Some(AttrType::Secret) => {
                if v.var_type.is_secret() || (v.var_type.is_map() && v.var_type.is_sensitive()) {
                    0
                } else {
                    2
                }
            }
            Some(AttrType::SecretMap) => {
                if v.var_type.is_map() && v.var_type.is_sensitive() {
                    0
                } else if v.var_type.is_map() {
                    1
                } else {
                    2
                }
            }
            Some(AttrType::Bool | AttrType::BoolExpr) => {
                if matches!(v.var_type, VarType::Bool) {
                    0
                } else {
                    2
                }
            }
            Some(AttrType::Url) => {
                if matches!(v.var_type, VarType::Url) {
                    0
                } else {
                    1
                }
            }
            Some(AttrType::Email) => {
                if matches!(v.var_type, VarType::Email) {
                    0
                } else {
                    1
                }
            }
            Some(AttrType::Duration(_)) => {
                if matches!(v.var_type, VarType::Duration) {
                    0
                } else {
                    2
                }
            }
            _ => 1,
        };
        out.simple(
            v.name.as_str(),
            CompletionItemKind::VARIABLE,
            tier,
            Some(v.var_type.display_dsl()),
            v.description.clone(),
        );
    }
}

pub(crate) fn client_kind_label(is_broker: bool, public: bool) -> &'static str {
    if is_broker {
        "broker"
    } else if public {
        "public"
    } else {
        "confidential"
    }
}

pub(crate) fn format_authenticator_doc(spec: &AuthenticatorSpec) -> String {
    if spec.params.is_empty() {
        return spec.doc.to_string();
    }
    let mut md = format!("{}\n\n**Parameters:**", spec.doc);
    for p in spec.params {
        md.push_str(&format!("\n- `{}` — {}", p.dsl_name, p.doc));
    }
    md
}

pub(crate) fn authenticator_snippet(short: &str, spec: &AuthenticatorSpec) -> Option<String> {
    if spec.params.is_empty() {
        return None;
    }
    match spec.dsl_path {
        "cond.user_role" => Some(format!(
            "{short}(role = ${{1:role.name}}, negate = ${{2|true,false|}})"
        )),
        "auth.deny" => Some(format!("{short}(message = \"${{1:Access denied}}\")")),
        "auth.idp_redirector" => Some(format!("{short}(default_provider = idp.${{1:alias}})")),
        "cond.user_attribute" => Some(format!(
            "{short}(attribute = \"${{1:attr}}\", value = \"${{2:expected}}\")"
        )),
        _ => None,
    }
}

fn is_already_in_list(env: &CompletionEnv<'_>, candidate: &str) -> bool {
    env.ctx
        .assign_rhs
        .as_ref()
        .is_some_and(|rhs| rhs.in_list && rhs.existing_list_items.contains(candidate))
}
