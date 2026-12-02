//! Dotted reference path completions (`auth.`, `cond.`, `var.`, `realm.`, `role.`, `client.`,
//! `client.<id>.role.`, `group.`, `flow.`, `builtin.`, `<extern_idp>.group.`, `<extern_claim>.`).

use std::collections::BTreeSet;

use realmspec_hir::catalogue::{AUTHENTICATORS, AuthenticatorSpec};

use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

/// Built-in Keycloak client roles for `builtin.<client>.<role>` completion.
pub(crate) const BUILTIN_CLIENTS: &[(&str, &str, &[&str])] = &[
    (
        "realm-management",
        "Keycloak realm administration built-in client",
        &[
            "realm-admin",
            "manage-realm",
            "view-realm",
            "manage-users",
            "view-users",
            "query-users",
            "manage-clients",
            "view-clients",
            "query-clients",
            "create-client",
            "manage-events",
            "view-events",
            "manage-identity-providers",
            "view-identity-providers",
            "manage-authorization",
            "view-authorization",
            "impersonation",
            "query-groups",
            "query-realms",
        ],
    ),
    (
        "account",
        "Keycloak Account Console built-in client",
        &[
            "manage-account",
            "manage-account-links",
            "view-profile",
            "delete-account",
            "view-applications",
            "view-consent",
            "manage-consent",
            "view-groups",
        ],
    ),
    (
        "broker",
        "Keycloak Identity Broker built-in client",
        &["read-token"],
    ),
    (
        "security-admin-console",
        "Keycloak Admin Console built-in client",
        &["admin"],
    ),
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
                        CompletionItemKind::Function,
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
            // Prioritize the enclosing client's own ID when inside a client block.
            if let Some(cid) = env.ctx.enclosing_client.as_deref() {
                seen.insert(cid.to_string());
                out.add(
                    cid,
                    CompletionItemKind::Property,
                    0,
                    Some(format!("current client ID in `var.{vname}`")),
                    None,
                    None,
                    true,
                );
            }
            for k in &v.required_keys {
                if seen.insert(k.clone()) {
                    out.add(
                        k,
                        CompletionItemKind::Property,
                        0,
                        Some(format!("key of `var.{vname}`")),
                        None,
                        None,
                        false,
                    );
                }
            }
            for r in env.program.realms.values() {
                for c in r.clients.values() {
                    if !c.public && seen.insert(c.id.to_string()) {
                        out.add(
                            c.id.as_str(),
                            CompletionItemKind::Property,
                            1,
                            Some(format!("client ID in realm `{}`", r.name)),
                            c.name.clone(),
                            None,
                            false,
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
                // Deprioritize the enclosing realm when writing `idp from realm.`
                let is_self = env.ctx.enclosing_realm.as_deref() == Some(r.name.as_str());
                let tier = if in_idp_from && is_self { 2 } else { 0 };
                out.add(
                    r.name.as_str(),
                    CompletionItemKind::Module,
                    tier,
                    Some(r.display_name.clone().unwrap_or_else(|| "realm".into())),
                    None,
                    None,
                    false,
                );
            }
            true
        }

        ["realm", rname] => {
            if !env.program.realms.contains_key(*rname) {
                return false;
            }
            out.add(
                "client",
                CompletionItemKind::Keyword,
                0,
                Some(format!("clients in realm `{rname}`")),
                None,
                None,
                false,
            );
            out.add(
                "group",
                CompletionItemKind::Keyword,
                0,
                Some(format!("groups in realm `{rname}`")),
                None,
                None,
                false,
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
                    CompletionItemKind::Class,
                    tier,
                    Some(format!("{kind_label} client in `{}`", r.name)),
                    c.name.clone(),
                    None,
                    prefer_broker && c.is_broker,
                );
            }
            true
        }

        ["realm", rname, "group"] => {
            let Some(r) = env.program.realms.get(*rname) else {
                return false;
            };
            for g in r.groups.values() {
                let dotted = g.path.replace('/', ".");
                if is_already_in_list(env, &format!("realm.{rname}.group.{dotted}")) {
                    continue;
                }
                out.add(
                    dotted,
                    CompletionItemKind::Struct,
                    0,
                    Some(format!("group `/{}` in `{}`", g.path, r.name)),
                    None,
                    None,
                    false,
                );
            }
            true
        }

        // Nested cross-realm group prefix: `realm.<r>.group.<parent>.<child>`
        ["realm", rname, "group", rest @ ..] if !rest.is_empty() => {
            let Some(r) = env.program.realms.get(*rname) else {
                return false;
            };
            let prefix = format!("{}.", rest.join("."));
            for g in r.groups.values() {
                let dotted = g.path.replace('/', ".");
                if let Some(sub) = dotted.strip_prefix(&prefix) {
                    out.add(
                        sub,
                        CompletionItemKind::Struct,
                        0,
                        Some(format!("group `/{}` in `{}`", g.path, r.name)),
                        None,
                        None,
                        false,
                    );
                }
            }
            true
        }

        ["role"] => {
            for r in &env.target_realms {
                for role in r.roles.values() {
                    if is_already_in_list(env, &format!("role.{}", role.name)) {
                        continue;
                    }
                    out.add(
                        role.name.as_str(),
                        CompletionItemKind::EnumMember,
                        0,
                        Some(format!("realm `{}` role", r.name)),
                        role.description.clone(),
                        None,
                        false,
                    );
                }
            }
            true
        }

        ["client"] => {
            for r in &env.target_realms {
                for c in r.clients.values() {
                    let kind_label = client_kind_label(c.is_broker, c.public);
                    out.add(
                        c.id.as_str(),
                        CompletionItemKind::Class,
                        0,
                        Some(format!("{kind_label} client in `{}`", r.name)),
                        c.name.clone(),
                        None,
                        false,
                    );
                }
                for sc in r.saml_clients.values() {
                    out.add(
                        sc.id.as_str(),
                        CompletionItemKind::Class,
                        1,
                        Some(format!("SAML client in `{}`", r.name)),
                        sc.name.clone(),
                        None,
                        false,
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
                    CompletionItemKind::Keyword,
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
                        if is_already_in_list(env, &format!("client.{cid}.role.{}", role.name)) {
                            continue;
                        }
                        out.add(
                            role.name.as_str(),
                            CompletionItemKind::EnumMember,
                            0,
                            Some(format!("client `{cid}` role in `{}`", r.name)),
                            role.description.clone(),
                            None,
                            false,
                        );
                    }
                }
            }
            true
        }

        ["group"] => {
            for r in &env.target_realms {
                for g in r.groups.values() {
                    let dotted = g.path.replace('/', ".");
                    if is_already_in_list(env, &format!("group.{dotted}")) {
                        continue;
                    }
                    out.add(
                        dotted,
                        CompletionItemKind::Struct,
                        0,
                        Some(format!("group `/{}` in `{}`", g.path, r.name)),
                        None,
                        None,
                        false,
                    );
                }
            }
            true
        }

        // Nested local group prefix: `group.<parent>.<child>`
        ["group", rest @ ..] if !rest.is_empty() => {
            let prefix = format!("{}.", rest.join("."));
            for r in &env.target_realms {
                for g in r.groups.values() {
                    let dotted = g.path.replace('/', ".");
                    if let Some(sub) = dotted.strip_prefix(&prefix) {
                        out.add(
                            sub,
                            CompletionItemKind::Struct,
                            0,
                            Some(format!("group `/{}` in `{}`", g.path, r.name)),
                            None,
                            None,
                            false,
                        );
                    }
                }
            }
            true
        }

        ["flow"] => {
            for r in &env.target_realms {
                for f in r.flows.values() {
                    out.add(
                        f.alias.as_str(),
                        CompletionItemKind::Function,
                        0,
                        Some(format!("flow in `{}`", r.name)),
                        f.description.clone(),
                        None,
                        false,
                    );
                }
            }
            true
        }

        ["builtin"] => {
            for &(client_id, doc, _) in BUILTIN_CLIENTS {
                out.add(
                    client_id,
                    CompletionItemKind::Class,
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
                        if is_already_in_list(env, &format!("builtin.{cid}.{role}")) {
                            continue;
                        }
                        out.add(
                            role,
                            CompletionItemKind::EnumMember,
                            if role == "realm-admin" { 0 } else { 1 },
                            Some(format!("built-in `{cid}` role")),
                            Some(doc.to_string()),
                            None,
                            false,
                        );
                    }
                    return true;
                }
            }
            false
        }

        // `extern.<cursor>` -> `idp`
        ["extern"] => {
            out.add(
                "idp",
                CompletionItemKind::Keyword,
                0,
                Some("External IdP contracts (`extern.idp.<name>`)".into()),
                None,
                None,
                true,
            );
            true
        }

        // `extern.idp.<cursor>` -> declared `extern idp` contracts
        ["extern", "idp"] => {
            for ext in env.program.extern_idps.values() {
                out.add(
                    &ext.name,
                    CompletionItemKind::Interface,
                    0,
                    Some(format!("extern idp : {}", ext.kind)),
                    ext.doc.clone(),
                    None,
                    false,
                );
            }
            true
        }

        // `extern.idp.<ext>.<cursor>` -> `group`
        ["extern", "idp", ext_name] => {
            if let Some(ext_idp) = env.program.extern_idps.get(*ext_name)
                && !ext_idp.groups.is_empty()
            {
                out.add(
                    "group",
                    CompletionItemKind::Keyword,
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

        // `extern.idp.<ext>.group.<cursor>` -> groups declared on `extern idp <ext>`
        ["extern", "idp", ext_name, "group"] => {
            let Some(ext) = env.program.extern_idps.get(*ext_name) else {
                return false;
            };
            for gp in ext.groups.keys() {
                out.add(
                    gp.replace('/', "."),
                    CompletionItemKind::Struct,
                    0,
                    Some(format!("group `/{gp}` in `extern idp {ext_name}`")),
                    None,
                    None,
                    false,
                );
            }
            true
        }

        // `idp.<cursor>` -> IdPs declared in current realm (e.g. `auth.idp_redirector(default_provider = idp.<alias>)`)
        ["idp"] => {
            for r in &env.target_realms {
                for idp in r.idps.values() {
                    out.simple(
                        idp.alias.as_str(),
                        CompletionItemKind::Property,
                        0,
                        Some(format!("OIDC IdP in `{}`", r.name)),
                        idp.display_name.clone(),
                    );
                }
                for idp in r.saml_idps.values() {
                    out.simple(
                        idp.alias.as_str(),
                        CompletionItemKind::Property,
                        0,
                        Some(format!("SAML IdP in `{}`", r.name)),
                        idp.display_name.clone(),
                    );
                }
            }
            true
        }

        // `resource.<cursor>` -> authorization resources on enclosing client
        ["resource"] => {
            if let Some(authz) = super::values::enclosing_client_authz(env) {
                for r in &authz.resources {
                    let full = format!("resource.{}", r.name);
                    if !is_already_in_list(env, &full) {
                        out.simple(
                            &r.name,
                            CompletionItemKind::Property,
                            0,
                            Some("authorization resource".into()),
                            None,
                        );
                    }
                }
                return true;
            }
            false
        }

        // `policy.<cursor>` -> authorization role_policies on enclosing client
        ["policy"] => {
            if let Some(authz) = super::values::enclosing_client_authz(env) {
                for p in &authz.role_policies {
                    let full = format!("policy.{}", p.name);
                    if !is_already_in_list(env, &full) {
                        out.simple(
                            &p.name,
                            CompletionItemKind::Interface,
                            0,
                            Some("authorization role_policy".into()),
                            None,
                        );
                    }
                }
                return true;
            }
            false
        }

        // `<extern_claim>.<cursor>` -> typed enum values on an `extern claim`
        [alias] => {
            let idp_ext = env
                .ctx
                .enclosing_idp_extern_source
                .as_deref()
                .and_then(|e| env.program.extern_idps.get(e))
                .and_then(|e| e.claims.get(*alias));
            let ext = idp_ext.or_else(|| env.program.extern_claims.get(*alias));
            if let Some(ext) = ext
                && !ext.values.is_empty()
            {
                for v in ext.values.values() {
                    out.add(
                        &v.name,
                        CompletionItemKind::EnumMember,
                        0,
                        Some(format!("\"{}\"", v.wire_value)),
                        v.doc.clone(),
                        None,
                        false,
                    );
                }
                return true;
            }
            false
        }

        _ => false,
    }
}

/// Suggest in-scope `let.<name>` compile-time constants (realm-local first, then global).
pub(crate) fn complete_let_names(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    if let Some(realm) = env.current_realm() {
        for b in realm.lets.values() {
            out.simple(
                b.name.as_str(),
                CompletionItemKind::Constant,
                0,
                Some(format!("= {} (realm)", b.value_preview)),
                b.doc.clone(),
            );
        }
    }
    for b in env.program.lets.values() {
        out.simple(
            b.name.as_str(),
            CompletionItemKind::Constant,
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
        .map(|a| expected_var_category(env.effective_block, &a.attr));

    for v in env.program.variables.values() {
        let tier = match expected {
            Some(VarCategory::Secret) => {
                if v.var_type.is_secret() || (v.var_type.is_map() && v.var_type.is_sensitive()) {
                    0
                } else {
                    2
                }
            }
            Some(VarCategory::SecretMap) => {
                if v.var_type.is_map() && v.var_type.is_sensitive() {
                    0
                } else if v.var_type.is_map() {
                    1
                } else {
                    2
                }
            }
            Some(VarCategory::Bool) => {
                if matches!(v.var_type, realmspec_hir::VarType::Bool) {
                    0
                } else {
                    2
                }
            }
            Some(VarCategory::Url) => {
                if matches!(v.var_type, realmspec_hir::VarType::Url) {
                    0
                } else {
                    1
                }
            }
            Some(VarCategory::Email) => {
                if matches!(v.var_type, realmspec_hir::VarType::Email) {
                    0
                } else {
                    1
                }
            }
            Some(VarCategory::Duration) => {
                if matches!(v.var_type, realmspec_hir::VarType::Duration) {
                    0
                } else {
                    2
                }
            }
            _ => 1,
        };
        out.add(
            v.name.as_str(),
            CompletionItemKind::Variable,
            tier,
            Some(v.var_type.display_dsl()),
            v.description.clone(),
            None,
            false,
        );
    }
}

#[derive(Debug, Clone, Copy)]
enum VarCategory {
    Secret,
    SecretMap,
    Bool,
    Url,
    Email,
    Duration,
    Any,
}

fn expected_var_category(block: Option<&str>, attr: &str) -> VarCategory {
    match (block, attr) {
        (_, "secret" | "password" | "bind_credential" | "initial_password") => VarCategory::Secret,
        (_, "client_secrets") => VarCategory::SecretMap,
        (_, "enforced" | "when" | "enabled") => VarCategory::Bool,
        (
            _,
            "url" | "issuer" | "root_url" | "base_url" | "admin_url" | "acs_url" | "sso_url"
            | "slo_url",
        ) => VarCategory::Url,
        (Some("themes"), "email") => VarCategory::Any,
        (_, "from" | "reply_to" | "email") => VarCategory::Email,
        (
            _,
            "access"
            | "session_idle"
            | "session_max"
            | "period"
            | "expiration"
            | "wait_increment"
            | "max_wait"
            | "min_quick_login_wait"
            | "failure_reset_time",
        ) => VarCategory::Duration,
        _ => VarCategory::Any,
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
