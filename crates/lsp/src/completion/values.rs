//! Attribute RHS value completions and targeted string-enum completions.

use realmspec_hir::catalogue::BUILTIN_OIDC_SCOPES;
use realmspec_hir::{SymbolKind, VarType};

use super::cursor::AssignRhsContext;
use super::paths::{client_kind_label, complete_let_names, complete_var_names};
use super::schema_meta::{duration_presets_for_attr, enum_values_for_attr, is_bool_attr};
use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

const REQUIRED_ACTION_ALIASES: &[(&str, &str)] = &[
    ("CONFIGURE_TOTP", "Prompt user to configure TOTP/HOTP 2FA"),
    ("VERIFY_EMAIL", "Prompt user to verify their email address"),
    ("UPDATE_PASSWORD", "Prompt user to set a new password"),
    (
        "UPDATE_PROFILE",
        "Prompt user to review/update profile fields",
    ),
    (
        "TERMS_AND_CONDITIONS",
        "Require user to accept terms and conditions",
    ),
    (
        "webauthn-register",
        "Prompt user to register a WebAuthn 2FA security key",
    ),
    (
        "webauthn-register-passwordless",
        "Prompt user to register a passwordless WebAuthn passkey",
    ),
    (
        "VERIFY_PROFILE",
        "Verify user profile against User Profile schema",
    ),
    ("delete_account", "Allow user to delete their account"),
    ("update_user_locale", "Prompt user to pick preferred locale"),
];

const KEYCLOAK_EVENT_TYPES: &[&str] = &[
    "LOGIN",
    "LOGIN_ERROR",
    "LOGOUT",
    "LOGOUT_ERROR",
    "REGISTER",
    "REGISTER_ERROR",
    "CODE_TO_TOKEN",
    "CODE_TO_TOKEN_ERROR",
    "REFRESH_TOKEN",
    "REFRESH_TOKEN_ERROR",
    "CLIENT_LOGIN",
    "CLIENT_LOGIN_ERROR",
    "UPDATE_PASSWORD",
    "UPDATE_EMAIL",
    "UPDATE_TOTP",
    "REMOVE_TOTP",
    "VERIFY_EMAIL",
    "RESET_PASSWORD",
    "IDENTITY_PROVIDER_LOGIN",
    "IDENTITY_PROVIDER_FIRST_LOGIN",
];

/// Targeted completions inside quoted strings (returns nothing for free-form strings like `host = "..."`).
pub(crate) fn complete_inside_string(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    // 0. String interpolation `${let.<name>}` / `${var.<name>}`
    if let Some(interp) = active_string_interpolation(&env.ctx.line_prefix) {
        if interp.starts_with("let.") {
            complete_let_names(env, out);
        } else if interp.starts_with("var.") {
            complete_var_names(env, out);
        } else if !interp.contains('.') {
            if !env.program.lets.is_empty()
                || env.current_realm().is_some_and(|r| !r.lets.is_empty())
            {
                out.simple(
                    "let.",
                    CompletionItemKind::CONSTANT,
                    0,
                    Some("compile-time `let` constant".into()),
                    None,
                );
            }
            if !env.program.variables.is_empty() {
                out.simple(
                    "var.",
                    CompletionItemKind::VARIABLE,
                    1,
                    Some("OpenTofu input variable".into()),
                    None,
                );
            }
        }
        return;
    }

    let trimmed = env.ctx.line_prefix.trim_start();

    if is_in_required_action_name(trimmed) {
        for &(alias, doc) in REQUIRED_ACTION_ALIASES {
            out.simple(
                alias,
                CompletionItemKind::ENUM_MEMBER,
                0,
                Some("Keycloak required action".into()),
                Some(doc.into()),
            );
        }
        return;
    }

    if matches!(
        env.effective_block,
        Some("client" | "template_client" | "client_scope")
    ) && trimmed.starts_with("map user_property \"")
        && !trimmed.contains("->")
    {
        for &(prop, doc) in &[
            ("email", "User email address"),
            ("username", "User login username"),
            ("firstName", "User first name"),
            ("lastName", "User last name"),
        ] {
            out.simple(
                prop,
                CompletionItemKind::PROPERTY,
                0,
                Some("Keycloak user property".into()),
                Some(doc.into()),
            );
        }
        return;
    }

    let Some(rhs) = env.ctx.assign_rhs.as_ref() else {
        return;
    };

    match (env.effective_block, rhs.attr.as_str()) {
        (Some("events"), "listeners") => {
            for &(l, doc) in &[
                (
                    "jboss-logging",
                    "Log Keycloak events to server stdout/stderr",
                ),
                ("email", "Send email notifications for selected events"),
            ] {
                if !rhs.existing_list_items.contains(l) {
                    out.simple(
                        l,
                        CompletionItemKind::ENUM_MEMBER,
                        0,
                        Some("event listener".into()),
                        Some(doc.into()),
                    );
                }
            }
        }
        (Some("events"), "enabled_event_types") => {
            for &ev in KEYCLOAK_EVENT_TYPES {
                if !rhs.existing_list_items.contains(ev) {
                    out.simple(
                        ev,
                        CompletionItemKind::ENUM_MEMBER,
                        0,
                        Some("Keycloak event type".into()),
                        None,
                    );
                }
            }
        }
        (Some("attribute"), "required_for" | "view_by" | "edit_by") => {
            for &(role, doc) in &[
                ("user", "End users (Account Console / registration)"),
                ("admin", "Realm administrators"),
            ] {
                if !rhs.existing_list_items.contains(role) {
                    out.simple(
                        role,
                        CompletionItemKind::ENUM_MEMBER,
                        0,
                        Some("user profile permission role".into()),
                        Some(doc.into()),
                    );
                }
            }
        }
        _ => {}
    }
}

/// Complete typed attribute RHS values (`attr = <cursor>` or `attr = [..., <cursor>]`).
pub(crate) fn complete_assign_rhs(
    env: &CompletionEnv<'_>,
    rhs: &AssignRhsContext,
    out: &mut CompletionList,
) {
    let block = env.effective_block;
    let attr = rhs.attr.as_str();

    if matches!(attr, "default_scopes" | "optional_scopes") {
        complete_scope_values(env, rhs, out);
        return;
    }

    if block == Some("permission") && attr == "resources" {
        if let Some(authz) = enclosing_client_authz(env) {
            for r in &authz.resources {
                let full = format!("resource.{}", r.name);
                if !rhs.existing_list_items.contains(&full) {
                    out.simple(
                        full,
                        CompletionItemKind::PROPERTY,
                        0,
                        Some("authorization resource".into()),
                        None,
                    );
                }
            }
        }
        return;
    }

    if block == Some("permission") && attr == "policies" {
        if let Some(authz) = enclosing_client_authz(env) {
            for p in &authz.role_policies {
                let full = format!("policy.{}", p.name);
                if !rhs.existing_list_items.contains(&full) {
                    out.simple(
                        full,
                        CompletionItemKind::INTERFACE,
                        0,
                        Some("authorization role_policy".into()),
                        None,
                    );
                }
            }
        }
        return;
    }

    if matches!(block, Some("permission" | "resource")) && attr == "scopes" {
        if let Some(authz) = enclosing_client_authz(env) {
            for s in &authz.scopes {
                if !rhs.existing_list_items.contains(s) {
                    out.simple(
                        s,
                        CompletionItemKind::CONSTANT,
                        0,
                        Some("authorization scope".into()),
                        None,
                    );
                }
            }
        }
        return;
    }

    if matches!(
        attr,
        "roles" | "default_roles" | "service_account_roles" | "scope_mappings" | "composite"
    ) {
        complete_role_ref_values(env, rhs, out);
        return;
    }

    if matches!(attr, "groups" | "default_groups") {
        for r in &env.target_realms {
            for g in r.groups.values() {
                let full = format!("group.{}", g.path.replace('/', "."));
                if !rhs.existing_list_items.contains(&full) {
                    out.simple(
                        full,
                        CompletionItemKind::STRUCT,
                        0,
                        Some(format!("group `/{}` in `{}`", g.path, r.name)),
                        None,
                    );
                }
            }
        }
        return;
    }

    if attr == "allow_from_source_groups" {
        complete_source_group_values(env, rhs, out);
        return;
    }

    if attr == "broker_client" {
        complete_broker_client_values(env, out);
        return;
    }

    if attr == "audience" {
        if matches!(block, Some("client" | "template_client")) {
            out.add(
                "self",
                CompletionItemKind::KEYWORD,
                0,
                Some("Audience equal to this client's own ID".into()),
                Some(
                    "Adds an audience protocol mapper targeting this client's own `client_id`."
                        .into(),
                ),
                None,
                true,
            );
        }
        for r in &env.target_realms {
            for c in r.clients.values() {
                if env.ctx.enclosing_client.as_deref() == Some(c.id.as_str()) {
                    continue;
                }
                let kind_label = client_kind_label(c.is_broker, c.public);
                out.simple(
                    format!("client.{}", c.id),
                    CompletionItemKind::CLASS,
                    1,
                    Some(format!("{kind_label} client in `{}`", r.name)),
                    c.name.clone(),
                );
            }
        }
        return;
    }

    if attr == "browser_flow" || attr == "first_broker_login_flow" || block == Some("flow_bindings")
    {
        for r in &env.target_realms {
            for f in r.flows.values() {
                out.simple(
                    format!("flow.{}", f.alias),
                    CompletionItemKind::FUNCTION,
                    0,
                    Some(format!("flow in `{}`", r.name)),
                    f.description.clone(),
                );
            }
        }
        if matches!(attr, "first_broker_login_flow" | "first_broker_login") {
            out.simple(
                "\"first broker login\"",
                CompletionItemKind::VALUE,
                1,
                Some("built-in Keycloak flow".into()),
                Some("Default Keycloak first broker login flow.".into()),
            );
        }
        return;
    }

    if block == Some("access_gate") && attr == "flow_template" {
        for sym in &env.program.symbols.symbols {
            if sym.kind == SymbolKind::FlowTemplate {
                let short = sym
                    .qualified_name
                    .rsplit('.')
                    .next()
                    .unwrap_or(&sym.qualified_name);
                out.simple(
                    short,
                    CompletionItemKind::FUNCTION,
                    0,
                    Some("flow template".into()),
                    sym.doc.clone(),
                );
            }
        }
        return;
    }

    if attr == "client_secrets" {
        for v in env.program.variables.values() {
            if v.var_type.is_map() {
                let tier = if v.var_type.is_sensitive() { 0 } else { 1 };
                out.add(
                    format!("var.{}", v.name),
                    CompletionItemKind::VARIABLE,
                    tier,
                    Some(v.var_type.display_dsl()),
                    v.description.clone(),
                    None,
                    v.var_type.is_sensitive(),
                );
            }
        }
        return;
    }

    if matches!(
        attr,
        "secret" | "password" | "bind_credential" | "initial_password"
    ) {
        complete_secret_values(env, block, attr, out);
        return;
    }

    if let Some(enum_items) = enum_values_for_attr(block, attr) {
        for (idx, &(val, doc)) in enum_items.iter().enumerate() {
            if rhs.in_list && rhs.existing_list_items.contains(val) {
                continue;
            }
            out.add(
                val,
                CompletionItemKind::ENUM_MEMBER,
                0,
                Some(format!("{attr} value")),
                Some(doc.into()),
                None,
                idx == 0 && !rhs.in_list,
            );
        }
        return;
    }

    if matches!(
        (block, attr),
        (Some("realm" | "template_realm" | "template"), "theme")
            | (Some("themes"), "login" | "account" | "email")
            | (Some("access_gate"), "all_group")
    ) {
        out.simple(
            "none",
            CompletionItemKind::KEYWORD,
            0,
            Some("disable / unset".into()),
            Some("Explicitly disable or leave unset.".into()),
        );
        if attr != "all_group" {
            for &(theme, doc) in &[
                ("\"keycloak.v2\"", "Default Keycloak v2 theme"),
                ("\"base\"", "Minimal base Keycloak theme"),
            ] {
                out.simple(
                    theme,
                    CompletionItemKind::VALUE,
                    1,
                    Some("built-in Keycloak theme".into()),
                    Some(doc.into()),
                );
            }
        }
        return;
    }

    if is_bool_attr(block, attr) {
        for v in env.program.variables.values() {
            if matches!(v.var_type, VarType::Bool) {
                out.simple(
                    format!("var.{}", v.name),
                    CompletionItemKind::VARIABLE,
                    0,
                    Some("bool variable".into()),
                    v.description.clone(),
                );
            }
        }
        for &b in &["true", "false"] {
            out.simple(b, CompletionItemKind::VALUE, 1, Some("bool".into()), None);
        }
        return;
    }

    if let Some(presets) = duration_presets_for_attr(block, attr) {
        for v in env.program.variables.values() {
            if matches!(v.var_type, VarType::Duration) {
                out.simple(
                    format!("var.{}", v.name),
                    CompletionItemKind::VARIABLE,
                    0,
                    Some("duration variable".into()),
                    v.description.clone(),
                );
            }
        }
        for &(dur, doc) in presets {
            out.simple(
                dur,
                CompletionItemKind::VALUE,
                1,
                Some("duration".into()),
                Some(doc.into()),
            );
        }
        return;
    }

    complete_matching_vars_for_rhs(env, attr, out);
}

fn complete_scope_values(
    env: &CompletionEnv<'_>,
    rhs: &AssignRhsContext,
    out: &mut CompletionList,
) {
    let opposite = if rhs.attr == "default_scopes" {
        &env.ctx.optional_scope_items
    } else {
        &env.ctx.default_scope_items
    };
    let excluded = |name: &str| rhs.existing_list_items.contains(name) || opposite.contains(name);

    if let Some(ext_name) = env.ctx.enclosing_idp_extern_source.as_deref()
        && let Some(ext_idp) = env.program.extern_idps.get(ext_name)
    {
        for ext in ext_idp.scopes.values() {
            if !excluded(&ext.name) {
                out.simple(
                    &ext.name,
                    CompletionItemKind::CONSTANT,
                    0,
                    Some(format!(
                        "scope on `extern idp {ext_name}` (\"{}\")",
                        ext.wire_name
                    )),
                    ext.doc.clone(),
                );
            }
        }
    }

    for r in &env.target_realms {
        for scope_name in r.client_scopes.keys() {
            if !excluded(scope_name.as_str()) {
                out.simple(
                    scope_name.as_str(),
                    CompletionItemKind::CONSTANT,
                    1,
                    Some(format!("custom client_scope in `{}`", r.name)),
                    None,
                );
            }
        }
    }

    for ext in env.program.extern_scopes.values() {
        if !excluded(&ext.name) {
            out.simple(
                &ext.name,
                CompletionItemKind::CONSTANT,
                1,
                Some(format!("extern scope (\"{}\")", ext.wire_name)),
                ext.doc.clone(),
            );
        }
    }

    for &(scope, doc) in BUILTIN_OIDC_SCOPES {
        if !excluded(scope) {
            out.simple(
                scope,
                CompletionItemKind::CONSTANT,
                2,
                Some("built-in OIDC scope".into()),
                Some(doc.into()),
            );
        }
    }
}

fn complete_role_ref_values(
    env: &CompletionEnv<'_>,
    rhs: &AssignRhsContext,
    out: &mut CompletionList,
) {
    for r in &env.target_realms {
        for role in r.roles.values() {
            let full = format!("role.{}", role.name);
            if !rhs.existing_list_items.contains(&full) {
                out.simple(
                    full,
                    CompletionItemKind::ENUM_MEMBER,
                    0,
                    Some(format!("realm `{}` role", r.name)),
                    role.description.clone(),
                );
            }
        }
        for c in r.clients.values() {
            for role in c.roles.values() {
                let full = format!("client.{}.role.{}", c.id, role.name);
                if !rhs.existing_list_items.contains(&full) {
                    out.simple(
                        full,
                        CompletionItemKind::ENUM_MEMBER,
                        1,
                        Some(format!("client `{}` role", c.id)),
                        role.description.clone(),
                    );
                }
            }
        }
    }
    let builtin_admin = "builtin.realm-management.realm-admin";
    if !rhs.existing_list_items.contains(builtin_admin) {
        out.simple(
            builtin_admin,
            CompletionItemKind::ENUM_MEMBER,
            2,
            Some("built-in Keycloak admin role".into()),
            Some("Full administrative access to this realm (`realm-management`).".into()),
        );
    }
    out.simple(
        "builtin.",
        CompletionItemKind::KEYWORD,
        2,
        Some("built-in Keycloak client role".into()),
        Some("Reference any built-in Keycloak role (`builtin.<client>.<role>`).".into()),
    );
}

fn complete_source_group_values(
    env: &CompletionEnv<'_>,
    rhs: &AssignRhsContext,
    out: &mut CompletionList,
) {
    let realms: Vec<_> = if let Some(src) = env.ctx.enclosing_idp_realm_source.as_deref() {
        env.program.realms.get(src).into_iter().collect()
    } else {
        env.program
            .realms
            .values()
            .filter(|r| env.ctx.enclosing_realm.as_deref() != Some(r.name.as_str()))
            .collect()
    };

    for r in realms {
        for g in r.groups.values() {
            let full = format!("realm.{}.group.{}", r.name, g.path.replace('/', "."));
            if !rhs.existing_list_items.contains(&full) {
                out.simple(
                    full,
                    CompletionItemKind::STRUCT,
                    0,
                    Some(format!("group `/{}` in `{}`", g.path, r.name)),
                    None,
                );
            }
        }
    }
}

fn complete_broker_client_values(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    let realms: Vec<_> = if let Some(src) = env.ctx.enclosing_idp_realm_source.as_deref() {
        env.program.realms.get(src).into_iter().collect()
    } else {
        env.program
            .realms
            .values()
            .filter(|r| env.ctx.enclosing_realm.as_deref() != Some(r.name.as_str()))
            .collect()
    };

    for r in realms {
        for c in r.clients.values() {
            let tier = if c.is_broker { 0 } else { 2 };
            let kind_label = client_kind_label(c.is_broker, c.public);
            out.add(
                format!("realm.{}.client.{}", r.name, c.id),
                CompletionItemKind::CLASS,
                tier,
                Some(format!("{kind_label} client in `{}`", r.name)),
                c.name.clone(),
                None,
                c.is_broker,
            );
        }
    }
}

fn complete_secret_values(
    env: &CompletionEnv<'_>,
    block: Option<&str>,
    attr: &str,
    out: &mut CompletionList,
) {
    if matches!(block, Some("client" | "template_client"))
        && attr == "secret"
        && let Some(cid) = env.ctx.enclosing_client.as_deref()
    {
        for v in env.program.variables.values() {
            if v.var_type.is_map() && v.var_type.is_sensitive() {
                out.add(
                    format!("var.{}.{cid}", v.name),
                    CompletionItemKind::VARIABLE,
                    0,
                    Some(format!(
                        "secret entry for `{cid}` in `{}`",
                        v.var_type.display_dsl()
                    )),
                    v.description.clone(),
                    None,
                    true,
                );
            }
        }
    }

    for v in env.program.variables.values() {
        if v.var_type.is_secret() {
            out.simple(
                format!("var.{}", v.name),
                CompletionItemKind::VARIABLE,
                0,
                Some("secret".into()),
                v.description.clone(),
            );
        } else if v.var_type.is_map() && v.var_type.is_sensitive() {
            out.simple(
                format!("var.{}.", v.name),
                CompletionItemKind::VARIABLE,
                1,
                Some(v.var_type.display_dsl()),
                v.description.clone(),
            );
        }
    }

    if matches!(block, Some("client" | "template_client")) && attr == "secret" {
        out.simple(
            "none",
            CompletionItemKind::KEYWORD,
            2,
            Some("clear inherited secret".into()),
            None,
        );
    }
}

fn complete_matching_vars_for_rhs(env: &CompletionEnv<'_>, attr: &str, out: &mut CompletionList) {
    for v in env.program.variables.values() {
        let matches_ty = match attr {
            "url" | "issuer" | "root_url" | "base_url" | "admin_url" | "acs_url" | "sso_url"
            | "slo_url" => matches!(v.var_type, VarType::Url | VarType::String),
            "from" | "reply_to" | "email" => matches!(v.var_type, VarType::Email | VarType::String),
            "when" => !v.var_type.is_sensitive(),
            "port"
            | "priority"
            | "gui_order"
            | "min_length"
            | "upper_case"
            | "lower_case"
            | "digits"
            | "special_chars"
            | "history"
            | "expire_days"
            | "hash_iterations"
            | "look_ahead"
            | "initial_counter"
            | "max_failures"
            | "quick_login_check_ms" => matches!(v.var_type, VarType::Number),
            _ => matches!(v.var_type, VarType::String | VarType::Url | VarType::Email),
        };
        if matches_ty {
            let tier = match (attr, &v.var_type) {
                ("url" | "issuer", VarType::Url)
                | ("from" | "email", VarType::Email)
                | ("when", VarType::Bool) => 0,
                _ => 1,
            };
            out.simple(
                format!("var.{}", v.name),
                CompletionItemKind::VARIABLE,
                tier,
                Some(v.var_type.display_dsl()),
                v.description.clone(),
            );
        }
    }

    // Also suggest in-scope `let.<name>` compile-time constants
    if let Some(realm) = env.current_realm() {
        for b in realm.lets.values() {
            out.simple(
                format!("let.{}", b.name),
                CompletionItemKind::CONSTANT,
                2,
                Some(format!("= {} (realm)", b.value_preview)),
                b.doc.clone(),
            );
        }
    }
    for b in env.program.lets.values() {
        out.simple(
            format!("let.{}", b.name),
            CompletionItemKind::CONSTANT,
            2,
            Some(format!("= {}", b.value_preview)),
            b.doc.clone(),
        );
    }
}

/// If the cursor is inside an unclosed `${...` interpolation within a string literal,
/// return the trimmed text after `${`.
fn active_string_interpolation(line_prefix: &str) -> Option<&str> {
    let open = line_prefix.rfind("${")?;
    let after = &line_prefix[open + 2..];
    if after.contains('}') {
        None
    } else {
        Some(after.trim_start())
    }
}

pub(super) fn enclosing_client_authz<'a>(
    env: &'a CompletionEnv<'a>,
) -> Option<&'a realmspec_hir::ClientAuthorization> {
    let realm = env.current_realm()?;
    let cid = env.ctx.enclosing_client.as_deref()?;
    realm.clients.get(cid)?.authorization.as_ref()
}

fn is_in_required_action_name(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("required_action") else {
        return false;
    };
    let rest = rest.trim_start();
    rest.starts_with('"') && !rest[1..].contains('"')
}
