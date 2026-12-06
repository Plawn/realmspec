//! Attribute RHS value completions and targeted string-enum completions.

use realmspec_hir::attrs::{
    AccessGateAttr, AuthzPermAttr, AuthzResourceAttr, ClientAttr, EventsAttr, FlowBindingAttr,
    IdpAttr, RealmAttr, SamlIdpAttr, ThemeAttr, UserProfileFieldAttr,
};
use realmspec_hir::catalogue::{
    BUILTIN_OIDC_SCOPES, BUILTIN_THEMES, EVENT_LISTENERS, KEYCLOAK_EVENT_TYPES,
    REQUIRED_ACTION_ALIASES, USER_PROFILE_ROLES, USER_PROPERTIES,
};
use realmspec_hir::{AttrId, AttrType, BlockKind, Realm, SymbolKind, VarType};

use super::cursor::AssignRhsContext;
use super::paths::{
    client_kind_label, complete_let_names, complete_var_names, emit_client_roles, emit_flat_groups,
    emit_flows, emit_let_completions, emit_realm_roles,
};
use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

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
        Some(BlockKind::Client | BlockKind::TemplateClient | BlockKind::ClientScope)
    ) && trimmed.starts_with("map user_property \"")
        && !trimmed.contains("->")
    {
        for &(prop, doc) in USER_PROPERTIES {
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
    let Some(spec) = env.effective_block.and_then(|b| b.lookup_attr(&rhs.attr)) else {
        return;
    };

    match spec.id {
        AttrId::Events(EventsAttr::Listeners) => {
            for &(l, doc) in EVENT_LISTENERS {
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
        AttrId::Events(EventsAttr::EnabledEventTypes) => {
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
        AttrId::UserProfileField(
            UserProfileFieldAttr::RequiredFor
            | UserProfileFieldAttr::ViewBy
            | UserProfileFieldAttr::EditBy,
        ) => {
            for &(role, doc) in USER_PROFILE_ROLES {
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

    // Special `composite` inside `role_body` (no AttrSpec table)
    if block == Some(BlockKind::RoleBody) && attr == "composite" {
        complete_role_ref_values(env, rhs, out);
        return;
    }

    let spec = block.and_then(|b| b.lookup_attr(attr));
    let attr_id = spec.map(|s| s.id);

    // Context-specific authorization lists inside `permission` / `resource`
    if let Some(authz) = enclosing_client_authz(env) {
        match attr_id {
            Some(AttrId::AuthzPerm(AuthzPermAttr::Resources)) => {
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
                return;
            }
            Some(AttrId::AuthzPerm(AuthzPermAttr::Policies)) => {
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
                return;
            }
            Some(
                AttrId::AuthzPerm(AuthzPermAttr::Scopes)
                | AttrId::AuthzResource(AuthzResourceAttr::Scopes),
            ) => {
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
                return;
            }
            _ => {}
        }
    }

    // Special theme / `all_group` `none` keyword completions
    if matches!(
        attr_id,
        Some(
            AttrId::Realm(RealmAttr::Theme)
                | AttrId::Theme(ThemeAttr::Login | ThemeAttr::Account | ThemeAttr::Email)
                | AttrId::AccessGate(AccessGateAttr::AllGroup)
        )
    ) {
        out.simple(
            "none",
            CompletionItemKind::KEYWORD,
            0,
            Some("disable / unset".into()),
            Some("Explicitly disable or leave unset.".into()),
        );
        if attr_id != Some(AttrId::AccessGate(AccessGateAttr::AllGroup)) {
            for &(theme, doc) in BUILTIN_THEMES {
                out.simple(
                    format!("\"{theme}\""),
                    CompletionItemKind::VALUE,
                    1,
                    Some("built-in Keycloak theme".into()),
                    Some(doc.into()),
                );
            }
        }
        return;
    }

    let ty = spec.map(|s| s.ty).unwrap_or(AttrType::String);

    match ty {
        AttrType::ScopeList => complete_scope_values(env, rhs, attr_id, out),
        AttrType::RoleList => complete_role_ref_values(env, rhs, out),
        AttrType::GroupList if attr_id == Some(AttrId::Idp(IdpAttr::AllowFromSourceGroups)) => {
            let realms = source_realms_for_idp(env);
            emit_flat_groups(env, &realms, true, out);
        }
        AttrType::GroupList => emit_flat_groups(env, &env.target_realms, false, out),
        AttrType::BrokerClient => complete_broker_client_values(env, out),
        AttrType::Audience { allow_self } => {
            if allow_self {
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
        }
        AttrType::FlowRef => {
            emit_flows(env, true, out);
            if matches!(
                attr_id,
                Some(
                    AttrId::Idp(IdpAttr::FirstBrokerLoginFlow)
                        | AttrId::SamlIdp(SamlIdpAttr::FirstBrokerLoginFlow)
                        | AttrId::FlowBinding(FlowBindingAttr::FirstBrokerLogin)
                )
            ) {
                out.simple(
                    "\"first broker login\"",
                    CompletionItemKind::VALUE,
                    1,
                    Some("built-in Keycloak flow".into()),
                    Some("Default Keycloak first broker login flow.".into()),
                );
            }
        }
        AttrType::FlowTemplate => {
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
        }
        AttrType::SecretMap => {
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
        }
        AttrType::Secret => complete_secret_values(env, attr_id, out),
        AttrType::Enum(enum_items) => {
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
        }
        AttrType::Bool => {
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
        }
        AttrType::Duration(presets) => {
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
        }
        other => complete_matching_vars_for_rhs(env, other, out),
    }
}

fn source_realms_for_idp<'a>(env: &CompletionEnv<'a>) -> Vec<&'a Realm> {
    if let Some(src) = env.ctx.enclosing_idp_realm_source.as_deref() {
        env.program.realms.get(src).into_iter().collect()
    } else {
        env.program
            .realms
            .values()
            .filter(|r| env.ctx.enclosing_realm.as_deref() != Some(r.name.as_str()))
            .collect()
    }
}

fn complete_scope_values(
    env: &CompletionEnv<'_>,
    rhs: &AssignRhsContext,
    attr_id: Option<AttrId>,
    out: &mut CompletionList,
) {
    let opposite = if matches!(
        attr_id,
        Some(AttrId::Client(ClientAttr::DefaultScopes) | AttrId::Idp(IdpAttr::DefaultScopes))
    ) {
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
    emit_realm_roles(env, true, out);
    emit_client_roles(env, None, true, 1, out);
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

fn complete_broker_client_values(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    for r in source_realms_for_idp(env) {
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
    attr_id: Option<AttrId>,
    out: &mut CompletionList,
) {
    let is_client_secret = attr_id == Some(AttrId::Client(ClientAttr::Secret));
    if is_client_secret && let Some(cid) = env.ctx.enclosing_client.as_deref() {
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

    if is_client_secret {
        out.simple(
            "none",
            CompletionItemKind::KEYWORD,
            2,
            Some("clear inherited secret".into()),
            None,
        );
    }
}

fn complete_matching_vars_for_rhs(env: &CompletionEnv<'_>, ty: AttrType, out: &mut CompletionList) {
    for v in env.program.variables.values() {
        let (matches_ty, exact) = match ty {
            AttrType::Url => (
                matches!(v.var_type, VarType::Url | VarType::String),
                matches!(v.var_type, VarType::Url),
            ),
            AttrType::Email => (
                matches!(v.var_type, VarType::Email | VarType::String),
                matches!(v.var_type, VarType::Email),
            ),
            AttrType::BoolExpr => (
                !v.var_type.is_sensitive(),
                matches!(v.var_type, VarType::Bool),
            ),
            AttrType::Int => (matches!(v.var_type, VarType::Number), false),
            _ => (
                matches!(v.var_type, VarType::String | VarType::Url | VarType::Email),
                false,
            ),
        };
        if matches_ty {
            out.simple(
                format!("var.{}", v.name),
                CompletionItemKind::VARIABLE,
                if exact { 0 } else { 1 },
                Some(v.var_type.display_dsl()),
                v.description.clone(),
            );
        }
    }

    // Also suggest in-scope `let.<name>` compile-time constants
    emit_let_completions(env, true, 2, 2, out);
}

/// If the cursor is inside an unclosed `${...` interpolation within a string literal,
/// return the trimmed text after `${`.
fn active_string_interpolation(line_prefix: &str) -> Option<&str> {
    let open = line_prefix.rfind("${")?;
    let after = &line_prefix[open + 2..];
    (!after.contains('}')).then(|| after.trim_start())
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
