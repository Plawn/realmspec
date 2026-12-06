//! Parenthesized call & option list completions (`cond.user_role(...)`, `map ... (...)`, `var x: map(...)`).

use realmspec_hir::catalogue::{CLAIM_VALUE_TYPES, VAR_TYPES, lookup_authenticator};

use super::cursor::{MapperSourceKind, ParenCallContext, ParenCallKind};
use super::paths::client_kind_label;
use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

/// Complete inside parenthesized argument/option lists `(...)`.
/// Returns `true` if handled.
pub(crate) fn complete_paren_call(
    env: &CompletionEnv<'_>,
    call: &ParenCallContext,
    out: &mut CompletionList,
) -> bool {
    match &call.kind {
        ParenCallKind::Authenticator(path) => {
            complete_authenticator_call(env, path, call, out);
            true
        }
        ParenCallKind::ClientMapper(source) => {
            complete_client_mapper_options(env, *source, call, out);
            true
        }
        ParenCallKind::IdpMapper => {
            complete_idp_mapper_options(call, out);
            true
        }
        ParenCallKind::Other => {
            // Handle `var x: map(<cursor>)`, `list(<cursor>)`, `set(<cursor>)`
            let before = env.ctx.prefix_before_partial.trim();
            if before.starts_with("var ")
                && (before.ends_with("map(")
                    || before.ends_with("list(")
                    || before.ends_with("set("))
            {
                for &(ty, doc) in VAR_TYPES {
                    if matches!(ty, "map" | "list" | "set" | "object" | "tuple") {
                        continue;
                    }
                    let tier = if matches!(ty, "secret" | "string") {
                        0
                    } else {
                        1
                    };
                    out.simple(
                        ty,
                        CompletionItemKind::TYPE_PARAMETER,
                        tier,
                        Some("element type".into()),
                        Some(doc.into()),
                    );
                }
                return true;
            }
            false
        }
    }
}

fn complete_authenticator_call(
    env: &CompletionEnv<'_>,
    path: &str,
    call: &ParenCallContext,
    out: &mut CompletionList,
) {
    let Some(spec) = lookup_authenticator(path) else {
        return;
    };

    if let Some(arg) = call.named_arg.as_deref() {
        match arg {
            "role" => {
                for param in &env.ctx.enclosing_flow_params {
                    out.add(
                        param,
                        CompletionItemKind::VARIABLE,
                        0,
                        Some("flow template parameter".into()),
                        None,
                        None,
                        true,
                    );
                }
                for r in &env.target_realms {
                    for role in r.roles.values() {
                        out.simple(
                            format!("role.{}", role.name),
                            CompletionItemKind::ENUM_MEMBER,
                            1,
                            Some(format!("realm `{}` role", r.name)),
                            role.description.clone(),
                        );
                    }
                    for c in r.clients.values() {
                        for role in c.roles.values() {
                            out.simple(
                                format!("client.{}.role.{}", c.id, role.name),
                                CompletionItemKind::ENUM_MEMBER,
                                2,
                                Some(format!("client `{}` role", c.id)),
                                role.description.clone(),
                            );
                        }
                    }
                }
            }
            "negate" | "regex" => {
                for &b in &["true", "false"] {
                    out.simple(b, CompletionItemKind::VALUE, 0, Some("bool".into()), None);
                }
            }
            "default_provider" => {
                for param in &env.ctx.enclosing_flow_params {
                    out.simple(
                        param,
                        CompletionItemKind::VARIABLE,
                        0,
                        Some("flow template parameter".into()),
                        None,
                    );
                }
                for r in &env.target_realms {
                    for idp in r.idps.values() {
                        out.simple(
                            format!("idp.{}", idp.alias),
                            CompletionItemKind::PROPERTY,
                            1,
                            Some(format!("OIDC IdP in `{}`", r.name)),
                            idp.display_name.clone(),
                        );
                    }
                    for idp in r.saml_idps.values() {
                        out.simple(
                            format!("idp.{}", idp.alias),
                            CompletionItemKind::PROPERTY,
                            1,
                            Some(format!("SAML IdP in `{}`", r.name)),
                            idp.display_name.clone(),
                        );
                    }
                }
            }
            _ => {
                for param in &env.ctx.enclosing_flow_params {
                    out.simple(
                        param,
                        CompletionItemKind::VARIABLE,
                        0,
                        Some("flow template parameter".into()),
                        None,
                    );
                }
            }
        }
        return;
    }

    for param in spec.params {
        if call.existing_args.contains(param.dsl_name) {
            continue;
        }
        let snippet = match param.dsl_name {
            "negate" | "regex" => format!("{} = ${{1|true,false|}}", param.dsl_name),
            "role" | "default_provider" => format!("{} = $0", param.dsl_name),
            _ => format!("{} = \"$1\"", param.dsl_name),
        };
        out.snippet(
            param.dsl_name,
            CompletionItemKind::FIELD,
            0,
            Some(format!("Keycloak `{}`", param.keycloak_key)),
            Some(param.doc.into()),
            snippet,
        );
    }
}

fn complete_client_mapper_options(
    env: &CompletionEnv<'_>,
    source: Option<MapperSourceKind>,
    call: &ParenCallContext,
    out: &mut CompletionList,
) {
    if let Some(arg) = call.named_arg.as_deref() {
        match arg {
            "type" => {
                for &(ty, doc) in CLAIM_VALUE_TYPES {
                    out.add(
                        ty,
                        CompletionItemKind::ENUM_MEMBER,
                        0,
                        Some("claim value type".into()),
                        Some(doc.into()),
                        None,
                        ty == "String",
                    );
                }
            }
            "client" => {
                for r in &env.target_realms {
                    for c in r.clients.values() {
                        let kind_label = client_kind_label(c.is_broker, c.public);
                        out.simple(
                            format!("client.{}", c.id),
                            CompletionItemKind::CLASS,
                            0,
                            Some(format!("{kind_label} client in `{}`", r.name)),
                            c.name.clone(),
                        );
                    }
                }
            }
            "full_path" | "multivalued" | "aggregate_attributes" => {
                for &b in &["true", "false"] {
                    out.simple(b, CompletionItemKind::VALUE, 0, Some("bool".into()), None);
                }
            }
            _ => {}
        }
        return;
    }

    for &(flag, doc) in &[
        ("id", "Include claim in ID tokens"),
        ("access", "Include claim in access tokens"),
        ("userinfo", "Include claim in UserInfo endpoint response"),
    ] {
        if !call.existing_args.contains(flag) {
            out.simple(
                flag,
                CompletionItemKind::KEYWORD,
                0,
                Some("token flag".into()),
                Some(doc.into()),
            );
        }
    }

    use MapperSourceKind as M;
    let named_opts: &[(&str, &str, &str, bool)] = &[
        (
            "client",
            "client.<id>",
            "Client whose roles are mapped (`map client_roles`)",
            matches!(source, None | Some(M::ClientRoles)),
        ),
        (
            "full_path",
            "bool",
            "Include full group path with leading `/` (`map groups`)",
            matches!(source, None | Some(M::Groups)),
        ),
        (
            "multivalued",
            "bool",
            "Emit claim as JSON array (`map user_attribute`, `map realm_roles`, `map client_roles`)",
            matches!(
                source,
                None | Some(M::UserAttribute | M::RealmRoles | M::ClientRoles)
            ),
        ),
        (
            "aggregate_attributes",
            "bool",
            "Aggregate values across user and groups (`map user_attribute`)",
            matches!(source, None | Some(M::UserAttribute)),
        ),
        (
            "type",
            "String | long | int | boolean | JSON",
            "Keycloak OIDC claim value type",
            matches!(
                source,
                None | Some(M::UserAttribute | M::UserProperty | M::Hardcoded)
            ),
        ),
        (
            "name",
            "string",
            "Custom Keycloak protocol mapper name",
            true,
        ),
    ];

    for &(opt, ty, doc, applicable) in named_opts {
        if !applicable || call.existing_args.contains(opt) {
            continue;
        }
        let snippet = match opt {
            "full_path" | "multivalued" | "aggregate_attributes" => {
                format!("{opt} = ${{1|false,true|}}")
            }
            "type" => "type = ${1|String,long,int,boolean,JSON|}".into(),
            "client" => "client = client.$0".into(),
            "name" => "name = \"$1\"".into(),
            _ => format!("{opt} = $0"),
        };
        out.snippet(
            opt,
            CompletionItemKind::PROPERTY,
            1,
            Some(ty.into()),
            Some(doc.into()),
            snippet,
        );
    }
}

fn complete_idp_mapper_options(call: &ParenCallContext, out: &mut CompletionList) {
    if call.named_arg.as_deref() == Some("sync") {
        for &(val, doc) in &[
            ("force", "Always overwrite mapped role/group on every login"),
            ("import", "Apply mapping only on first broker login"),
            ("legacy", "Use legacy Keycloak sync mode"),
        ] {
            out.add(
                val,
                CompletionItemKind::ENUM_MEMBER,
                0,
                Some("sync mode".into()),
                Some(doc.into()),
                None,
                val == "force",
            );
        }
        return;
    }

    if !call.existing_args.contains("sync") {
        out.add(
            "sync",
            CompletionItemKind::PROPERTY,
            0,
            Some("force | import | legacy".into()),
            Some("Synchronization mode for this IdP mapper.".into()),
            Some("sync = ${1|force,import,legacy|}".into()),
            true,
        );
    }
}
