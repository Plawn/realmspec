//! Parenthesized call & option list completions (`cond.user_role(...)`, `map ... (...)`, `var x: map(...)`).

use realmspec_hir::catalogue::{
    CLAIM_VALUE_TYPES, ClientMapperFlag, ClientMapperOption, IdpMapperOption, SYNC_MODES,
    VAR_TYPES, lookup_authenticator,
};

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
        match ClientMapperOption::parse(arg) {
            Some(ClientMapperOption::ClaimType) => {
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
            Some(ClientMapperOption::Client) => {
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
            Some(
                ClientMapperOption::FullPath
                | ClientMapperOption::Multivalued
                | ClientMapperOption::AggregateAttributes,
            ) => {
                for &b in &["true", "false"] {
                    out.simple(b, CompletionItemKind::VALUE, 0, Some("bool".into()), None);
                }
            }
            Some(ClientMapperOption::Name) | None => {}
        }
        return;
    }

    for &flag in ClientMapperFlag::ALL {
        let name = flag.as_str();
        if !call.existing_args.contains(name) {
            out.simple(
                name,
                CompletionItemKind::KEYWORD,
                0,
                Some("token flag".into()),
                Some(flag.doc().into()),
            );
        }
    }

    use MapperSourceKind as M;
    for &opt in ClientMapperOption::ALL {
        let applicable = match opt {
            ClientMapperOption::Client => matches!(source, None | Some(M::ClientRoles)),
            ClientMapperOption::FullPath => matches!(source, None | Some(M::Groups)),
            ClientMapperOption::Multivalued => matches!(
                source,
                None | Some(M::UserAttribute | M::RealmRoles | M::ClientRoles)
            ),
            ClientMapperOption::AggregateAttributes => {
                matches!(source, None | Some(M::UserAttribute))
            }
            ClientMapperOption::ClaimType => matches!(
                source,
                None | Some(M::UserAttribute | M::UserProperty | M::Hardcoded)
            ),
            ClientMapperOption::Name => true,
        };
        let name = opt.as_str();
        if !applicable || call.existing_args.contains(name) {
            continue;
        }
        let snippet = match opt {
            ClientMapperOption::FullPath
            | ClientMapperOption::Multivalued
            | ClientMapperOption::AggregateAttributes => {
                format!("{name} = ${{1|false,true|}}")
            }
            ClientMapperOption::ClaimType => "type = ${1|String,long,int,boolean,JSON|}".into(),
            ClientMapperOption::Client => "client = client.$0".into(),
            ClientMapperOption::Name => "name = \"$1\"".into(),
        };
        out.snippet(
            name,
            CompletionItemKind::PROPERTY,
            1,
            Some(opt.type_label().into()),
            Some(opt.doc().into()),
            snippet,
        );
    }
}

fn complete_idp_mapper_options(call: &ParenCallContext, out: &mut CompletionList) {
    if let Some(arg) = call.named_arg.as_deref() {
        match IdpMapperOption::parse(arg) {
            Some(IdpMapperOption::Sync) => {
                for &(val, doc) in SYNC_MODES {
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
            }
            Some(IdpMapperOption::Regex) => {
                for &b in &["true", "false"] {
                    out.simple(b, CompletionItemKind::VALUE, 0, Some("bool".into()), None);
                }
            }
            Some(IdpMapperOption::Name) | None => {}
        }
        return;
    }

    for &opt in IdpMapperOption::ALL {
        let name = opt.as_str();
        if call.existing_args.contains(name) {
            continue;
        }
        let (tier, snippet, preselect) = match opt {
            IdpMapperOption::Sync => (0, "sync = ${1|force,import,legacy|}", true),
            IdpMapperOption::Name => (1, "name = \"$1\"", false),
            IdpMapperOption::Regex => (1, "regex = ${1|false,true|}", false),
        };
        out.add(
            name,
            CompletionItemKind::PROPERTY,
            tier,
            Some(opt.type_label().into()),
            Some(opt.doc().into()),
            Some(snippet.into()),
            preselect,
        );
    }
}
