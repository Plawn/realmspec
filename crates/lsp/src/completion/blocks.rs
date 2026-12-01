//! Block-scoped attribute and child keyword completions with smart snippets,
//! type details, archetype awareness, and already-defined filtering.

use realmspec_hir::{AttrSpec, specs_for_block};

use super::schema_meta::{duration_presets_for_attr, enum_values_for_attr, is_bool_attr};
use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

/// Complete attributes and valid child block keywords inside the enclosing block (or top-level).
pub(crate) fn complete_block_body(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    let block = env.effective_block;

    // Special case: inside `roles { admin "Desc" { <cursor> } }`
    if block == Some("role_body") {
        if !env.ctx.defined_attrs.contains("composite") {
            let snip = (!env.ctx.has_assign_after_cursor).then(|| "composite = [$0]".to_string());
            out.add(
                "composite",
                CompletionItemKind::Property,
                0,
                Some("list(role)".to_string()),
                Some(
                    "Child roles inherited when this composite role is granted (`[role.x, ...]`)."
                        .to_string(),
                ),
                snip,
                true,
            );
        }
        return;
    }

    // 1. Typed attributes from single-source-of-truth `realmspec_hir::attrs`
    if let Some(specs) = block.and_then(specs_for_block) {
        let archetype = env.ctx.enclosing_client_archetype.as_deref();
        let realm_has_client_secrets = env
            .current_realm()
            .is_some_and(|r| r.client_secrets_var.is_some());

        for spec in specs {
            // Skip attributes already assigned in this block (except on the cursor's current line)
            if env.ctx.defined_attrs.contains(spec.canonical) {
                continue;
            }

            // Archetype-aware filtering/prioritization on OIDC clients
            if matches!(block, Some("client"))
                && should_hide_for_archetype(archetype, spec.canonical)
            {
                continue;
            }

            let tier = attr_priority_tier(
                block,
                spec.canonical,
                archetype,
                realm_has_client_secrets,
                env.ctx.enclosing_idp_realm_source.is_some(),
                env.ctx.enclosing_idp_extern_source.is_some(),
            );
            let detail = attr_detail(block, spec);
            let snippet = if env.ctx.has_assign_after_cursor {
                None
            } else {
                Some(attr_snippet(block, spec.canonical))
            };

            out.add(
                spec.canonical,
                CompletionItemKind::Property,
                tier,
                Some(detail),
                Some(spec.doc.to_string()),
                snippet,
                false,
            );
        }
    }

    // 2. Child block / statement keywords valid in this enclosing context
    let kw_tier = if block.and_then(specs_for_block).is_some() {
        2
    } else {
        0
    };
    for &(kw, detail, doc, snippet) in child_keywords_for_block(block) {
        if is_singleton_child_block(kw) && env.ctx.defined_child_blocks.contains(kw) {
            continue;
        }
        out.add(
            kw,
            CompletionItemKind::Keyword,
            kw_tier,
            Some(detail.to_string()),
            Some(doc.to_string()),
            Some(snippet.to_string()),
            false,
        );
    }
}

/// Hide attributes that are known anti-patterns for the client's declared archetype
/// (e.g. `secret` on `: spa` triggers `W202`, `service_account_roles` on `: spa`/`: web` triggers `W203`).
fn should_hide_for_archetype(archetype: Option<&str>, attr: &str) -> bool {
    match archetype {
        Some("spa") => matches!(
            attr,
            "secret" | "service_accounts" | "service_account_roles"
        ),
        Some("service") => matches!(
            attr,
            "redirect" | "origins" | "post_logout" | "browser_flow" | "pkce"
        ),
        _ => false,
    }
}

/// Assign priority tier (`0` = primary/required, `1` = standard) for smart ranking.
fn attr_priority_tier(
    block: Option<&str>,
    attr: &str,
    archetype: Option<&str>,
    realm_has_client_secrets: bool,
    idp_is_intra_realm: bool,
    idp_is_extern: bool,
) -> u8 {
    match block {
        Some("provider") => match attr {
            "url" | "realm" | "client_id" | "username" | "password" | "version"
            | "required_version" => 0,
            _ => 1,
        },
        Some("smtp") => match attr {
            "host" | "from" | "starttls" | "port" | "username" | "password" => 0,
            _ => 1,
        },
        Some("realm" | "template_realm" | "template") => match attr {
            "display_name" | "enabled" | "ssl" | "client_secrets" | "registration"
            | "reset_password" | "login_with_email" => 0,
            _ => 1,
        },
        Some("client") => match archetype {
            Some("spa") => match attr {
                "name" | "redirect" | "default_scopes" | "optional_scopes" | "audience"
                | "post_logout" => 0,
                _ => 1,
            },
            Some("service") => match attr {
                "name"
                | "service_account_roles"
                | "audience"
                | "full_scope_allowed"
                | "scope_mappings" => 0,
                "secret" if !realm_has_client_secrets => 0,
                _ => 1,
            },
            Some("web") => match attr {
                "name" | "redirect" | "default_scopes" | "optional_scopes" | "post_logout" => 0,
                "secret" if !realm_has_client_secrets => 0,
                _ => 1,
            },
            _ => match attr {
                "name" | "redirect" | "default_scopes" | "optional_scopes" => 0,
                "secret" if !realm_has_client_secrets => 0,
                _ => 1,
            },
        },
        Some("saml_client") => match attr {
            "name" | "acs_url" | "redirect" | "sign_documents" | "sign_assertions"
            | "name_id_format" => 0,
            _ => 1,
        },
        Some("idp") => {
            if idp_is_intra_realm {
                match attr {
                    "display_name"
                    | "broker_client"
                    | "sync"
                    | "trust_email"
                    | "allow_from_source_groups" => 0,
                    _ => 1,
                }
            } else if idp_is_extern {
                match attr {
                    "client_id" | "secret" | "default_scopes" | "sync" | "display_name"
                    | "trust_email" => 0,
                    _ => 1,
                }
            } else {
                match attr {
                    "display_name" | "issuer" | "client_id" | "secret" | "sync" => 0,
                    _ => 1,
                }
            }
        }
        Some("extern_idp") => match attr {
            "display_name" | "issuer" | "default_scopes" | "sync" => 0,
            _ => 1,
        },
        Some("saml_idp" | "extern_saml_idp") => match attr {
            "display_name" | "entity_id" | "sso_url" | "sync" | "trust_email" => 0,
            _ => 1,
        },
        Some("ldap") => match attr {
            "connection_url" | "users_dn" | "bind_dn" | "bind_credential" | "vendor"
            | "edit_mode" => 0,
            _ => 1,
        },
        Some("access_gate") => match attr {
            "enforced" | "flow_template" | "group_prefix" | "all_group" => 0,
            _ => 1,
        },
        _ => 0,
    }
}

fn attr_detail(block: Option<&str>, spec: &AttrSpec) -> String {
    let ty = attr_type_label(block, spec.canonical);
    if spec.aliases.is_empty() {
        ty
    } else {
        format!("{ty} (aliases: {})", spec.aliases.join(", "))
    }
}

fn attr_type_label(block: Option<&str>, attr: &str) -> String {
    if let Some(vals) = enum_values_for_attr(block, attr) {
        let joined: Vec<&str> = vals.iter().take(4).map(|(v, _)| *v).collect();
        let suffix = if vals.len() > 4 { " | ..." } else { "" };
        return format!("enum({}{suffix})", joined.join(" | "));
    }
    if is_bool_attr(block, attr) {
        return "bool".to_string();
    }
    if duration_presets_for_attr(block, attr).is_some() {
        return "duration".to_string();
    }
    match attr {
        "secret" | "password" | "bind_credential" | "initial_password" => "var(secret)".to_string(),
        "client_secrets" => "var(map(secret))".to_string(),
        "default_scopes" | "optional_scopes" => "list(scope)".to_string(),
        "roles" | "default_roles" | "service_account_roles" | "scope_mappings" | "composite" => {
            "list(role)".to_string()
        }
        "groups" | "default_groups" | "allow_from_source_groups" => "list(group)".to_string(),
        "redirect"
        | "origins"
        | "post_logout"
        | "listeners"
        | "enabled_event_types"
        | "required_for"
        | "view_by"
        | "edit_by"
        | "supported_locales"
        | "domains"
        | "user_classes"
        | "group_classes"
        | "scopes"
        | "uris"
        | "resources"
        | "policies" => "list(string)".to_string(),
        "config" | "attributes" | "extra_config" => "map(string)".to_string(),
        "broker_client" => "realm.<src>.client.<id>".to_string(),
        "audience" if block == Some("client_scope") => "client.<id> | string".to_string(),
        "audience" => "self | client.<id> | string".to_string(),
        "browser_flow" | "first_broker_login_flow" => "flow.<alias>".to_string(),
        "browser" | "registration" | "direct_grant" | "reset_credentials" | "client_auth"
        | "docker_auth" | "first_broker_login"
            if block == Some("flow_bindings") =>
        {
            "flow.<alias>".to_string()
        }
        "flow_template" => "template flow".to_string(),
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
        | "quick_login_check_ms" => "int".to_string(),
        "when" => "expr(bool)".to_string(),
        _ => "string".to_string(),
    }
}

fn attr_snippet(block: Option<&str>, attr: &str) -> String {
    if let Some(vals) = enum_values_for_attr(block, attr) {
        if attr == "signature_algorithms" {
            return format!("{attr} = [${{1:ES256, RS256}}]");
        }
        // Only use snippet choice syntax when enum values don't contain quotes/commas
        if vals
            .iter()
            .all(|(v, _)| !v.contains('"') && !v.contains(','))
        {
            let choices: Vec<&str> = vals.iter().map(|(v, _)| *v).collect();
            return format!("{attr} = ${{1|{}|}}", choices.join(","));
        }
        return format!("{attr} = $0");
    }
    if is_bool_attr(block, attr) {
        return format!("{attr} = ${{1|true,false|}}");
    }
    if let Some(presets) = duration_presets_for_attr(block, attr) {
        let choices: Vec<&str> = presets.iter().map(|(v, _)| *v).collect();
        return format!("{attr} = ${{1|{}|}}", choices.join(","));
    }
    match attr {
        "secret"
        | "password"
        | "bind_credential"
        | "initial_password"
        | "client_secrets"
        | "broker_client"
        | "audience"
        | "browser_flow"
        | "first_broker_login_flow"
        | "flow_template"
        | "when"
        | "from"
        | "to"
            if matches!(block, Some("moved" | "import")) || !matches!(attr, "from" | "to") =>
        {
            format!("{attr} = $0")
        }
        "browser" | "registration" | "direct_grant" | "reset_credentials" | "client_auth"
        | "docker_auth" | "first_broker_login"
            if block == Some("flow_bindings") =>
        {
            format!("{attr} = flow.$0")
        }
        "default_scopes"
        | "optional_scopes"
        | "roles"
        | "default_roles"
        | "service_account_roles"
        | "scope_mappings"
        | "composite"
        | "groups"
        | "default_groups"
        | "allow_from_source_groups" => format!("{attr} = [$0]"),
        "redirect"
        | "origins"
        | "post_logout"
        | "listeners"
        | "enabled_event_types"
        | "required_for"
        | "view_by"
        | "edit_by"
        | "supported_locales"
        | "domains"
        | "user_classes"
        | "group_classes"
        | "scopes"
        | "uris"
        | "resources"
        | "policies" => {
            format!("{attr} = [\"$1\"]")
        }
        "config" | "attributes" | "extra_config" => format!("{attr} = {{ $0 }}"),
        "port" => "port = ${1:587}".to_string(),
        "priority" => "priority = ${1:10}".to_string(),
        "gui_order" => "gui_order = ${1:10}".to_string(),
        "min_length" => "min_length = ${1:14}".to_string(),
        "max_failures" => "max_failures = ${1:5}".to_string(),
        "upper_case"
        | "lower_case"
        | "digits"
        | "special_chars"
        | "history"
        | "expire_days"
        | "hash_iterations"
        | "look_ahead"
        | "initial_counter"
        | "quick_login_check_ms" => {
            format!("{attr} = ${{1:1}}")
        }
        _ => format!("{attr} = \"$1\""),
    }
}

/// Child blocks that can only meaningfully appear once inside their parent block.
fn is_singleton_child_block(kw: &str) -> bool {
    matches!(
        kw,
        "provider"
            | "tokens"
            | "themes"
            | "roles"
            | "flow_bindings"
            | "access_gate"
            | "smtp"
            | "password_policy"
            | "otp_policy"
            | "brute_force"
            | "webauthn"
            | "webauthn_passwordless"
            | "events"
            | "user_profile"
            | "localization"
            | "authorization"
            | "sync_groups"
    )
}

/// Child block / statement keywords: `(label, detail, markdown_doc, snippet)`.
fn child_keywords_for_block(
    block: Option<&str>,
) -> &'static [(&'static str, &'static str, &'static str, &'static str)] {
    match block {
        Some("client" | "template_client") => &[
            (
                "roles",
                "block",
                "Declare client-scoped roles",
                "roles {\n  ${1:role-name} \"${2:Description}\"\n}",
            ),
            (
                "map",
                "statement",
                "Declare a protocol mapper (`realm_roles`, `client_roles`, `groups`, `user_attribute`, `user_property`, `hardcoded`)",
                "map ${1|realm_roles,client_roles,groups,user_attribute,user_property,hardcoded|} -> claim ${2:roles} (${3:id, access, userinfo})",
            ),
            (
                "authorization",
                "block",
                "Configure Authorization Services / UMA policies & permissions",
                "authorization {\n  policy_enforcement_mode = ${1|ENFORCING,PERMISSIVE,DISABLED|}\n  $0\n}",
            ),
            (
                "hcl",
                "raw HCL",
                "Verbatim balanced-brace HCL escape hatch injected into this client resource",
                "hcl {\n  $0\n}",
            ),
        ],
        Some("saml_client" | "saml_idp") => &[(
            "hcl",
            "raw HCL",
            "Verbatim balanced-brace HCL escape hatch",
            "hcl {\n  $0\n}",
        )],
        Some("client_scope") => &[
            (
                "map",
                "statement",
                "Declare a protocol mapper attached to this scope",
                "map ${1|user_attribute,hardcoded,realm_roles,client_roles,groups,user_property|} -> claim ${2:claim} (${3:id, access, userinfo})",
            ),
            (
                "hcl",
                "raw HCL",
                "Verbatim balanced-brace HCL escape hatch",
                "hcl {\n  $0\n}",
            ),
        ],
        Some("idp") => &[
            (
                "map",
                "statement",
                "Map IdP claim or source group (`map realm.core.group.x -> group.y`, `map partner.group.x -> group.y`, or `map claim roles == ... -> role.x`)",
                "map $0",
            ),
            (
                "hcl",
                "raw HCL",
                "Verbatim balanced-brace HCL escape hatch",
                "hcl {\n  $0\n}",
            ),
        ],
        Some("extern_idp") => &[
            (
                "scope",
                "declaration",
                "Declare an OIDC scope exposed by this external IdP (`scope read_org = \"read:org\"`)",
                "scope ${1:alias} = \"${2:wire:name}\"",
            ),
            (
                "claim",
                "declaration",
                "Declare a JWT claim exposed by this external IdP (`claim roles = \"...\" { admin }`)",
                "claim ${1:alias} = \"${2:wire_name}\" {\n  ${3:value}\n}",
            ),
            (
                "group",
                "declaration",
                "Declare a group exposed by this external IdP (`group \"platform-admins\"`)",
                "group \"${1:group-name}\"",
            ),
        ],
        Some("extern_saml_idp") => &[(
            "group",
            "declaration",
            "Declare a group exposed by this external SAML IdP (`group \"platform-admins\"`)",
            "group \"${1:group-name}\"",
        )],
        Some("user_profile") => &[(
            "attribute",
            "block",
            "Declare a Keycloak User Profile attribute",
            "attribute \"${1:name}\" {\n  display_name = \"${2:Display Name}\"\n  $0\n}",
        )],
        Some("localization") => &[(
            "locale",
            "block",
            "Declare custom message bundle overrides for a locale",
            "locale \"${1:fr}\" {\n  ${2:loginTitle} = \"${3:Connexion}\"\n}",
        )],
        Some("ldap") => &[
            (
                "map_attr",
                "statement",
                "Map an LDAP attribute to a Keycloak user attribute",
                "map_attr \"${1:ldapAttr}\" -> \"${2:userAttr}\"",
            ),
            (
                "sync_groups",
                "block",
                "Configure LDAP group synchronization",
                "sync_groups {\n  groups_dn = \"${1:ou=groups,dc=example,dc=com}\"\n  mode      = ${2|READ_ONLY,LDAP_ONLY,IMPORT|}\n}",
            ),
        ],
        Some("authorization") => &[
            (
                "resource",
                "block",
                "Declare a protected authorization resource",
                "resource \"${1:name}\" {\n  uris   = [\"${2:/api/*}\"]\n  scopes = [\"${3:read}\"]\n}",
            ),
            (
                "role_policy",
                "block",
                "Declare a role-based authorization policy",
                "role_policy \"${1:name}\" {\n  roles = [role.${2:admin}]\n}",
            ),
            (
                "permission",
                "block",
                "Declare an authorization permission binding resources/scopes to policies",
                "permission \"${1:name}\" {\n  resources = [\"${2:resource}\"]\n  policies  = [\"${3:policy}\"]\n}",
            ),
        ],
        Some("access_gate") => &[(
            "gate",
            "statement",
            "Gate a client behind a role & group (`gate client.<id> as \"app\"`)",
            "gate client.${1:id} as \"${2:app}\"",
        )],
        Some("flow" | "subflow") => &[
            (
                "required",
                "step requirement",
                "Step must succeed (`REQUIRED`)",
                "required ",
            ),
            (
                "alternative",
                "step requirement",
                "Alternative branch (`ALTERNATIVE`)",
                "alternative ",
            ),
            (
                "conditional",
                "step requirement",
                "Conditional subflow (`CONDITIONAL`)",
                "conditional subflow \"${1:name}\" {\n  $0\n}",
            ),
            (
                "disabled",
                "step requirement",
                "Disabled step (`DISABLED`)",
                "disabled ",
            ),
            (
                "subflow",
                "block",
                "Nested authentication subflow",
                "subflow \"${1:name}\" {\n  $0\n}",
            ),
        ],
        Some("group") => &[(
            "group",
            "block",
            "Declare a nested subgroup",
            "group \"${1:subgroup}\" {\n  roles = [$0]\n}",
        )],
        Some("realm" | "template_realm" | "template") => &[
            (
                "let",
                "declaration",
                "Declare a realm-scoped compile-time constant (`let name = value`)",
                "let ${1:name} = ${2:\"value\"}",
            ),
            (
                "client",
                "block",
                "Declare an OIDC or SAML client",
                "client \"${1:id}\" : ${2|web,spa,service,broker,saml|} {\n  $0\n}",
            ),
            (
                "roles",
                "block",
                "Declare realm roles (supports `{ composite = [...] }`)",
                "roles {\n  ${1:role-name} \"${2:Description}\"\n}",
            ),
            (
                "group",
                "block",
                "Declare a group tree with role bindings",
                "group \"${1:name}\" {\n  roles = [$0]\n}",
            ),
            (
                "idp",
                "block",
                "Declare an Identity Provider",
                "idp from ${1:source} {\n  $0\n}",
            ),
            (
                "tokens",
                "block",
                "Token and SSO session lifespans (`5m`, `14d`, `60d`)",
                "tokens {\n  access       = ${1:5m}\n  session_idle = ${2:14d}\n  session_max  = ${3:60d}\n}",
            ),
            (
                "themes",
                "block",
                "Configure login, account, and email themes separately",
                "themes {\n  login   = \"${1:keycloak.v2}\"\n  account = \"${2:keycloak.v2}\"\n  email   = \"${3:base}\"\n}",
            ),
            (
                "client_scope",
                "block",
                "Declare a reusable OIDC client scope",
                "client_scope \"${1:name}\" {\n  description = \"${2:Description}\"\n  $0\n}",
            ),
            (
                "flow",
                "block",
                "Declare an authentication flow",
                "flow \"${1:alias}\" {\n  $0\n}",
            ),
            (
                "flow_bindings",
                "block",
                "Bind default realm authentication flows",
                "flow_bindings {\n  browser = flow.$0\n}",
            ),
            (
                "required_action",
                "block",
                "Configure a realm required action",
                "required_action \"${1|CONFIGURE_TOTP,VERIFY_EMAIL,UPDATE_PASSWORD,UPDATE_PROFILE,TERMS_AND_CONDITIONS|}\" {\n  enabled = true\n  default = ${2|true,false|}\n}",
            ),
            (
                "access_gate",
                "block",
                "Declare per-app access gating",
                "access_gate {\n  enforced      = ${1:true}\n  flow_template = ${2:gated}\n  $0\n}",
            ),
            (
                "smtp",
                "block",
                "Configure realm SMTP server",
                "smtp {\n  host     = \"${1:smtp.example.com}\"\n  port     = ${2:587}\n  from     = \"${3:noreply@example.com}\"\n  starttls = true\n}",
            ),
            (
                "password_policy",
                "block",
                "Structured password policy",
                "password_policy {\n  min_length = ${1:14}\n  $0\n}",
            ),
            (
                "otp_policy",
                "block",
                "TOTP/HOTP policy",
                "otp_policy {\n  type      = ${1|totp,hotp|}\n  algorithm = ${2|HmacSHA256,HmacSHA1,HmacSHA512|}\n  digits    = ${3|6,8|}\n  period    = ${4:30s}\n}",
            ),
            (
                "brute_force",
                "block",
                "Brute-force detection policy",
                "brute_force {\n  max_failures   = ${1:5}\n  wait_increment = ${2:1m}\n  max_wait       = ${3:15m}\n}",
            ),
            (
                "webauthn",
                "block",
                "WebAuthn 2FA policy",
                "webauthn {\n  rp_entity_name = \"${1:Realm}\"\n  rp_id          = \"${2:auth.example.com}\"\n}",
            ),
            (
                "webauthn_passwordless",
                "block",
                "WebAuthn passwordless policy",
                "webauthn_passwordless {\n  rp_entity_name       = \"${1:Realm}\"\n  rp_id                = \"${2:auth.example.com}\"\n  require_resident_key = Yes\n  user_verification    = required\n}",
            ),
            (
                "events",
                "block",
                "Login & admin events",
                "events {\n  enabled      = true\n  expiration   = ${1:30d}\n  admin_events = true\n}",
            ),
            (
                "user_profile",
                "block",
                "Declarative Keycloak User Profile schema",
                "user_profile {\n  unmanaged_attribute_policy = ${1|ADMIN_EDIT,ADMIN_VIEW,ENABLED|}\n  $0\n}",
            ),
            (
                "localization",
                "block",
                "Realm internationalization & custom message bundles",
                "localization {\n  default_locale    = \"${1:en}\"\n  supported_locales = [\"${1:en}\"]\n}",
            ),
            (
                "organization",
                "block",
                "Keycloak 26+ Organization",
                "organization \"${1:name}\" {\n  alias   = \"${1:name}\"\n  domains = [\"${2:example.com}\"]\n}",
            ),
            (
                "ldap",
                "block",
                "LDAP user federation provider",
                "ldap \"${1:name}\" {\n  connection_url = \"${2:ldaps://ldap.example.com:636}\"\n  users_dn       = \"${3:ou=users,dc=example,dc=com}\"\n  vendor         = ${4|ad,rhds,tivoli,edirectory,other|}\n  edit_mode      = ${5|READ_ONLY,WRITABLE,UNSYNCED|}\n}",
            ),
            (
                "user",
                "block",
                "Optional declarative user (e.g. seed/service user)",
                "user \"${1:username}\" {\n  email = \"${2:user@example.com}\"\n  $0\n}",
            ),
            (
                "moved",
                "migration",
                "Emit an OpenTofu `moved {}` block",
                "moved {\n  from = ${1:old_addr}\n  to   = ${2:new_addr}\n}",
            ),
            (
                "import",
                "migration",
                "Emit an OpenTofu `import {}` block",
                "import {\n  to = ${1:resource_addr}\n  id = \"${2:existing_id}\"\n}",
            ),
            (
                "hcl",
                "raw HCL",
                "Verbatim HCL inside `keycloak_realm`",
                "hcl {\n  $0\n}",
            ),
            (
                "hcl_resource",
                "raw HCL",
                "Verbatim sibling HCL resource in `<realm>.gen.tf`",
                "hcl_resource {\n  $0\n}",
            ),
        ],
        None => &[
            (
                "realm",
                "block",
                "Declare a Keycloak realm",
                "realm \"${1:name}\" {\n  $0\n}",
            ),
            (
                "var",
                "declaration",
                "Declare a typed input variable (`var name: type [= default]`)",
                "var ${1:name}: ${2|string,secret,url,email,duration,bool,number,map(secret)|}",
            ),
            (
                "let",
                "declaration",
                "Declare a compile-time constant (`let name = value`)",
                "let ${1:name} = ${2:\"value\"}",
            ),
            (
                "template",
                "declaration",
                "Declare a reusable template (`template realm`, `template client`, `template flow`)",
                "template ${1|realm,client,flow|} ${2:name} {\n  $0\n}",
            ),
            (
                "extern",
                "declaration",
                "Declare an external IdP contract, OIDC scope, or JWT claim (`extern idp` / `extern scope` / `extern claim`)",
                "extern ${1|idp,scope,claim|} ",
            ),
            (
                "provider",
                "block",
                "Configure `provider keycloak`",
                "provider keycloak {\n  required_version = \">= 1.11\"\n  version          = \"~> 5.10\"\n  url              = ${1:var.keycloak_url}\n  realm            = \"master\"\n  client_id        = \"admin-cli\"\n  username         = ${2:var.admin_username}\n  password         = ${3:var.admin_password}\n}",
            ),
            (
                "moved",
                "migration",
                "Emit an OpenTofu `moved {}` block into `migrations.gen.tf`",
                "moved {\n  from = ${1:old_addr}\n  to   = ${2:new_addr}\n}",
            ),
            (
                "import",
                "migration",
                "Emit an OpenTofu `import {}` block into `migrations.gen.tf`",
                "import {\n  to = ${1:resource_addr}\n  id = \"${2:existing_id}\"\n}",
            ),
            (
                "hcl",
                "raw HCL",
                "Verbatim top-level HCL block emitted into `raw.gen.tf`",
                "hcl {\n  $0\n}",
            ),
        ],
        _ => &[],
    }
}
