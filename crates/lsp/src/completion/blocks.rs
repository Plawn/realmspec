//! Block-scoped attribute and child keyword completions with smart snippets,
//! type details, archetype awareness, and already-defined filtering.

use realmspec_hir::attrs::{
    AccessGateAttr, BruteForceAttr, ClientAttr, ClientScopeAttr, IdpAttr, LdapAttr,
    PasswordPolicyAttr, ProviderAttr, RealmAttr, RequiredActionAttr, SamlClientAttr, SamlIdpAttr,
    SmtpAttr, WebAuthnAttr,
};
use realmspec_hir::{AttrId, AttrSpec, AttrType, BlockKind, ClientArchetype};

use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

/// Complete attributes and valid child block keywords inside the enclosing block (or top-level).
pub(crate) fn complete_block_body(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    let block = env.effective_block;

    // Special case: inside `roles { admin "Desc" { <cursor> } }`
    if block == Some(BlockKind::RoleBody) {
        if !env.ctx.role_body_has_composite {
            let snip = (!env.ctx.has_assign_after_cursor).then(|| "composite = [$0]".to_string());
            out.add(
                "composite",
                CompletionItemKind::PROPERTY,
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
    if let Some(specs) = block.and_then(BlockKind::specs) {
        let archetype = env.ctx.enclosing_client_archetype;
        let realm_has_client_secrets = env
            .current_realm()
            .is_some_and(|r| r.client_secrets_var.is_some());

        for spec in specs {
            if env.ctx.defined_attrs.contains(&spec.id)
                || matches!(spec.id, AttrId::Client(a) if block == Some(BlockKind::Client) && should_hide_for_archetype(archetype, a))
            {
                continue;
            }
            let tier = attr_priority_tier(
                block,
                spec.id,
                archetype,
                realm_has_client_secrets,
                env.ctx.enclosing_idp_realm_source.is_some(),
                env.ctx.enclosing_idp_extern_source.is_some(),
            );
            let snippet = (!env.ctx.has_assign_after_cursor).then(|| attr_snippet(block, spec));
            out.add(
                spec.canonical,
                CompletionItemKind::PROPERTY,
                tier,
                Some(attr_detail(spec)),
                Some(spec.doc.to_string()),
                snippet,
                false,
            );
        }
    }

    // 2. Child block / statement keywords valid in this enclosing context
    let kw_tier = if block.and_then(BlockKind::specs).is_some() {
        2
    } else {
        0
    };
    for &(child_kind, kw, detail, doc, snippet) in child_keywords_for_block(block) {
        if let Some(kind) = child_kind
            && kind.is_singleton()
            && env.ctx.defined_child_blocks.contains(&kind)
        {
            continue;
        }
        out.snippet(
            kw,
            CompletionItemKind::KEYWORD,
            kw_tier,
            Some(detail.to_string()),
            Some(doc.to_string()),
            snippet,
        );
    }
}

/// Hide attributes that are known anti-patterns for the client's declared archetype.
fn should_hide_for_archetype(archetype: Option<ClientArchetype>, attr: ClientAttr) -> bool {
    use ClientAttr as C;
    match archetype {
        Some(ClientArchetype::Spa) => {
            matches!(
                attr,
                C::Secret | C::ServiceAccounts | C::ServiceAccountRoles
            )
        }
        Some(ClientArchetype::Service) => matches!(
            attr,
            C::Redirect | C::Origins | C::PostLogout | C::BrowserFlow | C::Pkce
        ),
        _ => false,
    }
}

/// Assign priority tier (`0` = primary/required, `1` = standard) for smart ranking.
fn attr_priority_tier(
    block: Option<BlockKind>,
    attr: AttrId,
    archetype: Option<ClientArchetype>,
    realm_has_client_secrets: bool,
    idp_is_intra_realm: bool,
    idp_is_extern: bool,
) -> u8 {
    let primary = match attr {
        AttrId::Provider(a) => matches!(
            a,
            ProviderAttr::Url
                | ProviderAttr::Realm
                | ProviderAttr::ClientId
                | ProviderAttr::Username
                | ProviderAttr::Password
                | ProviderAttr::Version
                | ProviderAttr::RequiredVersion
        ),
        AttrId::Smtp(a) => matches!(
            a,
            SmtpAttr::Host
                | SmtpAttr::From
                | SmtpAttr::StartTls
                | SmtpAttr::Port
                | SmtpAttr::Username
                | SmtpAttr::Password
        ),
        AttrId::Realm(a) => matches!(
            a,
            RealmAttr::DisplayName
                | RealmAttr::Enabled
                | RealmAttr::Ssl
                | RealmAttr::ClientSecrets
                | RealmAttr::Registration
                | RealmAttr::ResetPassword
                | RealmAttr::LoginWithEmail
        ),
        AttrId::Client(a) if block == Some(BlockKind::Client) => match archetype {
            Some(ClientArchetype::Spa) => matches!(
                a,
                ClientAttr::Name
                    | ClientAttr::Redirect
                    | ClientAttr::DefaultScopes
                    | ClientAttr::OptionalScopes
                    | ClientAttr::Audience
                    | ClientAttr::PostLogout
            ),
            Some(ClientArchetype::Service) => {
                matches!(
                    a,
                    ClientAttr::Name
                        | ClientAttr::ServiceAccountRoles
                        | ClientAttr::Audience
                        | ClientAttr::FullScopeAllowed
                        | ClientAttr::ScopeMappings
                ) || (a == ClientAttr::Secret && !realm_has_client_secrets)
            }
            Some(ClientArchetype::Web) => {
                matches!(
                    a,
                    ClientAttr::Name
                        | ClientAttr::Redirect
                        | ClientAttr::DefaultScopes
                        | ClientAttr::OptionalScopes
                        | ClientAttr::PostLogout
                ) || (a == ClientAttr::Secret && !realm_has_client_secrets)
            }
            _ => {
                matches!(
                    a,
                    ClientAttr::Name
                        | ClientAttr::Redirect
                        | ClientAttr::DefaultScopes
                        | ClientAttr::OptionalScopes
                ) || (a == ClientAttr::Secret && !realm_has_client_secrets)
            }
        },
        AttrId::SamlClient(a) => matches!(
            a,
            SamlClientAttr::Name
                | SamlClientAttr::AcsUrl
                | SamlClientAttr::Redirect
                | SamlClientAttr::SignDocuments
                | SamlClientAttr::SignAssertions
                | SamlClientAttr::NameIdFormat
        ),
        AttrId::Idp(a) if block == Some(BlockKind::ExternIdp) => matches!(
            a,
            IdpAttr::DisplayName | IdpAttr::Issuer | IdpAttr::DefaultScopes | IdpAttr::SyncMode
        ),
        AttrId::Idp(a) if idp_is_intra_realm => matches!(
            a,
            IdpAttr::DisplayName
                | IdpAttr::BrokerClient
                | IdpAttr::SyncMode
                | IdpAttr::TrustEmail
                | IdpAttr::AllowFromSourceGroups
        ),
        AttrId::Idp(a) if idp_is_extern => matches!(
            a,
            IdpAttr::ClientId
                | IdpAttr::Secret
                | IdpAttr::DefaultScopes
                | IdpAttr::SyncMode
                | IdpAttr::DisplayName
                | IdpAttr::TrustEmail
        ),
        AttrId::Idp(a) => matches!(
            a,
            IdpAttr::DisplayName
                | IdpAttr::Issuer
                | IdpAttr::ClientId
                | IdpAttr::Secret
                | IdpAttr::SyncMode
        ),
        AttrId::SamlIdp(a) => matches!(
            a,
            SamlIdpAttr::DisplayName
                | SamlIdpAttr::EntityId
                | SamlIdpAttr::SsoUrl
                | SamlIdpAttr::SyncMode
                | SamlIdpAttr::TrustEmail
        ),
        AttrId::Ldap(a) => matches!(
            a,
            LdapAttr::ConnectionUrl
                | LdapAttr::UsersDn
                | LdapAttr::BindDn
                | LdapAttr::BindCredential
                | LdapAttr::Vendor
                | LdapAttr::EditMode
        ),
        AttrId::AccessGate(a) => matches!(
            a,
            AccessGateAttr::Enforced
                | AccessGateAttr::FlowTemplate
                | AccessGateAttr::GroupPrefix
                | AccessGateAttr::AllGroup
        ),
        _ => return 0,
    };
    if primary { 0 } else { 1 }
}

fn attr_detail(spec: &AttrSpec) -> String {
    if spec.aliases.is_empty() {
        spec.ty.to_string()
    } else {
        format!("{} (aliases: {})", spec.ty, spec.aliases.join(", "))
    }
}

fn attr_snippet(block: Option<BlockKind>, spec: &AttrSpec) -> String {
    let attr = spec.canonical;
    match spec.ty {
        AttrType::Enum(vals) => {
            if spec.id == AttrId::WebAuthn(WebAuthnAttr::SignatureAlgorithms) {
                format!("{attr} = [${{1:ES256, RS256}}]")
            } else if vals
                .iter()
                .all(|(v, _)| !v.contains('"') && !v.contains(','))
            {
                let choices: Vec<&str> = vals.iter().map(|(v, _)| *v).collect();
                format!("{attr} = ${{1|{}|}}", choices.join(","))
            } else {
                format!("{attr} = $0")
            }
        }
        AttrType::Bool => format!("{attr} = ${{1|true,false|}}"),
        AttrType::Duration(presets) => {
            let choices: Vec<&str> = presets.iter().map(|(v, _)| *v).collect();
            format!("{attr} = ${{1|{}|}}", choices.join(","))
        }
        AttrType::FlowRef if block == Some(BlockKind::FlowBindings) => {
            format!("{attr} = flow.$0")
        }
        AttrType::Secret
        | AttrType::SecretMap
        | AttrType::BrokerClient
        | AttrType::Audience { .. }
        | AttrType::FlowRef
        | AttrType::FlowTemplate
        | AttrType::BoolExpr
        | AttrType::RawExpr => format!("{attr} = $0"),
        AttrType::ScopeList | AttrType::RoleList | AttrType::GroupList => format!("{attr} = [$0]"),
        AttrType::StringList => format!("{attr} = [\"$1\"]"),
        AttrType::StringMap => format!("{attr} = {{ $0 }}"),
        AttrType::Int => {
            let default = match spec.id {
                AttrId::Smtp(SmtpAttr::Port) => "587",
                AttrId::RequiredAction(RequiredActionAttr::Priority)
                | AttrId::ClientScope(ClientScopeAttr::GuiOrder) => "10",
                AttrId::PasswordPolicy(PasswordPolicyAttr::MinLength) => "14",
                AttrId::BruteForce(BruteForceAttr::MaxFailures) => "5",
                _ => "1",
            };
            format!("{attr} = ${{1:{default}}}")
        }
        AttrType::String | AttrType::Url | AttrType::Email => format!("{attr} = \"$1\""),
    }
}

type ChildKeywordEntry = (
    Option<BlockKind>,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

const HCL_KW: ChildKeywordEntry = (
    Some(BlockKind::Hcl),
    "hcl",
    "raw HCL",
    "Verbatim balanced-brace HCL escape hatch",
    "hcl {\n  $0\n}",
);

/// Child block / statement keywords: `(block_kind, label, detail, markdown_doc, snippet)`.
#[rustfmt::skip]
fn child_keywords_for_block(block: Option<BlockKind>) -> &'static [ChildKeywordEntry] {
    use BlockKind as B;
    match block {
        Some(B::Client | B::TemplateClient) => &[
            (Some(B::Roles), "roles", "block", "Declare client-scoped roles", "roles {\n  ${1:role-name} \"${2:Description}\"\n}"),
            (None, "map", "statement", "Declare a protocol mapper (`realm_roles`, `client_roles`, `groups`, `user_attribute`, `user_property`, `hardcoded`)", "map ${1|realm_roles,client_roles,groups,user_attribute,user_property,hardcoded|} -> claim ${2:roles} (${3:id, access, userinfo})"),
            (Some(B::Authorization), "authorization", "block", "Configure Authorization Services / UMA policies & permissions", "authorization {\n  policy_enforcement_mode = ${1|ENFORCING,PERMISSIVE,DISABLED|}\n  $0\n}"),
            HCL_KW,
        ],
        Some(B::SamlClient | B::SamlIdp) => &[HCL_KW],
        Some(B::ClientScope) => &[
            (None, "map", "statement", "Declare a protocol mapper attached to this scope", "map ${1|user_attribute,hardcoded,realm_roles,client_roles,groups,user_property|} -> claim ${2:claim} (${3:id, access, userinfo})"),
            HCL_KW,
        ],
        Some(B::Idp) => &[
            (None, "map", "statement", "Map IdP claim or source group (`map realm.core.group.x -> group.y`, `map partner.group.x -> group.y`, or `map claim roles == ... -> role.x`)", "map $0"),
            HCL_KW,
        ],
        Some(B::ExternIdp) => &[
            (None, "scope", "declaration", "Declare an OIDC scope exposed by this external IdP (`scope read_org = \"read:org\"`)", "scope ${1:alias} = \"${2:wire:name}\""),
            (None, "claim", "declaration", "Declare a JWT claim exposed by this external IdP (`claim roles = \"...\" { admin }`)", "claim ${1:alias} = \"${2:wire_name}\" {\n  ${3:value}\n}"),
            (None, "group", "declaration", "Declare a group exposed by this external IdP (`group \"platform-admins\"`)", "group \"${1:group-name}\""),
        ],
        Some(B::ExternSamlIdp) => &[
            (None, "group", "declaration", "Declare a group exposed by this external SAML IdP (`group \"platform-admins\"`)", "group \"${1:group-name}\""),
        ],
        Some(B::UserProfile) => &[
            (Some(B::UserProfileAttribute), "attribute", "block", "Declare a Keycloak User Profile attribute", "attribute \"${1:name}\" {\n  display_name = \"${2:Display Name}\"\n  $0\n}"),
        ],
        Some(B::Localization) => &[
            (Some(B::Locale), "locale", "block", "Declare custom message bundle overrides for a locale", "locale \"${1:fr}\" {\n  ${2:loginTitle} = \"${3:Connexion}\"\n}"),
        ],
        Some(B::Ldap) => &[
            (None, "map_attr", "statement", "Map an LDAP attribute to a Keycloak user attribute", "map_attr \"${1:ldapAttr}\" -> \"${2:userAttr}\""),
            (Some(B::SyncGroups), "sync_groups", "block", "Configure LDAP group synchronization", "sync_groups {\n  groups_dn = \"${1:ou=groups,dc=example,dc=com}\"\n  mode      = ${2|READ_ONLY,LDAP_ONLY,IMPORT|}\n}"),
        ],
        Some(B::Authorization) => &[
            (Some(B::Resource), "resource", "block", "Declare a protected authorization resource", "resource \"${1:name}\" {\n  uris   = [\"${2:/api/*}\"]\n  scopes = [${3:read}]\n}"),
            (Some(B::RolePolicy), "role_policy", "block", "Declare a role-based authorization policy", "role_policy \"${1:name}\" {\n  roles = [role.${2:admin}]\n}"),
            (Some(B::Permission), "permission", "block", "Declare an authorization permission binding resources/scopes to policies", "permission \"${1:name}\" {\n  resources = [resource.${2:name}]\n  policies  = [policy.${3:name}]\n}"),
        ],
        Some(B::AccessGate) => &[
            (Some(B::Gate), "gate", "statement", "Gate a client behind a role & group (`gate client.<id> as \"app\"`)", "gate client.${1:id} as \"${2:app}\""),
        ],
        Some(B::Flow | B::Subflow) => &[
            (None, "required", "step requirement", "Step must succeed (`REQUIRED`)", "required "),
            (None, "alternative", "step requirement", "Alternative branch (`ALTERNATIVE`)", "alternative "),
            (None, "conditional", "step requirement", "Conditional subflow (`CONDITIONAL`)", "conditional subflow \"${1:name}\" {\n  $0\n}"),
            (None, "disabled", "step requirement", "Disabled step (`DISABLED`)", "disabled "),
            (Some(B::Subflow), "subflow", "block", "Nested authentication subflow", "subflow \"${1:name}\" {\n  $0\n}"),
        ],
        Some(B::Group) => &[
            (Some(B::Group), "group", "block", "Declare a nested subgroup", "group \"${1:subgroup}\" {\n  roles = [$0]\n}"),
        ],
        Some(B::Realm | B::TemplateRealm) => &[
            (None, "let", "declaration", "Declare a realm-scoped compile-time constant (`let name = value`)", "let ${1:name} = ${2:\"value\"}"),
            (Some(B::Client), "client", "block", "Declare an OIDC or SAML client", "client \"${1:id}\" : ${2|web,spa,service,broker,saml|} {\n  $0\n}"),
            (Some(B::Roles), "roles", "block", "Declare realm roles (supports `{ composite = [...] }`)", "roles {\n  ${1:role-name} \"${2:Description}\"\n}"),
            (Some(B::Group), "group", "block", "Declare a group tree with role bindings", "group \"${1:name}\" {\n  roles = [$0]\n}"),
            (Some(B::Idp), "idp", "block", "Declare an Identity Provider", "idp from ${1:source} {\n  $0\n}"),
            (Some(B::Tokens), "tokens", "block", "Token and SSO session lifespans (`5m`, `14d`, `60d`)", "tokens {\n  access       = ${1:5m}\n  session_idle = ${2:14d}\n  session_max  = ${3:60d}\n}"),
            (Some(B::Themes), "themes", "block", "Configure login, account, and email themes separately", "themes {\n  login   = \"${1:keycloak.v2}\"\n  account = \"${2:keycloak.v2}\"\n  email   = \"${3:base}\"\n}"),
            (Some(B::ClientScope), "client_scope", "block", "Declare a reusable OIDC client scope", "client_scope \"${1:name}\" {\n  description = \"${2:Description}\"\n  $0\n}"),
            (Some(B::Flow), "flow", "block", "Declare an authentication flow", "flow \"${1:alias}\" {\n  $0\n}"),
            (Some(B::FlowBindings), "flow_bindings", "block", "Bind default realm authentication flows", "flow_bindings {\n  browser = flow.$0\n}"),
            (Some(B::RequiredAction), "required_action", "block", "Configure a realm required action", "required_action \"${1|CONFIGURE_TOTP,VERIFY_EMAIL,UPDATE_PASSWORD,UPDATE_PROFILE,TERMS_AND_CONDITIONS|}\" {\n  enabled = true\n  default = ${2|true,false|}\n}"),
            (Some(B::AccessGate), "access_gate", "block", "Declare per-app access gating", "access_gate {\n  enforced      = ${1:true}\n  flow_template = ${2:gated}\n  $0\n}"),
            (Some(B::Smtp), "smtp", "block", "Configure realm SMTP server", "smtp {\n  host     = \"${1:smtp.example.com}\"\n  port     = ${2:587}\n  from     = \"${3:noreply@example.com}\"\n  starttls = true\n}"),
            (Some(B::PasswordPolicy), "password_policy", "block", "Structured password policy", "password_policy {\n  min_length = ${1:14}\n  $0\n}"),
            (Some(B::OtpPolicy), "otp_policy", "block", "TOTP/HOTP policy", "otp_policy {\n  type      = ${1|totp,hotp|}\n  algorithm = ${2|HmacSHA256,HmacSHA1,HmacSHA512|}\n  digits    = ${3|6,8|}\n  period    = ${4:30s}\n}"),
            (Some(B::BruteForce), "brute_force", "block", "Brute-force detection policy", "brute_force {\n  max_failures   = ${1:5}\n  wait_increment = ${2:1m}\n  max_wait       = ${3:15m}\n}"),
            (Some(B::WebAuthn), "webauthn", "block", "WebAuthn 2FA policy", "webauthn {\n  rp_entity_name = \"${1:Realm}\"\n  rp_id          = \"${2:auth.example.com}\"\n}"),
            (Some(B::WebAuthnPasswordless), "webauthn_passwordless", "block", "WebAuthn passwordless policy", "webauthn_passwordless {\n  rp_entity_name       = \"${1:Realm}\"\n  rp_id                = \"${2:auth.example.com}\"\n  require_resident_key = Yes\n  user_verification    = required\n}"),
            (Some(B::Events), "events", "block", "Login & admin events", "events {\n  enabled      = true\n  expiration   = ${1:30d}\n  admin_events = true\n}"),
            (Some(B::UserProfile), "user_profile", "block", "Declarative Keycloak User Profile schema", "user_profile {\n  unmanaged_attribute_policy = ${1|ADMIN_EDIT,ADMIN_VIEW,ENABLED|}\n  $0\n}"),
            (Some(B::Localization), "localization", "block", "Realm internationalization & custom message bundles", "localization {\n  default_locale    = \"${1:en}\"\n  supported_locales = [\"${1:en}\"]\n}"),
            (Some(B::Organization), "organization", "block", "Keycloak 26+ Organization", "organization \"${1:name}\" {\n  alias   = \"${1:name}\"\n  domains = [\"${2:example.com}\"]\n}"),
            (Some(B::Ldap), "ldap", "block", "LDAP user federation provider", "ldap \"${1:name}\" {\n  connection_url = \"${2:ldaps://ldap.example.com:636}\"\n  users_dn       = \"${3:ou=users,dc=example,dc=com}\"\n  vendor         = ${4|ad,rhds,tivoli,edirectory,other|}\n  edit_mode      = ${5|READ_ONLY,WRITABLE,UNSYNCED|}\n}"),
            (Some(B::User), "user", "block", "Optional declarative user (e.g. seed/service user)", "user \"${1:username}\" {\n  email = \"${2:user@example.com}\"\n  $0\n}"),
            (Some(B::Moved), "moved", "migration", "Emit an OpenTofu `moved {}` block", "moved {\n  from = ${1:old_addr}\n  to   = ${2:new_addr}\n}"),
            (Some(B::Import), "import", "migration", "Emit an OpenTofu `import {}` block", "import {\n  to = ${1:resource_addr}\n  id = \"${2:existing_id}\"\n}"),
            HCL_KW,
            (Some(B::HclResource), "hcl_resource", "raw HCL", "Verbatim sibling HCL resource in `<realm>.gen.tf`", "hcl_resource {\n  $0\n}"),
        ],
        None => &[
            (Some(B::Realm), "realm", "block", "Declare a Keycloak realm", "realm \"${1:name}\" {\n  $0\n}"),
            (None, "var", "declaration", "Declare a typed input variable (`var name: type [= default]`)", "var ${1:name}: ${2|string,secret,url,email,duration,bool,number,map(secret)|}"),
            (None, "let", "declaration", "Declare a compile-time constant (`let name = value`)", "let ${1:name} = ${2:\"value\"}"),
            (None, "template", "declaration", "Declare a reusable template (`template realm`, `template client`, `template flow`)", "template ${1|realm,client,flow|} ${2:name} {\n  $0\n}"),
            (None, "extern", "declaration", "Declare an external IdP contract, OIDC scope, or JWT claim (`extern idp` / `extern scope` / `extern claim`)", "extern ${1|idp,scope,claim|} "),
            (Some(B::Provider), "provider", "block", "Configure `provider keycloak`", "provider keycloak {\n  required_version = \">= 1.11\"\n  version          = \"~> 5.10\"\n  url              = ${1:var.keycloak_url}\n  realm            = \"master\"\n  client_id        = \"admin-cli\"\n  username         = ${2:var.admin_username}\n  password         = ${3:var.admin_password}\n}"),
            (Some(B::Moved), "moved", "migration", "Emit an OpenTofu `moved {}` block into `migrations.gen.tf`", "moved {\n  from = ${1:old_addr}\n  to   = ${2:new_addr}\n}"),
            (Some(B::Import), "import", "migration", "Emit an OpenTofu `import {}` block into `migrations.gen.tf`", "import {\n  to = ${1:resource_addr}\n  id = \"${2:existing_id}\"\n}"),
            HCL_KW,
        ],
        _ => &[],
    }
}
