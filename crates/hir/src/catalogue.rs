//! Typed catalogue of Keycloak authenticators, client archetypes, IdP kinds, OpenTofu variable
//! types, built-in OIDC scopes, and duration formatting.
//!
//! Shared by HIR lowering, LSP autocomplete/hover, and `realmspec schema`.

/// Specification of a built-in Keycloak authenticator exposed in `.realm` flows.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatorSpec {
    pub dsl_path: &'static str,
    pub keycloak_id: &'static str,
    pub doc: &'static str,
    pub params: &'static [AuthenticatorParam],
}

#[derive(Debug, Clone, Copy)]
pub struct AuthenticatorParam {
    pub dsl_name: &'static str,
    pub keycloak_key: &'static str,
    pub is_role_ref: bool,
    pub is_idp_ref: bool,
    pub doc: &'static str,
}

pub const AUTHENTICATORS: &[AuthenticatorSpec] = &[
    AuthenticatorSpec {
        dsl_path: "auth.cookie",
        keycloak_id: "auth-cookie",
        doc: "Reuses an existing Keycloak SSO browser session cookie.",
        params: &[],
    },
    AuthenticatorSpec {
        dsl_path: "auth.idp_redirector",
        keycloak_id: "identity-provider-redirector",
        doc: "Redirects automatically when `kc_idp_hint` or a default IdP is configured.",
        params: &[AuthenticatorParam {
            dsl_name: "default_provider",
            keycloak_key: "defaultProvider",
            is_role_ref: false,
            is_idp_ref: true,
            doc: "Typed reference to the default Identity Provider to redirect to (`idp.<alias>`).",
        }],
    },
    AuthenticatorSpec {
        dsl_path: "auth.username_password",
        keycloak_id: "auth-username-password-form",
        doc: "Standard Keycloak username + password login form.",
        params: &[],
    },
    AuthenticatorSpec {
        dsl_path: "auth.otp_form",
        keycloak_id: "auth-otp-form",
        doc: "Prompts the user for a TOTP/HOTP one-time code.",
        params: &[],
    },
    AuthenticatorSpec {
        dsl_path: "auth.deny",
        keycloak_id: "deny-access-authenticator",
        doc: "Aborts authentication and displays an error message to the user.",
        params: &[AuthenticatorParam {
            dsl_name: "message",
            keycloak_key: "denyErrorMessage",
            is_role_ref: false,
            is_idp_ref: false,
            doc: "Error message shown when access is denied.",
        }],
    },
    AuthenticatorSpec {
        dsl_path: "cond.user_configured",
        keycloak_id: "conditional-user-configured",
        doc: "True when the user has configured the authenticator(s) in this conditional subflow (e.g. OTP).",
        params: &[],
    },
    AuthenticatorSpec {
        dsl_path: "cond.user_role",
        keycloak_id: "conditional-user-role",
        doc: "Checks whether the authenticated user has (or lacks, with `negate = true`) a realm or client role.",
        params: &[
            AuthenticatorParam {
                dsl_name: "role",
                keycloak_key: "condUserRole",
                is_role_ref: true,
                is_idp_ref: false,
                doc: "Role name (`<role>` for realm role or `<client_id>.<role>` for client role).",
            },
            AuthenticatorParam {
                dsl_name: "negate",
                keycloak_key: "negate",
                is_role_ref: false,
                is_idp_ref: false,
                doc: "Invert the role check (`true` = matches when user does NOT hold the role).",
            },
        ],
    },
    AuthenticatorSpec {
        dsl_path: "cond.user_attribute",
        keycloak_id: "conditional-user-attribute",
        doc: "Checks a user attribute against an expected value or regex.",
        params: &[
            AuthenticatorParam {
                dsl_name: "attribute",
                keycloak_key: "attribute_name",
                is_role_ref: false,
                is_idp_ref: false,
                doc: "User attribute name.",
            },
            AuthenticatorParam {
                dsl_name: "value",
                keycloak_key: "attribute_expected_value",
                is_role_ref: false,
                is_idp_ref: false,
                doc: "Expected attribute value.",
            },
            AuthenticatorParam {
                dsl_name: "regex",
                keycloak_key: "regex",
                is_role_ref: false,
                is_idp_ref: false,
                doc: "Treat `value` as a regular expression.",
            },
            AuthenticatorParam {
                dsl_name: "negate",
                keycloak_key: "negate",
                is_role_ref: false,
                is_idp_ref: false,
                doc: "Invert the attribute match.",
            },
        ],
    },
];

pub fn lookup_authenticator(dsl_path: &str) -> Option<&'static AuthenticatorSpec> {
    AUTHENTICATORS.iter().find(|a| a.dsl_path == dsl_path)
}

/// Built-in Keycloak OIDC client scopes shipped with every realm.
pub const BUILTIN_OIDC_SCOPES: &[(&str, &str)] = &[
    (
        "openid",
        "Core OpenID Connect scope (required for OIDC requests).",
    ),
    ("basic", "Core OIDC claims (`sub`, `auth_time`)."),
    (
        "profile",
        "Standard profile claims (`name`, `preferred_username`, `given_name`, `family_name`).",
    ),
    ("email", "Email claims (`email`, `email_verified`)."),
    (
        "roles",
        "Realm and client role mappings (`realm_access`, `resource_access`).",
    ),
    (
        "web-origins",
        "Allowed CORS origins (`allowed-origins` claim).",
    ),
    (
        "acr",
        "Authentication Context Class Reference (`acr` claim).",
    ),
    (
        "offline_access",
        "Issues offline refresh tokens that outlive the SSO session.",
    ),
    ("address", "Standard OIDC postal address claim."),
    (
        "phone",
        "Standard OIDC phone number claims (`phone_number`, `phone_number_verified`).",
    ),
    (
        "microprofile-jwt",
        "MicroProfile JWT claims (`upn`, `groups`).",
    ),
    (
        "service_account",
        "Service account metadata claims for `client_credentials` clients.",
    ),
    (
        "organization",
        "Keycloak 26+ organization membership claim.",
    ),
    (
        "saml_organization",
        "Keycloak 26+ organization claim for SAML.",
    ),
];

pub fn is_builtin_scope(name: &str) -> bool {
    BUILTIN_OIDC_SCOPES.iter().any(|(s, _)| *s == name)
}

/// Built-in client archetypes recognized after `client "<id>" : <archetype>`.
pub const CLIENT_ARCHETYPES: &[(&str, &str)] = &[
    (
        "web",
        "Confidential OIDC client (Authorization Code flow, `post_logout = [\"+\"]`, standard web scopes).",
    ),
    (
        "spa",
        "Public OIDC client with PKCE `S256` (Authorization Code flow, `post_logout = [\"+\"]`, standard web scopes).",
    ),
    (
        "service",
        "Confidential `client_credentials` service account (no browser flow, includes `service_account` scope).",
    ),
    (
        "broker",
        "Confidential broker client for cross-realm Identity Provider federation.",
    ),
    (
        "saml",
        "SAML 2.0 Service Provider client (`keycloak_saml_client`).",
    ),
];

/// Built-in Identity Provider kinds recognized after `idp "<alias>" : <kind>`.
pub const IDP_PROVIDER_KINDS: &[(&str, &str)] = &[
    (
        "oidc",
        "External OpenID Connect Identity Provider (`keycloak_oidc_identity_provider`). Setting `issuer` auto-derives all 5 OIDC endpoints.",
    ),
    (
        "keycloak_oidc",
        "External Keycloak OIDC Identity Provider (`keycloak_oidc_identity_provider` with `provider_id = \"keycloak-oidc\"`).",
    ),
    (
        "github",
        "GitHub OAuth/OIDC Social Identity Provider (`keycloak_oidc_github_identity_provider`).",
    ),
    (
        "google",
        "Google OIDC Social Identity Provider (`keycloak_oidc_google_identity_provider`).",
    ),
    (
        "gitlab",
        "GitLab OIDC Social Identity Provider (`keycloak_oidc_identity_provider` with `provider_id = \"gitlab\"`).",
    ),
    (
        "microsoft",
        "Microsoft Entra ID / Azure AD Identity Provider (`keycloak_oidc_identity_provider` with `provider_id = \"microsoft\"`).",
    ),
    (
        "saml",
        "SAML 2.0 Identity Provider (`keycloak_saml_identity_provider`).",
    ),
];

/// Strongly-typed variable types recognized in `var <name>: <type> [= <default>]`.
pub const VAR_TYPES: &[(&str, &str)] = &[
    ("string", "UTF-8 string variable (`type = string`)."),
    (
        "secret",
        "Sensitive secret string (`type = string`, `sensitive = true`). Required for `secret`/`password` attributes.",
    ),
    (
        "url",
        "HTTP(S) URL string (`type = string` + OpenTofu regex validation).",
    ),
    (
        "email",
        "Email address string (`type = string` + OpenTofu regex validation).",
    ),
    ("duration", "Keycloak duration string (e.g. `5m`, `14d`)."),
    ("bool", "Boolean variable (`true` or `false`)."),
    ("number", "Numeric variable (integer or float)."),
    ("any", "Unconstrained dynamic OpenTofu variable type."),
    (
        "map",
        "Map collection type, e.g. `map(secret)` or `map(string)`. Supports dot-access `var.m.key` and static key validation.",
    ),
    ("list", "Ordered list type, e.g. `list(string)`."),
    ("set", "Unordered unique set type, e.g. `set(string)`."),
    (
        "object",
        "Structural object type, e.g. `object({ host = string, port = number })`.",
    ),
    (
        "tuple",
        "Fixed-length tuple type, e.g. `tuple([string, number])`.",
    ),
];

/// Standard OIDC/Keycloak JWT claim symbols recognized in `claim <symbol>` mappers.
pub const STANDARD_OIDC_CLAIMS: &[(&str, &str)] = &[
    ("roles", "Realm or client roles array claim."),
    (
        "groups",
        "Group membership claim (auto-wired on intra-instance IdP brokers).",
    ),
    ("sub", "Subject identifier (unique user ID)."),
    ("email", "User email address claim."),
    (
        "email_verified",
        "Boolean indicating whether the email address is verified.",
    ),
    ("preferred_username", "Preferred login username claim."),
    ("name", "Full display name claim."),
    ("given_name", "User first/given name claim."),
    ("family_name", "User last/family name claim."),
    ("org", "Organization or tenant identifier claim."),
    ("role", "Single role claim."),
    ("tenant_id", "Multi-tenant identifier claim."),
    ("upn", "User Principal Name (MicroProfile JWT / AD)."),
];

pub fn lookup_standard_claim(name: &str) -> Option<&'static str> {
    STANDARD_OIDC_CLAIMS
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, d)| *d)
}

/// Keycloak OIDC protocol mapper `claim_value_type` values (`type = ...`).
pub const CLAIM_VALUE_TYPES: &[(&str, &str)] = &[
    (
        "String",
        "Keycloak OIDC claim value type: JSON string (default).",
    ),
    ("long", "Keycloak OIDC claim value type: 64-bit integer."),
    ("int", "Keycloak OIDC claim value type: 32-bit integer."),
    (
        "boolean",
        "Keycloak OIDC claim value type: JSON boolean (`true`/`false`).",
    ),
    (
        "JSON",
        "Keycloak OIDC claim value type: raw JSON object or array.",
    ),
];

/// Valid `claim_value_type` names derived from [`CLAIM_VALUE_TYPES`].
pub const CLAIM_VALUE_TYPE_NAMES: &[&str] = &["String", "long", "int", "boolean", "JSON"];

/// Keycloak Identity Provider / mapper synchronization modes (`sync = ...`).
pub const SYNC_MODES: &[(&str, &str)] = &[
    ("force", "Synchronize user profile/mappers on every login"),
    ("import", "Import user profile/mappers only on first login"),
    ("legacy", "Use Keycloak legacy sync behavior"),
];

/// Token inclusion flags accepted in client / scope `map ... (<flags>)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientMapperFlag {
    Id,
    Access,
    Userinfo,
}

impl ClientMapperFlag {
    pub const ALL: &'static [Self] = &[Self::Id, Self::Access, Self::Userinfo];

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "id" => Some(Self::Id),
            "access" => Some(Self::Access),
            "userinfo" => Some(Self::Userinfo),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Id => "id",
            Self::Access => "access",
            Self::Userinfo => "userinfo",
        }
    }

    pub const fn doc(self) -> &'static str {
        match self {
            Self::Id => "Include claim in ID tokens",
            Self::Access => "Include claim in access tokens",
            Self::Userinfo => "Include claim in UserInfo endpoint response",
        }
    }
}

/// Named options accepted in client / scope `map ... (<key> = <val>)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientMapperOption {
    Client,
    FullPath,
    Multivalued,
    AggregateAttributes,
    ClaimType,
    Name,
}

impl ClientMapperOption {
    pub const ALL: &'static [Self] = &[
        Self::Client,
        Self::FullPath,
        Self::Multivalued,
        Self::AggregateAttributes,
        Self::ClaimType,
        Self::Name,
    ];

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "client" => Some(Self::Client),
            "full_path" => Some(Self::FullPath),
            "multivalued" => Some(Self::Multivalued),
            "aggregate_attributes" => Some(Self::AggregateAttributes),
            "type" => Some(Self::ClaimType),
            "name" => Some(Self::Name),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::FullPath => "full_path",
            Self::Multivalued => "multivalued",
            Self::AggregateAttributes => "aggregate_attributes",
            Self::ClaimType => "type",
            Self::Name => "name",
        }
    }

    pub const fn type_label(self) -> &'static str {
        match self {
            Self::Client => "client.<id>",
            Self::FullPath | Self::Multivalued | Self::AggregateAttributes => "bool",
            Self::ClaimType => "String | long | int | boolean | JSON",
            Self::Name => "string",
        }
    }

    pub const fn doc(self) -> &'static str {
        match self {
            Self::Client => "Client whose roles are mapped (`map client_roles`)",
            Self::FullPath => "Include full group path with leading `/` (`map groups`)",
            Self::Multivalued => {
                "Emit claim as JSON array (`map user_attribute`, `map realm_roles`, `map client_roles`)"
            }
            Self::AggregateAttributes => {
                "Aggregate values across user and groups (`map user_attribute`)"
            }
            Self::ClaimType => "Keycloak OIDC claim value type",
            Self::Name => "Custom Keycloak protocol mapper name",
        }
    }
}

/// Named options accepted in IdP `map ... (<key> = <val>)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdpMapperOption {
    Sync,
    Name,
    Regex,
}

impl IdpMapperOption {
    pub const ALL: &'static [Self] = &[Self::Sync, Self::Name, Self::Regex];

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "sync" => Some(Self::Sync),
            "name" => Some(Self::Name),
            "regex" => Some(Self::Regex),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Name => "name",
            Self::Regex => "regex",
        }
    }

    pub const fn type_label(self) -> &'static str {
        match self {
            Self::Sync => "force | import | legacy",
            Self::Name => "string",
            Self::Regex => "bool",
        }
    }

    pub const fn doc(self) -> &'static str {
        match self {
            Self::Sync => "Synchronization mode for this IdP mapper.",
            Self::Name => "Custom Keycloak identity provider mapper name.",
            Self::Regex => "Match the claim value as a regular expression.",
        }
    }
}

/// Built-in Keycloak required action aliases (`required_action "<alias>" { ... }`).
pub const REQUIRED_ACTION_ALIASES: &[(&str, &str)] = &[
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

/// Standard Keycloak event listener SPIs (`events { listeners = [...] }`).
pub const EVENT_LISTENERS: &[(&str, &str)] = &[
    (
        "jboss-logging",
        "Log Keycloak events to server stdout/stderr",
    ),
    ("email", "Send email notifications for selected events"),
];

/// Standard Keycloak realm event types (`events { enabled_event_types = [...] }`).
#[rustfmt::skip]
pub const KEYCLOAK_EVENT_TYPES: &[&str] = &[
    "LOGIN", "LOGIN_ERROR", "LOGOUT", "LOGOUT_ERROR", "REGISTER", "REGISTER_ERROR",
    "CODE_TO_TOKEN", "CODE_TO_TOKEN_ERROR", "REFRESH_TOKEN", "REFRESH_TOKEN_ERROR",
    "CLIENT_LOGIN", "CLIENT_LOGIN_ERROR", "UPDATE_PASSWORD", "UPDATE_EMAIL",
    "UPDATE_TOTP", "REMOVE_TOTP", "VERIFY_EMAIL", "RESET_PASSWORD",
    "IDENTITY_PROVIDER_LOGIN", "IDENTITY_PROVIDER_FIRST_LOGIN",
];

/// Built-in Keycloak user model properties (`map user_property "<prop>" -> ...`).
pub const USER_PROPERTIES: &[(&str, &str)] = &[
    ("email", "User email address"),
    ("username", "User login username"),
    ("firstName", "User first name"),
    ("lastName", "User last name"),
];

/// Keycloak User Profile permission scopes (`required_for`, `view_by`, `edit_by`).
pub const USER_PROFILE_ROLES: &[(&str, &str)] = &[
    ("user", "End users (Account Console / registration)"),
    ("admin", "Realm administrators"),
];

/// Built-in Keycloak themes shipped out of the box.
pub const BUILTIN_THEMES: &[(&str, &str)] = &[
    ("keycloak.v2", "Default Keycloak v2 theme"),
    ("base", "Minimal base Keycloak theme"),
];

/// Built-in Keycloak clients and their standard client-scoped roles (`builtin.<client>.<role>`).
#[rustfmt::skip]
pub const BUILTIN_CLIENTS: &[(&str, &str, &[&str])] = &[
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

pub fn lookup_var_type(name: &str) -> Option<&'static str> {
    VAR_TYPES.iter().find(|(k, _)| *k == name).map(|(_, d)| *d)
}

pub fn lookup_idp_kind(name: &str) -> Option<&'static str> {
    IDP_PROVIDER_KINDS
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, d)| *d)
}

pub fn lookup_claim_value_type(name: &str) -> Option<&'static str> {
    CLAIM_VALUE_TYPES
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, d)| *d)
}

/// Format seconds into Go/Keycloak Terraform duration format (e.g. `14d` -> `"336h0m0s"`, `5m` -> `"5m0s"`).
pub fn format_keycloak_duration(total_seconds: u64) -> String {
    let hours = total_seconds / 3600;
    let rem = total_seconds % 3600;
    let mins = rem / 60;
    let secs = rem % 60;
    if hours > 0 {
        format!("{hours}h{mins}m{secs}s")
    } else if mins > 0 {
        format!("{mins}m{secs}s")
    } else {
        format!("{secs}s")
    }
}

/// Extract `scheme://host[:port]` from an HTTP(S) redirect URI if it represents a concrete origin.
pub fn extract_origin(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split('/').next()?;
    if authority.is_empty() || authority.contains('*') {
        return None;
    }
    // Skip bare loopback wildcards like `http://localhost/*` or `http://127.0.0.1/*`
    // unless a specific port is given (e.g. `http://localhost:4444/`).
    if (authority == "localhost" || authority == "127.0.0.1") && uri.ends_with("/*") {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_durations_like_keycloak_provider() {
        assert_eq!(format_keycloak_duration(300), "5m0s");
        assert_eq!(format_keycloak_duration(14 * 86_400), "336h0m0s");
        assert_eq!(format_keycloak_duration(60 * 86_400), "1440h0m0s");
        assert_eq!(format_keycloak_duration(45), "45s");
    }

    #[test]
    fn extracts_origins() {
        assert_eq!(
            extract_origin("https://grafana.acme.example/login/generic_oauth").as_deref(),
            Some("https://grafana.acme.example")
        );
        assert_eq!(
            extract_origin("http://localhost:4444/").as_deref(),
            Some("http://localhost:4444")
        );
        assert_eq!(extract_origin("http://localhost/*"), None);
        assert_eq!(extract_origin("/*"), None);
    }
}
