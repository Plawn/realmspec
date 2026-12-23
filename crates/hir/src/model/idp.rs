use std::collections::BTreeMap;
use std::fmt;

use realmspec_source::Span;

use crate::ids::{ClientId, FlowAlias, GroupPath, IdpAlias, RealmName, RoleName};
use crate::model::HclExpr;

#[derive(Debug, Clone)]
pub enum HirIdpOrigin {
    SameInstanceRealm {
        source_realm: RealmName,
        broker_client_id: ClientId,
        /// Base URL template derived from `provider keycloak { url = ... }` (e.g. `${var.keycloak_url}`).
        base_url: String,
    },
    ExternalIssuer {
        issuer: String,
        client_id: HclExpr,
        client_secret: HclExpr,
    },
    Social {
        kind: SocialIdpKind,
        client_id: HclExpr,
        client_secret: HclExpr,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SocialIdpKind {
    GitHub,
    Google,
    GitLab,
    Microsoft,
}

impl SocialIdpKind {
    pub const fn provider_id(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::Google => "google",
            Self::GitLab => "gitlab",
            Self::Microsoft => "microsoft",
        }
    }
}

/// Strongly-typed Identity Provider kind declared on `extern idp <name> : <kind>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdpKind {
    Oidc,
    KeycloakOidc,
    Saml,
    Social(SocialIdpKind),
}

impl IdpKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "oidc" => Some(Self::Oidc),
            "keycloak_oidc" | "keycloak-oidc" => Some(Self::KeycloakOidc),
            "saml" => Some(Self::Saml),
            "github" => Some(Self::Social(SocialIdpKind::GitHub)),
            "google" => Some(Self::Social(SocialIdpKind::Google)),
            "gitlab" => Some(Self::Social(SocialIdpKind::GitLab)),
            "microsoft" => Some(Self::Social(SocialIdpKind::Microsoft)),
            _ => None,
        }
    }

    pub const fn as_dsl_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::KeycloakOidc => "keycloak_oidc",
            Self::Saml => "saml",
            Self::Social(s) => s.provider_id(),
        }
    }
}

impl fmt::Display for IdpKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_dsl_str())
    }
}

/// Keycloak Identity Provider / mapper profile sync mode (`IMPORT`, `FORCE`, or `LEGACY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncMode {
    Import,
    Force,
    Legacy,
}

impl SyncMode {
    pub const DSL_VALUES: &'static [&'static str] = &["import", "force", "legacy"];

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "import" | "IMPORT" => Some(Self::Import),
            "force" | "FORCE" => Some(Self::Force),
            "legacy" | "LEGACY" => Some(Self::Legacy),
            _ => None,
        }
    }

    pub const fn as_keycloak_str(self) -> &'static str {
        match self {
            Self::Import => "IMPORT",
            Self::Force => "FORCE",
            Self::Legacy => "LEGACY",
        }
    }
}

impl fmt::Display for SyncMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_keycloak_str())
    }
}

#[derive(Debug, Clone)]
pub struct Idp {
    pub alias: IdpAlias,
    pub display_name: Option<String>,
    pub provider_id: String,
    pub enabled: bool,
    pub when: Option<HclExpr>,
    pub origin: HirIdpOrigin,
    pub default_scopes: String,
    pub validate_signature: bool,
    pub backchannel_supported: bool,
    pub trust_email: bool,
    pub store_token: bool,
    pub sync_mode: SyncMode,
    pub first_broker_login_flow: Option<String>,
    /// Flow enforcing the realm's `access_gate` once this IdP has authenticated the user.
    pub post_broker_login_flow: Option<FlowAlias>,
    pub pkce_enabled: bool,
    pub pkce_method: Option<String>,
    pub allow_admin_role_mapping: bool,
    pub extra_config: BTreeMap<String, String>,
    pub mappers: Vec<IdpClaimGroupMapper>,
    pub role_mappers: Vec<IdpClaimRoleMapper>,
    pub hcl_blocks: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct IdpClaimGroupMapper {
    pub name: String,
    pub claim: String,
    pub expected_value: String,
    /// Canonical group path without leading slash (e.g. `ledger-admins`).
    pub target_group_path: GroupPath,
    pub sync_mode: SyncMode,
    pub regex: bool,
}

#[derive(Debug, Clone)]
pub struct IdpClaimRoleMapper {
    pub name: String,
    pub claim: String,
    pub expected_value: String,
    pub target_role: RoleName,
    pub sync_mode: SyncMode,
}

#[derive(Debug, Clone)]
pub struct SamlIdp {
    pub alias: IdpAlias,
    pub display_name: Option<String>,
    pub enabled: bool,
    pub when: Option<HclExpr>,
    pub entity_id: String,
    pub sso_url: String,
    pub slo_url: Option<String>,
    pub signing_certificate: Option<HclExpr>,
    pub name_id_policy_format: Option<String>,
    pub sync_mode: SyncMode,
    pub trust_email: bool,
    pub first_broker_login_flow: Option<String>,
    /// Flow enforcing the realm's `access_gate` once this IdP has authenticated the user.
    pub post_broker_login_flow: Option<FlowAlias>,
    pub hcl_blocks: Vec<String>,
    pub span: Span,
}
