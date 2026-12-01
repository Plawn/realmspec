use std::collections::BTreeMap;

use realmspec_source::Span;

use crate::ids::{ClientId, GroupPath, IdpAlias, RealmName, RoleName};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocialIdpKind {
    GitHub,
    Google,
    GitLab,
    Microsoft,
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
    pub sync_mode: String,
    pub first_broker_login_flow: Option<String>,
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
    pub sync_mode: String,
    pub regex: bool,
}

#[derive(Debug, Clone)]
pub struct IdpClaimRoleMapper {
    pub name: String,
    pub claim: String,
    pub expected_value: String,
    pub target_role: RoleName,
    pub sync_mode: String,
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
    pub sync_mode: String,
    pub trust_email: bool,
    pub first_broker_login_flow: Option<String>,
    pub hcl_blocks: Vec<String>,
    pub span: Span,
}
