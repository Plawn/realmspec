use std::collections::BTreeMap;

use realmspec_source::Span;

use crate::ids::{ClientId, FlowAlias, RoleName, ScopeName};
use crate::model::{HclExpr, Role, RoleRef};

#[derive(Debug, Clone)]
pub struct Client {
    pub id: ClientId,
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub public: bool,
    /// True when declared via the `: broker` archetype (or auto-created for intra-instance IdP).
    pub is_broker: bool,
    pub secret: Option<HclExpr>,
    pub standard_flow: bool,
    pub implicit_flow: bool,
    pub direct_access_grants: bool,
    pub service_accounts: bool,
    pub full_scope_allowed: bool,
    pub frontchannel_logout: bool,
    pub backchannel_logout_session: bool,
    pub pkce: Option<String>,
    pub root_url: Option<String>,
    pub base_url: Option<String>,
    pub admin_url: Option<String>,
    pub redirect_uris: Vec<String>,
    pub web_origins: Vec<String>,
    pub web_origins_explicit: bool,
    pub post_logout_redirect_uris: Vec<String>,
    pub default_scopes: Option<Vec<ScopeName>>,
    pub optional_scopes: Option<Vec<ScopeName>>,
    pub roles: BTreeMap<RoleName, Role>,
    pub service_account_roles: Vec<RoleRef>,
    pub scope_mappings: Vec<RoleRef>,
    pub audience_mappers: Vec<AudienceMapper>,
    pub realm_role_mappers: Vec<RealmRoleMapper>,
    pub client_role_mappers: Vec<ClientRoleMapper>,
    pub group_mappers: Vec<GroupMapper>,
    pub user_attribute_mappers: Vec<UserAttributeMapper>,
    pub user_property_mappers: Vec<UserPropertyMapper>,
    pub hardcoded_claim_mappers: Vec<HardcodedClaimMapper>,
    pub authorization: Option<ClientAuthorization>,
    pub browser_flow_override: Option<FlowOverride>,
    pub hcl_blocks: Vec<String>,
    pub span: Span,
}

impl Client {
    pub fn new(id: impl Into<ClientId>, span: Span) -> Self {
        Self {
            id: id.into(),
            name: None,
            description: None,
            enabled: true,
            public: false,
            is_broker: false,
            secret: None,
            standard_flow: true,
            implicit_flow: false,
            direct_access_grants: false,
            service_accounts: false,
            full_scope_allowed: true,
            frontchannel_logout: false,
            backchannel_logout_session: true,
            pkce: None,
            root_url: None,
            base_url: None,
            admin_url: None,
            redirect_uris: Vec::new(),
            web_origins: Vec::new(),
            web_origins_explicit: false,
            post_logout_redirect_uris: Vec::new(),
            default_scopes: None,
            optional_scopes: None,
            roles: BTreeMap::new(),
            service_account_roles: Vec::new(),
            scope_mappings: Vec::new(),
            audience_mappers: Vec::new(),
            realm_role_mappers: Vec::new(),
            client_role_mappers: Vec::new(),
            group_mappers: Vec::new(),
            user_attribute_mappers: Vec::new(),
            user_property_mappers: Vec::new(),
            hardcoded_claim_mappers: Vec::new(),
            authorization: None,
            browser_flow_override: None,
            hcl_blocks: Vec::new(),
            span,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SamlClient {
    pub id: ClientId,
    pub name: Option<String>,
    pub description: Option<String>,
    pub enabled: bool,
    pub root_url: Option<String>,
    pub valid_redirect_uris: Vec<String>,
    pub assertion_consumer_post_url: Option<String>,
    pub master_saml_processing_url: Option<String>,
    pub sign_documents: bool,
    pub sign_assertions: bool,
    pub name_id_format: String,
    pub hcl_blocks: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ClientScope {
    pub name: ScopeName,
    pub description: Option<String>,
    pub consent_screen_text: Option<String>,
    pub include_in_token_scope: bool,
    pub gui_order: Option<i64>,
    pub audience_mappers: Vec<AudienceMapper>,
    pub realm_role_mappers: Vec<RealmRoleMapper>,
    pub client_role_mappers: Vec<ClientRoleMapper>,
    pub group_mappers: Vec<GroupMapper>,
    pub user_attribute_mappers: Vec<UserAttributeMapper>,
    pub user_property_mappers: Vec<UserPropertyMapper>,
    pub hardcoded_claim_mappers: Vec<HardcodedClaimMapper>,
    pub hcl_blocks: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AudienceMapper {
    pub name: String,
    pub included_client_audience: Option<ClientId>,
    pub included_custom_audience: Option<String>,
    pub add_to_access_token: bool,
    pub add_to_id_token: bool,
}

#[derive(Debug, Clone)]
pub struct RealmRoleMapper {
    pub name: String,
    pub claim_name: String,
    pub multivalued: bool,
    pub add_to_access_token: bool,
    pub add_to_id_token: bool,
    pub add_to_userinfo: bool,
}

#[derive(Debug, Clone)]
pub struct ClientRoleMapper {
    pub name: String,
    pub claim_name: String,
    pub client_id_for_role_mappings: Option<ClientId>,
    pub multivalued: bool,
    pub add_to_access_token: bool,
    pub add_to_id_token: bool,
    pub add_to_userinfo: bool,
}

#[derive(Debug, Clone)]
pub struct UserAttributeMapper {
    pub name: String,
    pub user_attribute: String,
    pub claim_name: String,
    pub claim_value_type: String,
    pub multivalued: bool,
    pub aggregate_attributes: bool,
    pub add_to_access_token: bool,
    pub add_to_id_token: bool,
    pub add_to_userinfo: bool,
}

#[derive(Debug, Clone)]
pub struct UserPropertyMapper {
    pub name: String,
    pub user_property: String,
    pub claim_name: String,
    pub claim_value_type: String,
    pub add_to_access_token: bool,
    pub add_to_id_token: bool,
    pub add_to_userinfo: bool,
}

#[derive(Debug, Clone)]
pub struct HardcodedClaimMapper {
    pub name: String,
    pub claim_name: String,
    pub claim_value: String,
    pub claim_value_type: String,
    pub add_to_access_token: bool,
    pub add_to_id_token: bool,
    pub add_to_userinfo: bool,
}

#[derive(Debug, Clone)]
pub struct GroupMapper {
    pub name: String,
    pub claim_name: String,
    pub full_path: bool,
    pub add_to_access_token: bool,
    pub add_to_id_token: bool,
    pub add_to_userinfo: bool,
}

#[derive(Debug, Clone)]
pub struct FlowOverride {
    pub flow_alias: FlowAlias,
    /// If `Some(cond)`, emits a `dynamic "authentication_flow_binding_overrides"` gated by `cond`.
    pub condition: Option<HclExpr>,
}

#[derive(Debug, Clone)]
pub struct ClientAuthorization {
    pub policy_enforcement_mode: String,
    pub decision_strategy: String,
    pub scopes: Vec<String>,
    pub resources: Vec<AuthzResource>,
    pub role_policies: Vec<AuthzRolePolicy>,
    pub permissions: Vec<AuthzPermission>,
}

#[derive(Debug, Clone)]
pub struct AuthzResource {
    pub name: String,
    pub uris: Vec<String>,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthzRolePolicy {
    pub name: String,
    pub description: Option<String>,
    pub decision_strategy: String,
    pub logic: String,
    pub roles: Vec<RoleRef>,
}

#[derive(Debug, Clone)]
pub struct AuthzPermission {
    pub name: String,
    pub description: Option<String>,
    pub decision_strategy: String,
    pub resources: Vec<String>,
    pub scopes: Vec<String>,
    pub policies: Vec<String>,
    pub span: Span,
}
