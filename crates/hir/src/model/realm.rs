use std::collections::{BTreeMap, BTreeSet};

use realmspec_source::Span;

use crate::ids::{
    ClientId, FlowAlias, GroupPath, IdpAlias, RealmName, RoleName, ScopeName, VarName,
};
use crate::model::{
    Client, ClientScope, Flow, HclExpr, Idp, ImportBlock, LetBinding, MovedBlock, SamlClient,
    SamlIdp,
};

#[derive(Debug, Clone)]
pub struct Realm {
    pub name: RealmName,
    pub display_name: Option<String>,
    pub enabled: bool,
    pub registration_allowed: bool,
    pub reset_password_allowed: bool,
    pub login_with_email_allowed: bool,
    pub duplicate_emails_allowed: bool,
    pub remember_me: bool,
    pub verify_email: bool,
    pub edit_username_allowed: bool,
    pub ssl_required: String,
    pub access_token_lifespan: Option<String>,
    pub sso_session_idle_timeout: Option<String>,
    pub sso_session_max_lifespan: Option<String>,
    pub default_signature_algorithm: Option<String>,
    pub login_theme: Option<String>,
    pub account_theme: Option<String>,
    pub email_theme: Option<String>,
    /// Verbatim `hcl { ... }` bodies injected inside `resource "keycloak_realm"`.
    pub hcl_blocks: Vec<String>,
    /// Verbatim sibling HCL blocks appended to `<realm>.gen.tf`.
    pub hcl_resources: Vec<String>,
    pub moved_blocks: Vec<MovedBlock>,
    pub import_blocks: Vec<ImportBlock>,
    pub default_roles: Vec<RoleRef>,
    pub default_groups: Vec<GroupPath>,
    pub smtp: Option<SmtpConfig>,
    pub password_policy: Option<String>,
    pub otp_policy: Option<OtpPolicy>,
    pub brute_force: Option<BruteForcePolicy>,
    pub webauthn: Option<WebAuthnPolicy>,
    pub webauthn_passwordless: Option<WebAuthnPolicy>,
    pub events: Option<RealmEvents>,
    pub flow_bindings: Option<FlowBindings>,
    pub required_actions: BTreeMap<String, RequiredAction>,
    pub user_profile: Option<UserProfile>,
    pub localization: Option<Localization>,
    pub organizations: BTreeMap<String, Organization>,
    pub ldap_providers: BTreeMap<String, LdapProvider>,
    pub saml_clients: BTreeMap<ClientId, SamlClient>,
    pub saml_idps: BTreeMap<IdpAlias, SamlIdp>,
    pub users: BTreeMap<String, DeclarativeUser>,

    pub roles: BTreeMap<RoleName, Role>,
    pub groups: BTreeMap<GroupPath, Group>,
    /// Realm-scoped compile-time `let <name> = <expr>` bindings.
    pub lets: BTreeMap<String, LetBinding>,
    pub clients: BTreeMap<ClientId, Client>,
    pub client_scopes: BTreeMap<ScopeName, ClientScope>,
    /// Optional `client_secrets = var.<map>` convention for confidential OIDC clients.
    pub client_secrets_var: Option<VarName>,
    pub flows: BTreeMap<FlowAlias, Flow>,
    pub idps: BTreeMap<IdpAlias, Idp>,
    /// Built-in Keycloak client roles referenced in this realm (e.g. `("realm-management", "realm-admin")`).
    pub builtin_roles: BTreeSet<(ClientId, RoleName)>,
    pub span: Span,
}

impl Realm {
    pub fn new(name: impl Into<RealmName>, span: Span) -> Self {
        Self {
            name: name.into(),
            display_name: None,
            enabled: true,
            registration_allowed: false,
            reset_password_allowed: false,
            login_with_email_allowed: true,
            duplicate_emails_allowed: false,
            remember_me: false,
            verify_email: false,
            edit_username_allowed: false,
            ssl_required: "external".to_string(),
            access_token_lifespan: None,
            sso_session_idle_timeout: None,
            sso_session_max_lifespan: None,
            default_signature_algorithm: None,
            login_theme: None,
            account_theme: None,
            email_theme: None,
            hcl_blocks: Vec::new(),
            hcl_resources: Vec::new(),
            moved_blocks: Vec::new(),
            import_blocks: Vec::new(),
            default_roles: Vec::new(),
            default_groups: Vec::new(),
            smtp: None,
            password_policy: None,
            otp_policy: None,
            brute_force: None,
            webauthn: None,
            webauthn_passwordless: None,
            events: None,
            flow_bindings: None,
            required_actions: BTreeMap::new(),
            user_profile: None,
            localization: None,
            organizations: BTreeMap::new(),
            ldap_providers: BTreeMap::new(),
            saml_clients: BTreeMap::new(),
            saml_idps: BTreeMap::new(),
            users: BTreeMap::new(),
            roles: BTreeMap::new(),
            groups: BTreeMap::new(),
            lets: BTreeMap::new(),
            clients: BTreeMap::new(),
            client_scopes: BTreeMap::new(),
            client_secrets_var: None,
            flows: BTreeMap::new(),
            idps: BTreeMap::new(),
            builtin_roles: BTreeSet::new(),
            span,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: HclExpr,
    pub port: Option<HclExpr>,
    pub from: HclExpr,
    pub from_display_name: Option<HclExpr>,
    pub reply_to: Option<HclExpr>,
    pub ssl: bool,
    pub starttls: bool,
    pub username: Option<HclExpr>,
    pub password: Option<HclExpr>,
}

#[derive(Debug, Clone)]
pub struct OtpPolicy {
    pub otp_type: String,
    pub algorithm: String,
    pub digits: i64,
    pub period: i64,
    pub look_ahead_window: i64,
    pub initial_counter: i64,
}

#[derive(Debug, Clone)]
pub struct BruteForcePolicy {
    pub permanent_lockout: bool,
    pub max_login_failures: i64,
    pub wait_increment_seconds: i64,
    pub max_failure_wait_seconds: i64,
    pub minimum_quick_login_wait_seconds: i64,
    pub quick_login_check_milli_seconds: i64,
    pub failure_reset_time_seconds: i64,
}

#[derive(Debug, Clone)]
pub struct WebAuthnPolicy {
    pub rp_entity_name: String,
    pub rp_id: Option<String>,
    pub signature_algorithms: Vec<String>,
    pub attestation_conveyance_preference: Option<String>,
    pub authenticator_attachment: Option<String>,
    pub require_resident_key: Option<String>,
    pub user_verification_requirement: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RealmEvents {
    pub events_enabled: bool,
    pub events_expiration: Option<i64>,
    pub admin_events_enabled: bool,
    pub admin_events_details_enabled: bool,
    pub events_listeners: Vec<String>,
    pub enabled_event_types: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum FlowBindingTarget {
    DeclaredFlow(FlowAlias),
    BuiltinAlias(String),
}

#[derive(Debug, Clone, Default)]
pub struct FlowBindings {
    pub browser_flow: Option<FlowBindingTarget>,
    pub registration_flow: Option<FlowBindingTarget>,
    pub direct_grant_flow: Option<FlowBindingTarget>,
    pub reset_credentials_flow: Option<FlowBindingTarget>,
    pub client_authentication_flow: Option<FlowBindingTarget>,
    pub docker_authentication_flow: Option<FlowBindingTarget>,
    pub first_broker_login_flow: Option<FlowBindingTarget>,
}

#[derive(Debug, Clone)]
pub struct RequiredAction {
    pub alias: String,
    pub name: String,
    pub enabled: bool,
    pub default_action: bool,
    pub priority: Option<i64>,
    pub config: BTreeMap<String, String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct UserProfile {
    pub unmanaged_attribute_policy: Option<String>,
    pub attributes: Vec<UserProfileAttribute>,
}

#[derive(Debug, Clone)]
pub struct UserProfileAttribute {
    pub name: String,
    pub display_name: Option<String>,
    pub required_for: Vec<String>,
    pub view_by: Vec<String>,
    pub edit_by: Vec<String>,
    pub multivalued: bool,
}

#[derive(Debug, Clone)]
pub struct Localization {
    pub default_locale: String,
    pub supported_locales: Vec<String>,
    pub messages: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone)]
pub struct Organization {
    pub name: String,
    pub alias: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub domains: Vec<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct LdapProvider {
    pub name: String,
    pub connection_url: String,
    pub users_dn: String,
    pub bind_dn: Option<String>,
    pub bind_credential: Option<HclExpr>,
    pub vendor: String,
    pub edit_mode: String,
    pub username_attr: String,
    pub rdn_attr: String,
    pub uuid_attr: String,
    pub user_object_classes: Vec<String>,
    pub attr_mappers: Vec<(String, String)>,
    pub sync_groups: Option<LdapGroupSync>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct LdapGroupSync {
    pub groups_dn: String,
    pub mode: String,
    pub group_name_attr: String,
    pub group_object_classes: Vec<String>,
    pub membership_attr: String,
}

#[derive(Debug, Clone)]
pub struct DeclarativeUser {
    pub username: String,
    pub email: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub enabled: bool,
    pub email_verified: bool,
    pub initial_password: Option<HclExpr>,
    pub temporary_password: bool,
    pub roles: Vec<RoleRef>,
    pub groups: Vec<GroupPath>,
    pub attributes: BTreeMap<String, String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Role {
    pub name: RoleName,
    pub description: Option<String>,
    pub composite_roles: Vec<RoleRef>,
    /// True when synthesized automatically (e.g. by a cross-realm broker IdP) so
    /// explicit `access_gate` labels or role declarations can override its description.
    pub auto_generated: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum RoleRef {
    RealmRole {
        realm: RealmName,
        name: RoleName,
    },
    ClientRole {
        realm: RealmName,
        client_id: ClientId,
        name: RoleName,
    },
    BuiltinClientRole {
        realm: RealmName,
        client_id: ClientId,
        name: RoleName,
    },
}

#[derive(Debug, Clone)]
pub struct Group {
    pub path: GroupPath,
    pub name: String,
    pub description: Option<String>,
    pub parent_path: Option<GroupPath>,
    pub roles: Vec<RoleRef>,
    pub hcl_blocks: Vec<String>,
    pub span: Span,
}
