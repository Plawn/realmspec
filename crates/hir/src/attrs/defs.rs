use crate::attrs::AttrType::*;
use crate::define_attrs;

const SSL_MODES: &[(&str, &str)] = &[
    (
        "external",
        "Require HTTPS for external requests (recommended default)",
    ),
    (
        "all",
        "Require HTTPS for all requests including internal/loopback",
    ),
    ("none", "Disable HTTPS requirement (triggers W303 warning)"),
];
const SIGNATURE_ALGS: &[(&str, &str)] = &[
    ("RS256", "RSA + SHA-256 (standard OIDC default)"),
    ("ES256", "ECDSA P-256 + SHA-256"),
    ("PS256", "RSASSA-PSS + SHA-256"),
    ("RS384", "RSA + SHA-384"),
    ("RS512", "RSA + SHA-512"),
    ("ES384", "ECDSA P-384 + SHA-384"),
    ("ES512", "ECDSA P-521 + SHA-512"),
];
const PKCE_METHODS: &[(&str, &str)] = &[
    ("S256", "SHA-256 PKCE code challenge (recommended)"),
    ("none", "Disable PKCE (triggers W304 on public clients)"),
];
const SYNC_MODES: &[(&str, &str)] = &[
    ("import", "Import user profile/mappers only on first login"),
    ("force", "Synchronize user profile/mappers on every login"),
    ("legacy", "Use Keycloak legacy sync behavior"),
];
const ADMIN_ROLE_MAPPING: &[(&str, &str)] = &[
    (
        "auto",
        "Automatically enable if mapped groups grant `realm-management.*`",
    ),
    (
        "true",
        "Always allow mapping `realm-management.*` roles via broker",
    ),
    (
        "false",
        "Forbid mapping `realm-management.*` roles via broker",
    ),
];
const OTP_TYPES: &[(&str, &str)] = &[
    ("totp", "Time-based One-Time Password (RFC 6238)"),
    ("hotp", "HMAC counter-based One-Time Password (RFC 4226)"),
];
const OTP_ALGS: &[(&str, &str)] = &[
    ("HmacSHA256", "HMAC-SHA256 (stronger modern standard)"),
    (
        "HmacSHA1",
        "HMAC-SHA1 (widest authenticator app compatibility)",
    ),
    ("HmacSHA512", "HMAC-SHA512"),
];
const OTP_DIGITS: &[(&str, &str)] = &[
    ("6", "6-digit OTP code (standard)"),
    ("8", "8-digit OTP code"),
];
const HASH_ALGS: &[(&str, &str)] = &[
    ("\"pbkdf2-sha256\"", "PBKDF2 with HMAC-SHA256"),
    ("\"pbkdf2-sha512\"", "PBKDF2 with HMAC-SHA512"),
    ("\"argon2\"", "Argon2id password hashing (Keycloak 24+)"),
];
const WEBAUTHN_ALGS: &[(&str, &str)] = &[
    ("ES256", "ECDSA P-256 (COSE -7)"),
    ("RS256", "RSASSA-PKCS1-v1_5 SHA-256 (COSE -257)"),
    ("ES384", "ECDSA P-384 (COSE -35)"),
    ("ES512", "ECDSA P-521 (COSE -36)"),
    ("RS384", "RSASSA-PKCS1-v1_5 SHA-384 (COSE -258)"),
    ("RS512", "RSASSA-PKCS1-v1_5 SHA-512 (COSE -259)"),
    ("PS256", "RSASSA-PSS SHA-256 (COSE -37)"),
    ("Ed25519", "EdDSA Ed25519 (COSE -8)"),
];
const WEBAUTHN_ATTESTATION: &[(&str, &str)] = &[
    ("none", "No attestation statement requested"),
    ("indirect", "Allow anonymized attestation"),
    ("direct", "Request direct authenticator attestation"),
];
const WEBAUTHN_ATTACHMENT: &[(&str, &str)] = &[
    (
        "platform",
        "Built-in platform authenticator (Touch ID, Windows Hello)",
    ),
    ("cross-platform", "Roaming security key (YubiKey, USB/NFC)"),
    (
        "not-specified",
        "Allow both platform and roaming authenticators",
    ),
];
const WEBAUTHN_RESIDENT_KEY: &[(&str, &str)] = &[
    ("Yes", "Require discoverable credential / passkey"),
    ("No", "Do not require resident key"),
    (
        "not-specified",
        "Leave resident key requirement unspecified",
    ),
];
const WEBAUTHN_USER_VERIF: &[(&str, &str)] = &[
    ("required", "Always require biometric/PIN verification"),
    ("preferred", "Prefer user verification when supported"),
    ("discouraged", "Do not prompt for user verification"),
];
const UNMANAGED_ATTR_POLICIES: &[(&str, &str)] = &[
    (
        "ADMIN_EDIT",
        "Admins can view and edit unmanaged user attributes",
    ),
    (
        "ADMIN_VIEW",
        "Admins can view unmanaged attributes (read-only)",
    ),
    (
        "ENABLED",
        "Allow users and admins to read/write unmanaged attributes",
    ),
];
const LDAP_VENDORS: &[(&str, &str)] = &[
    ("ad", "Microsoft Active Directory"),
    ("rhds", "Red Hat Directory Server / 389ds"),
    ("tivoli", "IBM Tivoli Directory Server"),
    ("edirectory", "Novell eDirectory"),
    ("other", "Generic OpenLDAP / RFC 2307 directory"),
];
const LDAP_EDIT_MODES: &[(&str, &str)] = &[
    ("READ_ONLY", "Read-only federation (no writes to LDAP)"),
    ("WRITABLE", "Propagate user changes back to LDAP"),
    (
        "UNSYNCED",
        "Allow local Keycloak edits without writing back to LDAP",
    ),
];
const LDAP_GROUP_MODES: &[(&str, &str)] = &[
    ("READ_ONLY", "Read-only group sync from LDAP"),
    ("LDAP_ONLY", "Query group memberships directly from LDAP"),
    ("IMPORT", "Import groups once on first sync"),
];
const SAML_NAME_ID_FORMATS: &[(&str, &str)] = &[
    ("username", "Use Keycloak username as SAML NameID"),
    ("email", "Use user email address as SAML NameID"),
    ("persistent", "Persistent opaque SAML NameID"),
    ("transient", "Transient per-session SAML NameID"),
];
const AUTHZ_ENFORCEMENT: &[(&str, &str)] = &[
    (
        "ENFORCING",
        "Deny requests not explicitly permitted by policy",
    ),
    (
        "PERMISSIVE",
        "Allow requests when no matching policy exists",
    ),
    ("DISABLED", "Disable policy enforcement"),
];
const AUTHZ_DECISION: &[(&str, &str)] = &[
    (
        "UNANIMOUS",
        "All associated policies must evaluate to PERMIT",
    ),
    (
        "AFFIRMATIVE",
        "At least one associated policy must evaluate to PERMIT",
    ),
];
const AUTHZ_LOGIC: &[(&str, &str)] = &[
    ("POSITIVE", "Grant access when the user holds the role(s)"),
    ("NEGATIVE", "Invert policy outcome"),
];

const DUR_ACCESS: &[(&str, &str)] = &[
    ("5m", "5 minutes (Keycloak default)"),
    ("15m", "15 minutes"),
    ("1h", "1 hour"),
];
const DUR_SESSION_IDLE: &[(&str, &str)] = &[
    ("30m", "30 minutes (strict)"),
    ("12h", "12 hours"),
    ("14d", "14 days"),
    ("30d", "30 days"),
];
const DUR_SESSION_MAX: &[(&str, &str)] = &[
    ("10h", "10 hours (Keycloak default)"),
    ("30d", "30 days"),
    ("60d", "60 days"),
    ("90d", "90 days"),
];
const DUR_OTP_PERIOD: &[(&str, &str)] = &[
    ("30s", "30 seconds (RFC 6238 standard)"),
    ("60s", "60 seconds"),
];
const DUR_SHORT_WAIT: &[(&str, &str)] = &[("1m", "1 minute"), ("5m", "5 minutes")];
const DUR_MAX_WAIT: &[(&str, &str)] = &[
    ("15m", "15 minutes"),
    ("30m", "30 minutes"),
    ("1h", "1 hour"),
];
const DUR_RESET_TIME: &[(&str, &str)] = &[("12h", "12 hours"), ("24h", "24 hours")];
const DUR_EVENTS_EXP: &[(&str, &str)] = &[("7d", "7 days"), ("30d", "30 days"), ("90d", "90 days")];

define_attrs! {
    pub enum ProviderAttr as Provider {
        RequiredVersion("required_version") => "OpenTofu/Terraform version constraint (e.g. `\">= 1.11\"`)",
        Version("version") => "Keycloak provider version constraint (e.g. `\"~> 5.10\"`)",
        BackendLocal("backend_local") => "Path to local state file (e.g. `\"secrets/terraform.tfstate\"`)",
        Url("url"): Url => "Base URL of the Keycloak server",
        Realm("realm") => "Admin authentication realm (usually `\"master\"`)",
        ClientId("client_id") => "Admin CLI client ID (usually `\"admin-cli\"`)",
        Username("username") => "Admin username expression",
        Password("password"): Secret => "Admin password expression",
    }
}

define_attrs! {
    pub enum MovedAttr as Moved {
        From("from"): RawExpr => "Previous OpenTofu resource address",
        To("to"): RawExpr => "New OpenTofu resource address",
    }
}

define_attrs! {
    pub enum ImportAttr as Import {
        To("to"): RawExpr => "Target OpenTofu resource address to adopt",
        Id("id") => "Existing Keycloak resource ID to import",
    }
}

define_attrs! {
    pub enum RealmAttr as Realm {
        DisplayName("display_name") => "Realm display name shown on login screens",
        Enabled("enabled"): Bool => "Enable/disable this realm (bool)",
        Registration("registration"): Bool => "Allow user self-registration (bool)",
        ResetPassword("reset_password"): Bool => "Allow forgot-password flow (bool)",
        LoginWithEmail("login_with_email"): Bool => "Allow login using email address (bool)",
        DuplicateEmails("duplicate_emails"): Bool => "Allow duplicate user emails (bool)",
        RememberMe("remember_me"): Bool => "Show Remember Me checkbox on login (bool)",
        VerifyEmail("verify_email"): Bool => "Require email verification (bool)",
        EditUsername("edit_username"): Bool => "Allow users to change their username (bool)",
        Ssl("ssl"): Enum(SSL_MODES) => "SSL requirement (`external`, `all`, or `none`)",
        Signature("signature"): Enum(SIGNATURE_ALGS) => "Default token signature algorithm (e.g. `RS256`)",
        Theme("theme") => "Set login, account, and email themes together (or `none`)",
        DefaultRoles("default_roles"): RoleList => "Default roles automatically granted to every new user",
        DefaultGroups("default_groups"): GroupList => "Default groups automatically joined by every new user",
        ClientSecrets("client_secrets"): SecretMap => "Secret map (`var.<map(secret)>`) automatically supplying secrets for confidential OIDC clients by client ID",
    }
}

define_attrs! {
    pub enum TokenAttr as Token {
        Access("access"): Duration(DUR_ACCESS) => "Access token lifespan (e.g. `5m`)",
        SessionIdle("session_idle"): Duration(DUR_SESSION_IDLE) => "SSO session idle timeout (e.g. `14d`)",
        SessionMax("session_max"): Duration(DUR_SESSION_MAX) => "SSO session max lifespan (e.g. `60d`)",
    }
}

define_attrs! {
    pub enum ThemeAttr as Theme {
        Login("login") => "Login page theme name (or `none`)",
        Account("account") => "Account console theme name (or `none`)",
        Email("email") => "Email template theme name (or `none`)",
    }
}

define_attrs! {
    pub enum FlowBindingAttr as FlowBinding {
        Browser("browser"): FlowRef => "Default realm browser authentication flow",
        Registration("registration"): FlowRef => "Default realm registration flow",
        DirectGrant("direct_grant"): FlowRef => "Default realm direct grant flow",
        ResetCredentials("reset_credentials"): FlowRef => "Default realm reset credentials flow",
        ClientAuth("client_auth"): FlowRef => "Default client authentication flow",
        DockerAuth("docker_auth"): FlowRef => "Default Docker registry authentication flow",
        FirstBrokerLogin("first_broker_login"): FlowRef => "Default first broker login flow",
    }
}

define_attrs! {
    pub enum RequiredActionAttr as RequiredAction {
        Name("name") => "Display name of the required action",
        Enabled("enabled"): Bool => "Enable/disable this required action (bool)",
        DefaultAction("default"): Bool => "Assign automatically to new users (bool)",
        Priority("priority"): Int => "Execution order priority (int)",
        Config("config"): StringMap => "Optional map of action-specific string config",
    }
}

define_attrs! {
    pub enum SmtpAttr as Smtp {
        Host("host") => "SMTP server hostname",
        Port("port"): Int => "SMTP port (e.g. `587`)",
        From("from"): Email => "Sender email address",
        FromName("from_name") => "Sender display name",
        ReplyTo("reply_to"): Email => "Reply-to email address",
        Ssl("ssl"): Bool => "Enable implicit SSL/TLS (bool)",
        StartTls("starttls"): Bool => "Enable STARTTLS (bool)",
        Username("username") => "SMTP authentication username",
        Password("password"): Secret => "SMTP authentication password expression",
    }
}

define_attrs! {
    pub enum PasswordPolicyAttr as PasswordPolicy {
        MinLength("min_length"): Int => "Minimum password length (int)",
        UpperCase("upper_case"): Int => "Minimum uppercase letters (int)",
        LowerCase("lower_case"): Int => "Minimum lowercase letters (int)",
        Digits("digits"): Int => "Minimum digit characters (int)",
        SpecialChars("special_chars"): Int => "Minimum special characters (int)",
        NotUsername("not_username"): Bool => "Disallow username inside password (bool)",
        NotEmail("not_email"): Bool => "Disallow email inside password (bool)",
        History("history"): Int => "Remember last N passwords (int)",
        ExpireDays("expire_days"): Int => "Force password change after N days (int)",
        HashIterations("hash_iterations"): Int => "Password hash iterations (int)",
        HashAlgorithm("hash_algorithm"): Enum(HASH_ALGS) => "Password hash algorithm (e.g. `pbkdf2-sha256`)",
    }
}

define_attrs! {
    pub enum OtpPolicyAttr as OtpPolicy {
        Type("type"): Enum(OTP_TYPES) => "OTP type (`totp` or `hotp`)",
        Algorithm("algorithm"): Enum(OTP_ALGS) => "HMAC algorithm (`HmacSHA1`, `HmacSHA256`, or `HmacSHA512`)",
        Digits("digits"): Enum(OTP_DIGITS) => "Number of OTP digits (`6` or `8`)",
        Period("period"): Duration(DUR_OTP_PERIOD) => "TOTP time step duration (e.g. `30s`)",
        LookAhead("look_ahead"): Int => "Look-ahead window (int)",
        InitialCounter("initial_counter"): Int => "HOTP initial counter (int)",
    }
}

define_attrs! {
    pub enum BruteForceAttr as BruteForce {
        PermanentLockout("permanent_lockout"): Bool => "Lock account permanently until admin unlocks (bool)",
        MaxFailures("max_failures"): Int => "Max login failures before lockout (int)",
        WaitIncrement("wait_increment"): Duration(DUR_SHORT_WAIT) => "Initial lockout wait duration (e.g. `1m`)",
        MaxWait("max_wait"): Duration(DUR_MAX_WAIT) => "Maximum lockout wait duration (e.g. `15m`)",
        MinQuickLoginWait("min_quick_login_wait"): Duration(DUR_SHORT_WAIT) => "Minimum quick-login wait duration (e.g. `1m`)",
        QuickLoginCheckMs("quick_login_check_ms"): Int => "Quick-login detection threshold in ms",
        FailureResetTime("failure_reset_time"): Duration(DUR_RESET_TIME) => "Reset failure count after duration (e.g. `12h`)",
    }
}

define_attrs! {
    pub enum WebAuthnAttr as WebAuthn {
        RpEntityName("rp_entity_name") => "Relying Party display name",
        RpId("rp_id") => "Relying Party domain ID (e.g. `\"auth.acme.example\"`)",
        SignatureAlgorithms("signature_algorithms"): Enum(WEBAUTHN_ALGS) => "Allowed COSE algorithms (`[ES256, RS256]`)",
        AttestationConveyance("attestation_conveyance"): Enum(WEBAUTHN_ATTESTATION) => "`none`, `indirect`, or `direct`",
        AuthenticatorAttachment("authenticator_attachment"): Enum(WEBAUTHN_ATTACHMENT) => "`platform`, `cross-platform`, or `not-specified`",
        RequireResidentKey("require_resident_key"): Enum(WEBAUTHN_RESIDENT_KEY) => "`Yes`, `No`, or `not-specified`",
        UserVerification("user_verification"): Enum(WEBAUTHN_USER_VERIF) => "`required`, `preferred`, or `discouraged`",
    }
}

define_attrs! {
    pub enum EventsAttr as Events {
        Enabled("enabled"): Bool => "Persist user login events (bool)",
        Expiration("expiration"): Duration(DUR_EVENTS_EXP) => "Event retention duration (e.g. `30d`)",
        AdminEvents("admin_events"): Bool => "Persist admin events (bool)",
        AdminDetails("admin_details"): Bool => "Include JSON representation in admin events (bool)",
        Listeners("listeners"): StringList => "Event listener IDs (`[\"jboss-logging\"]`)",
        EnabledEventTypes("enabled_event_types"): StringList => "Event types to store (`[\"LOGIN\", \"LOGOUT\"]`)",
    }
}

define_attrs! {
    pub enum UserProfileAttr as UserProfile {
        UnmanagedAttributePolicy("unmanaged_attribute_policy"): Enum(UNMANAGED_ATTR_POLICIES) => "`ENABLED`, `ADMIN_VIEW`, or `ADMIN_EDIT`",
    }
}

define_attrs! {
    pub enum UserProfileFieldAttr as UserProfileField {
        DisplayName("display_name") => "Display label for this user attribute",
        RequiredFor("required_for"): StringList => "Roles for which this attribute is required (`[\"user\", \"admin\"]`)",
        ViewBy("view_by"): StringList => "Roles allowed to view this attribute",
        EditBy("edit_by"): StringList => "Roles allowed to edit this attribute",
        Multivalued("multivalued"): Bool => "Allow multiple values for this attribute (bool)",
    }
}

define_attrs! {
    pub enum LocalizationAttr as Localization {
        DefaultLocale("default_locale") => "Default realm locale (e.g. `\"fr\"`)",
        SupportedLocales("supported_locales"): StringList => "List of enabled realm locales (`[\"fr\", \"en\"]`)",
    }
}

define_attrs! {
    pub enum OrgAttr as Org {
        Alias("alias") => "Organization URL alias",
        Description("description") => "Organization description",
        Enabled("enabled"): Bool => "Enable/disable organization (bool)",
        Domains("domains"): StringList => "Verified email domains belonging to this organization",
    }
}

define_attrs! {
    pub enum LdapAttr as Ldap {
        ConnectionUrl("connection_url") => "LDAP server URL (`ldaps://...`)",
        UsersDn("users_dn") => "Base DN where users reside",
        BindDn("bind_dn") => "Service bind DN for LDAP queries",
        BindCredential("bind_credential"): Secret => "Service bind password expression",
        Vendor("vendor"): Enum(LDAP_VENDORS) => "Directory vendor (`ad`, `rhds`, `tivoli`, `edirectory`, or `other`)",
        EditMode("edit_mode"): Enum(LDAP_EDIT_MODES) => "`READ_ONLY`, `WRITABLE`, or `UNSYNCED`",
        UsernameAttr("username_attr") => "LDAP attribute mapped to username (e.g. `\"sAMAccountName\"`)",
        RdnAttr("rdn_attr") => "LDAP RDN attribute (e.g. `\"cn\"` or `\"uid\"`)",
        UuidAttr("uuid_attr") => "LDAP unique ID attribute (e.g. `\"objectGUID\"`)",
        UserClasses("user_classes"): StringList => "LDAP object classes for users",
    }
}

define_attrs! {
    pub enum LdapGroupSyncAttr as LdapGroupSync {
        GroupsDn("groups_dn") => "Base DN where LDAP groups reside",
        Mode("mode"): Enum(LDAP_GROUP_MODES) => "Sync mode (`READ_ONLY`, `LDAP_ONLY`, or `IMPORT`)",
        GroupNameAttr("group_name_attr") => "LDAP attribute for group name (`\"cn\"`)",
        GroupClasses("group_classes"): StringList => "LDAP object classes for groups",
        MembershipAttr("membership_attr") => "LDAP membership attribute (`\"member\"`)",
    }
}

define_attrs! {
    pub enum UserAttr as User {
        Email("email"): Email => "User email address",
        FirstName("first_name") => "User first name",
        LastName("last_name") => "User last name",
        Enabled("enabled"): Bool => "Enable/disable user (bool)",
        EmailVerified("email_verified"): Bool => "Mark email as verified (bool)",
        InitialPassword("initial_password"): Secret => "Initial password expression (`var.*`)",
        Temporary("temporary"): Bool => "Force password change on first login (bool)",
        Roles("roles"): RoleList => "Roles granted to this user (`[role.x, ...]`) ",
        Groups("groups"): GroupList => "Groups joined by this user (`[group.x, ...]`) ",
        Attributes("attributes"): StringMap => "Custom user attributes map",
    }
}

define_attrs! {
    pub enum ClientAttr as Client {
        Name("name") => "Display name of the client",
        Description("description") => "Human-readable description of the client",
        Enabled("enabled"): Bool => "Enable/disable this client (bool)",
        Public("public"): Bool => "Public vs confidential client (bool)",
        Secret("secret"): Secret => "Client secret expression (`var.client_secrets.<id>` or `var.<secret>`)",
        Pkce("pkce"): Enum(PKCE_METHODS) => "PKCE challenge method (`S256` or `none`)",
        StandardFlow("standard_flow"): Bool => "Authorization Code flow enabled (bool)",
        ImplicitFlow("implicit_flow"): Bool => "Implicit flow enabled (bool)",
        DirectAccessGrants("direct_access_grants"): Bool => "Resource Owner Password grant enabled (bool)",
        ServiceAccounts("service_accounts"): Bool => "Enable `client_credentials` service account (bool)",
        FullScopeAllowed("full_scope_allowed"): Bool => "Include all user roles in token (bool)",
        FrontchannelLogout("frontchannel_logout"): Bool => "Enable front-channel logout (bool)",
        BackchannelLogoutSession("backchannel_logout_session"): Bool => "Require session in backchannel logout (bool)",
        RootUrl("root_url"): Url => "Client root URL",
        BaseUrl("base_url"): Url => "Client base URL",
        AdminUrl("admin_url"): Url => "Client admin URL",
        Redirect("redirect"): StringList => "Valid redirect URIs (`=`, `+=`, or `-=`)",
        Origins("origins"): StringList => "Allowed CORS web origins (auto-derived if omitted)",
        PostLogout("post_logout"): StringList => "Valid post-logout redirect URIs (`[\"+\"]`)",
        DefaultScopes("default_scopes"): ScopeList => "Default OIDC scope symbols attached to this client (`[profile, email, ...]`, supports `+=` / `-=`)",
        OptionalScopes("optional_scopes"): ScopeList => "Optional OIDC scope symbols attached to this client (`[offline_access, ...]`, supports `+=` / `-=`)",
        Audience("audience"): Audience { allow_self: true } => "Emit audience mapper (`self`, `client.<id>`, or custom string)",
        ServiceAccountRoles("service_account_roles"): RoleList => "Roles granted to the service account (`[role.x, ...]`) ",
        ScopeMappings("scope_mappings"): RoleList => "Explicit role scope mappings (`keycloak_generic_role_mapper`)",
        BrowserFlow("browser_flow"): FlowRef => "Override browser authentication flow (`flow.<alias>`)",
    }
}

define_attrs! {
    pub enum ClientScopeAttr as ClientScope {
        Description("description") => "Human-readable description of the scope",
        ConsentScreenText("consent_screen_text") => "Text displayed on user consent screen",
        IncludeInTokenScope("include_in_token_scope"): Bool => "Include scope name in `scope` claim (bool)",
        GuiOrder("gui_order"): Int => "Display order in Keycloak console (int)",
        Audience("audience"): Audience { allow_self: false } => "Emit audience mapper (`client.<id>` or custom string)",
    }
}

define_attrs! {
    pub enum SamlClientAttr as SamlClient {
        Name("name") => "Display name of the SAML client",
        Description("description") => "Human-readable description of the SAML client",
        Enabled("enabled"): Bool => "Enable/disable this SAML client (bool)",
        RootUrl("root_url"): Url => "Service Provider root URL",
        Redirect("redirect"): StringList => "Valid SAML redirect URIs",
        AcsUrl("acs_url"): Url => "Assertion Consumer Service POST URL",
        MasterSamlProcessingUrl("master_saml_processing_url") => "Master SAML processing URL",
        SignDocuments("sign_documents"): Bool => "Sign SAML documents (bool)",
        SignAssertions("sign_assertions"): Bool => "Sign SAML assertions (bool)",
        NameIdFormat("name_id_format"): Enum(SAML_NAME_ID_FORMATS) => "NameID format (`username`, `email`, `persistent`, or `transient`)",
    }
}

define_attrs! {
    pub enum AuthzAttr as Authz {
        PolicyEnforcementMode("policy_enforcement_mode"): Enum(AUTHZ_ENFORCEMENT) => "`ENFORCING`, `PERMISSIVE`, or `DISABLED`",
        DecisionStrategy("decision_strategy"): Enum(AUTHZ_DECISION) => "`UNANIMOUS` or `AFFIRMATIVE`",
        Scopes("scopes"): StringList => "Authorization scope symbols (`[read, write]`)",
    }
}

define_attrs! {
    pub enum AuthzResourceAttr as AuthzResource {
        Uris("uris"): StringList => "Protected resource URI patterns (`[\"/api/projects/*\"]`)",
        Scopes("scopes"): StringList => "Authorization scope symbols applicable to this resource (`[read, write]`)",
    }
}

define_attrs! {
    pub enum AuthzPolicyAttr as AuthzPolicy {
        Description("description") => "Human-readable description of this role policy",
        DecisionStrategy("decision_strategy"): Enum(AUTHZ_DECISION) => "`UNANIMOUS` or `AFFIRMATIVE`",
        Logic("logic"): Enum(AUTHZ_LOGIC) => "`POSITIVE` or `NEGATIVE`",
        Roles("roles"): RoleList => "Roles required by this policy (`[role.x, ...]`) ",
    }
}

define_attrs! {
    pub enum AuthzPermAttr as AuthzPerm {
        Description("description") => "Human-readable description of this permission",
        DecisionStrategy("decision_strategy"): Enum(AUTHZ_DECISION) => "`UNANIMOUS` or `AFFIRMATIVE`",
        Resources("resources"): StringList => "Protected authorization resource references (`[resource.<name>, ...]`)",
        Scopes("scopes"): StringList => "Authorization scope symbols (`[read, write]`)",
        Policies("policies"): StringList => "Policy references governing this permission (`[policy.<name>, ...]`)",
    }
}

define_attrs! {
    pub enum IdpAttr as Idp {
        DisplayName("display_name") => "Button label shown on Keycloak login screen",
        Enabled("enabled"): Bool => "Enable/disable this Identity Provider (bool)",
        When("when"): BoolExpr => "Conditional Terraform `count` expression",
        BrokerClient("broker_client"): BrokerClient => "Reference to a `: broker` client declared in the source realm (`realm.<src>.client.<id>`)",
        BrokerName("broker_name") => "Display name of the broker client in the source realm",
        Issuer("issuer"): Url => "External OIDC issuer URL (auto-derives all 5 endpoints)",
        ClientId("client_id") => "External IdP client ID",
        Secret("secret"): Secret => "External IdP client secret expression",
        DefaultScopes("default_scopes"): ScopeList => "OIDC scope symbols requested from IdP (`[openid, profile, email, ...]`) ",
        ValidateSignature("validate_signature"): Bool => "Validate IdP JWKS signatures (bool)",
        BackchannelSupported("backchannel_supported"): Bool => "Support backchannel logout (bool)",
        TrustEmail("trust_email"): Bool => "Trust email verified by IdP (bool)",
        StoreToken("store_token"): Bool => "Persist upstream IdP tokens in Keycloak (bool)",
        SyncMode("sync"): Enum(SYNC_MODES) => "Profile sync mode (`import`, `force`, or `legacy`)",
        FirstBrokerLoginFlow("first_broker_login_flow"): FlowRef => "Custom first broker login flow (`flow.<alias>` or built-in alias)",
        Pkce("pkce"): Enum(PKCE_METHODS) => "PKCE challenge method (`S256` or `none`)",
        AllowAdminRoleMapping("allow_admin_role_mapping"): Enum(ADMIN_ROLE_MAPPING) => "`auto`, `true`, or `false`",
        AllowFromSourceGroups("allow_from_source_groups"): GroupList => "Source realm groups allowed through the broker",
        ExtraConfig("extra_config"): StringMap => "Additional raw Keycloak IdP `extra_config` entries",
    }
}

define_attrs! {
    pub enum SamlIdpAttr as SamlIdp {
        DisplayName("display_name") => "Button label shown on Keycloak login screen",
        Enabled("enabled"): Bool => "Enable/disable this SAML IdP (bool)",
        When("when"): BoolExpr => "Conditional Terraform `count` expression",
        EntityId("entity_id") => "SAML Entity ID",
        SsoUrl("sso_url"): Url => "SAML Single Sign-On Service URL",
        SloUrl("slo_url"): Url => "SAML Single Logout Service URL",
        SigningCertificate("signing_certificate") => "SAML IdP X.509 signing certificate",
        NameIdPolicyFormat("name_id_policy_format") => "SAML NameID policy format URI",
        SyncMode("sync"): Enum(SYNC_MODES) => "Profile sync mode (`import`, `force`, or `legacy`)",
        TrustEmail("trust_email"): Bool => "Trust email verified by IdP (bool)",
        FirstBrokerLoginFlow("first_broker_login_flow"): FlowRef => "Custom first broker login flow (`flow.<alias>` or built-in alias)",
    }
}

define_attrs! {
    pub enum AccessGateAttr as AccessGate {
        Enforced("enforced"): Bool => "Boolean or `var.*` controlling whether gates are attached",
        GroupPrefix("group_prefix") => "Parent group name for per-app groups (default `\"apps\"`)",
        AllGroup("all_group") => "Subgroup name holding all grouped access roles (default `\"all\"`, or `none`)",
        FlowTemplate("flow_template"): FlowTemplate => "Name of the `template flow` instantiated for each gated app",
    }
}

define_attrs! {
    pub enum GateOptionAttr as GateOption {
        Always("always"): Bool => "Attach gate unconditionally even when global `enforced` is false (bool)",
        Grouped("grouped"): Bool => "Create `apps/<app>` group and include in `apps/all` (default `true`)",
    }
}

define_attrs! {
    pub enum GroupAttr as Group {
        Roles("roles"): RoleList => "Realm or client roles granted to members of this group (`[role.<name>, client.<id>.<role>, builtin.<client>.<role>]`)",
    }
}
