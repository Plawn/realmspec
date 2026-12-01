use crate::define_attrs;

define_attrs! {
    pub enum VarAttr {
        Type("type") => "OpenTofu variable type (`string`, `bool`, `number`, `map(string)`, `list(string)`)",
        Description("description") => "Human-readable description of the variable",
        Sensitive("sensitive") => "Mark variable as sensitive in OpenTofu plans (bool)",
        Default("default") => "Default value when omitted from `.tfvars`",
    }
}

define_attrs! {
    pub enum ProviderAttr {
        RequiredVersion("required_version") => "OpenTofu/Terraform version constraint (e.g. `\">= 1.11\"`)",
        Version("version") => "Keycloak provider version constraint (e.g. `\"~> 5.10\"`)",
        BackendLocal("backend_local") => "Path to local state file (e.g. `\"secrets/terraform.tfstate\"`)",
        Url("url") => "Base URL of the Keycloak server",
        Realm("realm") => "Admin authentication realm (usually `\"master\"`)",
        ClientId("client_id") => "Admin CLI client ID (usually `\"admin-cli\"`)",
        Username("username") => "Admin username expression",
        Password("password") => "Admin password expression",
    }
}

define_attrs! {
    pub enum MovedAttr {
        From("from") => "Previous OpenTofu resource address",
        To("to") => "New OpenTofu resource address",
    }
}

define_attrs! {
    pub enum ImportAttr {
        To("to") => "Target OpenTofu resource address to adopt",
        Id("id") => "Existing Keycloak resource ID to import",
    }
}

define_attrs! {
    pub enum RealmAttr {
        DisplayName("display_name") => "Realm display name shown on login screens",
        Enabled("enabled") => "Enable/disable this realm (bool)",
        Registration("registration" | "registration_allowed") => "Allow user self-registration (bool)",
        ResetPassword("reset_password" | "reset_password_allowed") => "Allow forgot-password flow (bool)",
        LoginWithEmail("login_with_email" | "login_with_email_allowed") => "Allow login using email address (bool)",
        DuplicateEmails("duplicate_emails" | "duplicate_emails_allowed") => "Allow duplicate user emails (bool)",
        RememberMe("remember_me") => "Show Remember Me checkbox on login (bool)",
        VerifyEmail("verify_email") => "Require email verification (bool)",
        EditUsername("edit_username" | "edit_username_allowed") => "Allow users to change their username (bool)",
        Ssl("ssl" | "ssl_required") => "SSL requirement (`external`, `all`, or `none`)",
        Signature("signature" | "default_signature_algorithm") => "Default token signature algorithm (e.g. `RS256`)",
        Theme("theme") => "Set login, account, and email themes together (or `none`)",
        DefaultRoles("default_roles") => "Default roles automatically granted to every new user",
        DefaultGroups("default_groups") => "Default groups automatically joined by every new user",
    }
}

define_attrs! {
    pub enum TokenAttr {
        Access("access") => "Access token lifespan (e.g. `5m`)",
        SessionIdle("session_idle") => "SSO session idle timeout (e.g. `14d`)",
        SessionMax("session_max") => "SSO session max lifespan (e.g. `60d`)",
    }
}

define_attrs! {
    pub enum ThemeAttr {
        Login("login") => "Login page theme name (or `none`)",
        Account("account") => "Account console theme name (or `none`)",
        Email("email") => "Email template theme name (or `none`)",
    }
}

define_attrs! {
    pub enum FlowBindingAttr {
        Browser("browser" | "browser_flow") => "Default realm browser authentication flow",
        Registration("registration" | "registration_flow") => "Default realm registration flow",
        DirectGrant("direct_grant" | "direct_grant_flow") => "Default realm direct grant flow",
        ResetCredentials("reset_credentials" | "reset_credentials_flow") => "Default realm reset credentials flow",
        ClientAuth("client_auth" | "client_authentication_flow") => "Default client authentication flow",
        DockerAuth("docker_auth" | "docker_authentication_flow") => "Default Docker registry authentication flow",
        FirstBrokerLogin("first_broker_login" | "first_broker_login_flow") => "Default first broker login flow",
    }
}

define_attrs! {
    pub enum RequiredActionAttr {
        Name("name") => "Display name of the required action",
        Enabled("enabled") => "Enable/disable this required action (bool)",
        DefaultAction("default" | "default_action") => "Assign automatically to new users (bool)",
        Priority("priority") => "Execution order priority (int)",
        Config("config") => "Optional map of action-specific string config",
    }
}

define_attrs! {
    pub enum SmtpAttr {
        Host("host") => "SMTP server hostname",
        Port("port") => "SMTP port (e.g. `587`)",
        From("from") => "Sender email address",
        FromName("from_name" | "from_display_name") => "Sender display name",
        ReplyTo("reply_to") => "Reply-to email address",
        Ssl("ssl") => "Enable implicit SSL/TLS (bool)",
        StartTls("starttls") => "Enable STARTTLS (bool)",
        Username("username") => "SMTP authentication username",
        Password("password") => "SMTP authentication password expression",
    }
}

define_attrs! {
    pub enum PasswordPolicyAttr {
        MinLength("min_length" | "length") => "Minimum password length (int)",
        UpperCase("upper_case" | "uppercase") => "Minimum uppercase letters (int)",
        LowerCase("lower_case" | "lowercase") => "Minimum lowercase letters (int)",
        Digits("digits") => "Minimum digit characters (int)",
        SpecialChars("special_chars") => "Minimum special characters (int)",
        NotUsername("not_username") => "Disallow username inside password (bool)",
        NotEmail("not_email") => "Disallow email inside password (bool)",
        History("history" | "password_history") => "Remember last N passwords (int)",
        ExpireDays("expire_days") => "Force password change after N days (int)",
        HashIterations("hash_iterations") => "Password hash iterations (int)",
        HashAlgorithm("hash_algorithm") => "Password hash algorithm",
    }
}

define_attrs! {
    pub enum OtpPolicyAttr {
        Type("type") => "OTP type (`\"totp\"` or `\"hotp\"`)",
        Algorithm("algorithm") => "HMAC algorithm (`\"HmacSHA1\"`, `\"HmacSHA256\"`, `\"HmacSHA512\"`)",
        Digits("digits") => "Number of OTP digits (`6` or `8`)",
        Period("period") => "TOTP time step duration (e.g. `30s`)",
        LookAhead("look_ahead" | "look_ahead_window") => "Look-ahead window (int)",
        InitialCounter("initial_counter") => "HOTP initial counter (int)",
    }
}

define_attrs! {
    pub enum BruteForceAttr {
        PermanentLockout("permanent_lockout") => "Lock account permanently until admin unlocks (bool)",
        MaxFailures("max_failures" | "max_login_failures") => "Max login failures before lockout (int)",
        WaitIncrement("wait_increment" | "wait_increment_seconds") => "Initial lockout wait duration (e.g. `1m`)",
        MaxWait("max_wait" | "max_failure_wait_seconds") => "Maximum lockout wait duration (e.g. `15m`)",
        MinQuickLoginWait("min_quick_login_wait" | "minimum_quick_login_wait_seconds") => "Minimum quick-login wait duration (e.g. `1m`)",
        QuickLoginCheckMs("quick_login_check_ms" | "quick_login_check_milli_seconds") => "Quick-login detection threshold in ms",
        FailureResetTime("failure_reset_time" | "failure_reset_time_seconds") => "Reset failure count after duration (e.g. `12h`)",
    }
}

define_attrs! {
    pub enum WebAuthnAttr {
        RpEntityName("rp_entity_name") => "Relying Party display name",
        RpId("rp_id") => "Relying Party domain ID (e.g. `\"auth.acme.example\"`)",
        SignatureAlgorithms("signature_algorithms") => "Allowed COSE algorithms (`[\"ES256\", \"RS256\"]`)",
        AttestationConveyance("attestation_conveyance" | "attestation_conveyance_preference") => "`\"none\"`, `\"indirect\"`, or `\"direct\"`",
        AuthenticatorAttachment("authenticator_attachment") => "`\"platform\"`, `\"cross-platform\"`, or `\"not specified\"`",
        RequireResidentKey("require_resident_key") => "`\"Yes\"`, `\"No\"`, or `\"not specified\"`",
        UserVerification("user_verification" | "user_verification_requirement") => "`\"required\"`, `\"preferred\"`, or `\"discouraged\"`",
    }
}

define_attrs! {
    pub enum EventsAttr {
        Enabled("enabled" | "events_enabled") => "Persist user login events (bool)",
        Expiration("expiration" | "events_expiration") => "Event retention duration (e.g. `30d`)",
        AdminEvents("admin_events" | "admin_events_enabled") => "Persist admin events (bool)",
        AdminDetails("admin_details" | "admin_events_details_enabled") => "Include JSON representation in admin events (bool)",
        Listeners("listeners" | "events_listeners") => "Event listener IDs (`[\"jboss-logging\"]`)",
        EnabledEventTypes("enabled_event_types" | "types") => "Event types to store (`[\"LOGIN\", \"LOGOUT\"]`)",
    }
}

define_attrs! {
    pub enum UserProfileAttr {
        UnmanagedAttributePolicy("unmanaged_attribute_policy") => "`\"ENABLED\"`, `\"ADMIN_VIEW\"`, or `\"ADMIN_EDIT\"`",
    }
}

define_attrs! {
    pub enum UserProfileFieldAttr {
        DisplayName("display_name") => "Display label for this user attribute",
        RequiredFor("required_for") => "Roles for which this attribute is required (`[\"user\", \"admin\"]`)",
        ViewBy("view_by") => "Roles allowed to view this attribute",
        EditBy("edit_by") => "Roles allowed to edit this attribute",
        Multivalued("multivalued") => "Allow multiple values for this attribute (bool)",
    }
}

define_attrs! {
    pub enum LocalizationAttr {
        DefaultLocale("default_locale") => "Default realm locale (e.g. `\"fr\"`)",
        SupportedLocales("supported_locales") => "List of enabled realm locales (`[\"fr\", \"en\"]`)",
    }
}

define_attrs! {
    pub enum OrgAttr {
        Alias("alias") => "Organization URL alias",
        Description("description") => "Organization description",
        Enabled("enabled") => "Enable/disable organization (bool)",
        Domains("domains") => "Verified email domains belonging to this organization",
    }
}

define_attrs! {
    pub enum LdapAttr {
        ConnectionUrl("connection_url") => "LDAP server URL (`ldaps://...`)",
        UsersDn("users_dn") => "Base DN where users reside",
        BindDn("bind_dn") => "Service bind DN for LDAP queries",
        BindCredential("bind_credential") => "Service bind password expression",
        Vendor("vendor") => "Directory vendor (`\"ad\"`, `\"rhds\"`, `\"tivoli\"`, `\"edirectory\"`, `\"other\"`)",
        EditMode("edit_mode") => "`\"READ_ONLY\"`, `\"WRITABLE\"`, or `\"UNSYNCED\"`",
        UsernameAttr("username_attr") => "LDAP attribute mapped to username (e.g. `\"sAMAccountName\"`)",
        RdnAttr("rdn_attr") => "LDAP RDN attribute (e.g. `\"cn\"` or `\"uid\"`)",
        UuidAttr("uuid_attr") => "LDAP unique ID attribute (e.g. `\"objectGUID\"`)",
        UserClasses("user_classes" | "user_object_classes") => "LDAP object classes for users",
    }
}

define_attrs! {
    pub enum LdapGroupSyncAttr {
        GroupsDn("groups_dn") => "Base DN where LDAP groups reside",
        Mode("mode") => "Sync mode (`\"READ_ONLY\"`, `\"LDAP_ONLY\"`, `\"IMPORT\"`)",
        GroupNameAttr("group_name_attr") => "LDAP attribute for group name (`\"cn\"`)",
        GroupClasses("group_classes" | "group_object_classes") => "LDAP object classes for groups",
        MembershipAttr("membership_attr") => "LDAP membership attribute (`\"member\"`)",
    }
}

define_attrs! {
    pub enum UserAttr {
        Email("email") => "User email address",
        FirstName("first_name") => "User first name",
        LastName("last_name") => "User last name",
        Enabled("enabled") => "Enable/disable user (bool)",
        EmailVerified("email_verified") => "Mark email as verified (bool)",
        InitialPassword("initial_password") => "Initial password expression (`var.*`)",
        Temporary("temporary" | "temporary_password") => "Force password change on first login (bool)",
        Roles("roles") => "Roles granted to this user (`[role.x, ...]`) ",
        Groups("groups") => "Groups joined by this user (`[group.x, ...]`) ",
        Attributes("attributes") => "Custom user attributes map",
    }
}

define_attrs! {
    pub enum ClientAttr {
        Name("name") => "Display name of the client",
        Enabled("enabled") => "Enable/disable this client (bool)",
        Public("public") => "Public vs confidential client (bool)",
        Secret("secret") => "Client secret expression (`var.client_secrets[\"id\"]`)",
        Pkce("pkce") => "PKCE challenge method (`S256` or `none`)",
        StandardFlow("standard_flow") => "Authorization Code flow enabled (bool)",
        ImplicitFlow("implicit_flow") => "Implicit flow enabled (bool)",
        DirectAccessGrants("direct_access_grants") => "Resource Owner Password grant enabled (bool)",
        ServiceAccounts("service_accounts") => "Enable `client_credentials` service account (bool)",
        FullScopeAllowed("full_scope_allowed") => "Include all user roles in token (bool)",
        FrontchannelLogout("frontchannel_logout") => "Enable front-channel logout (bool)",
        BackchannelLogoutSession("backchannel_logout_session") => "Require session in backchannel logout (bool)",
        RootUrl("root_url") => "Client root URL",
        BaseUrl("base_url") => "Client base URL",
        AdminUrl("admin_url") => "Client admin URL",
        Redirect("redirect" | "redirect_uris") => "Valid redirect URIs (`=` or `+=`)",
        Origins("origins" | "web_origins") => "Allowed CORS web origins (auto-derived if omitted)",
        PostLogout("post_logout" | "post_logout_redirect_uris") => "Valid post-logout redirect URIs (`[\"+\"]`)",
        DefaultScopes("default_scopes" | "scopes.default") => "Default OIDC scopes attached to this client",
        OptionalScopes("optional_scopes" | "scopes.optional") => "Optional OIDC scopes attached to this client",
        Audience("audience") => "Emit audience mapper (`self`, `client.<id>`, or custom string)",
        ServiceAccountRoles("service_account_roles") => "Roles granted to the service account (`[role.x, ...]`) ",
        ScopeMappings("scope_mappings") => "Explicit role scope mappings (`keycloak_generic_role_mapper`)",
        BrowserFlow("browser_flow") => "Override browser authentication flow (`flow.<alias>`)",
    }
}

define_attrs! {
    pub enum ClientScopeAttr {
        Description("description") => "Human-readable description of the scope",
        ConsentScreenText("consent_screen_text") => "Text displayed on user consent screen",
        IncludeInTokenScope("include_in_token_scope") => "Include scope name in `scope` claim (bool)",
        GuiOrder("gui_order") => "Display order in Keycloak console (int)",
        Audience("audience") => "Emit audience mapper (`client.<id>` or custom string)",
    }
}

define_attrs! {
    pub enum SamlClientAttr {
        Name("name") => "Display name of the SAML client",
        Enabled("enabled") => "Enable/disable this SAML client (bool)",
        RootUrl("root_url") => "Service Provider root URL",
        Redirect("redirect" | "valid_redirect_uris") => "Valid SAML redirect URIs",
        AcsUrl("acs_url" | "assertion_consumer_post_url") => "Assertion Consumer Service POST URL",
        MasterSamlProcessingUrl("master_saml_processing_url") => "Master SAML processing URL",
        SignDocuments("sign_documents") => "Sign SAML documents (bool)",
        SignAssertions("sign_assertions") => "Sign SAML assertions (bool)",
        NameIdFormat("name_id_format") => "NameID format (`\"username\"`, `\"email\"`, `\"persistent\"`, `\"transient\"`)",
    }
}

define_attrs! {
    pub enum AuthzAttr {
        PolicyEnforcementMode("policy_enforcement_mode") => "`\"ENFORCING\"`, `\"PERMISSIVE\"`, or `\"DISABLED\"`",
        DecisionStrategy("decision_strategy") => "`\"UNANIMOUS\"` or `\"AFFIRMATIVE\"`",
        Scopes("scopes") => "Authorization scopes (`[\"read\", \"write\"]`)",
    }
}

define_attrs! {
    pub enum AuthzResourceAttr {
        Uris("uris") => "Protected resource URI patterns (`[\"/api/projects/*\"]`)",
        Scopes("scopes") => "Scopes applicable to this resource",
    }
}

define_attrs! {
    pub enum AuthzPolicyAttr {
        DecisionStrategy("decision_strategy") => "`\"UNANIMOUS\"` or `\"AFFIRMATIVE\"`",
        Logic("logic") => "`\"POSITIVE\"` or `\"NEGATIVE\"`",
        Roles("roles") => "Roles required by this policy (`[role.x, ...]`) ",
    }
}

define_attrs! {
    pub enum AuthzPermAttr {
        DecisionStrategy("decision_strategy") => "`\"UNANIMOUS\"` or `\"AFFIRMATIVE\"`",
        Resources("resources") => "Protected resource names",
        Scopes("scopes") => "Protected scope names",
        Policies("policies") => "Policy names governing this permission",
    }
}

define_attrs! {
    pub enum IdpAttr {
        DisplayName("display_name") => "Button label shown on Keycloak login screen",
        Enabled("enabled") => "Enable/disable this Identity Provider (bool)",
        When("when") => "Conditional Terraform `count` expression",
        BrokerClient("broker_client") => "Broker client ID created in the source realm",
        BrokerName("broker_name") => "Display name of the broker client in the source realm",
        Issuer("issuer") => "External OIDC issuer URL (auto-derives all 5 endpoints)",
        ClientId("client_id") => "External IdP client ID",
        Secret("secret" | "client_secret") => "External IdP client secret expression",
        DefaultScopes("default_scopes") => "Space-separated scopes requested from IdP",
        ValidateSignature("validate_signature") => "Validate IdP JWKS signatures (bool)",
        BackchannelSupported("backchannel_supported") => "Support backchannel logout (bool)",
        TrustEmail("trust_email") => "Trust email verified by IdP (bool)",
        StoreToken("store_token") => "Persist upstream IdP tokens in Keycloak (bool)",
        SyncMode("sync" | "sync_mode") => "Profile sync mode (`import`, `force`, `legacy`)",
        FirstBrokerLoginFlow("first_broker_login_flow" | "first_broker_login_flow_alias") => "Custom first broker login flow alias",
        Pkce("pkce") => "PKCE challenge method (`S256` or `none`)",
        AllowAdminRoleMapping("allow_admin_role_mapping") => "`auto`, `true`, or `false`",
        AllowFromSourceGroups("allow_from_source_groups") => "Source realm groups allowed through the broker",
        ExtraConfig("extra_config") => "Additional raw Keycloak IdP `extra_config` entries",
    }
}

define_attrs! {
    pub enum SamlIdpAttr {
        DisplayName("display_name") => "Button label shown on Keycloak login screen",
        Enabled("enabled") => "Enable/disable this SAML IdP (bool)",
        When("when") => "Conditional Terraform `count` expression",
        EntityId("entity_id") => "SAML Entity ID",
        SsoUrl("sso_url" | "single_sign_on_service_url") => "SAML Single Sign-On Service URL",
        SloUrl("slo_url" | "single_logout_service_url") => "SAML Single Logout Service URL",
        SigningCertificate("signing_certificate") => "SAML IdP X.509 signing certificate",
        NameIdPolicyFormat("name_id_policy_format") => "SAML NameID policy format URI",
        SyncMode("sync" | "sync_mode") => "Profile sync mode (`import`, `force`, `legacy`)",
        TrustEmail("trust_email") => "Trust email verified by IdP (bool)",
        FirstBrokerLoginFlow("first_broker_login_flow" | "first_broker_login_flow_alias") => "Custom first broker login flow alias",
    }
}

define_attrs! {
    pub enum AccessGateAttr {
        Enforced("enforced") => "Boolean or `var.*` controlling whether gates are attached",
        GroupPrefix("group_prefix") => "Parent group name for per-app groups (default `\"apps\"`)",
        AllGroup("all_group") => "Subgroup name holding all grouped access roles (default `\"all\"`, or `none`)",
        FlowTemplate("flow_template") => "Name of the `flow template` instantiated for each gated app",
    }
}

define_attrs! {
    pub enum GateOptionAttr {
        Always("always" | "enforced") => "Attach gate unconditionally even when global `enforced` is false (bool)",
        Grouped("grouped") => "Create `apps/<app>` group and include in `apps/all` (default `true`)",
    }
}

define_attrs! {
    pub enum GroupAttr {
        Roles("roles") => "Realm or client roles granted to members of this group (`[role.<name>, client.<id>.<role>, builtin.<client>.<role>]`)",
    }
}
