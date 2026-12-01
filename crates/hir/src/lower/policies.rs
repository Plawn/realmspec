use std::collections::{BTreeMap, HashMap};

use realmspec_source::Diagnostic;
use realmspec_syntax::ast::*;

use crate::attrs::{
    BruteForceAttr, EventsAttr, LocalizationAttr, OtpPolicyAttr, PasswordPolicyAttr,
    RequiredActionAttr, SmtpAttr, UserProfileAttr, UserProfileFieldAttr, WebAuthnAttr,
};
use crate::lower::LowerCtx;
use crate::model::*;

impl LowerCtx {
    pub(super) fn lower_required_action(&mut self, realm_name: &str, decl: &RequiredActionDecl) {
        let alias = decl.alias.value.clone();
        let mut name = alias.clone();
        let mut enabled = true;
        let mut default_action = false;
        let mut priority = None;
        let mut config = BTreeMap::new();

        for attr in &decl.attrs {
            match RequiredActionAttr::from_path(&attr.path) {
                Some(RequiredActionAttr::Name) => self.set_str(&mut name, &attr.value),
                Some(RequiredActionAttr::Enabled) => self.set_bool(&mut enabled, &attr.value),
                Some(RequiredActionAttr::DefaultAction) => {
                    self.set_bool(&mut default_action, &attr.value)
                }
                Some(RequiredActionAttr::Priority) => priority = self.expect_int_val(&attr.value),
                Some(RequiredActionAttr::Config) => {
                    if let Some(map) = self.expect_string_map(&attr.value) {
                        config.extend(map);
                    }
                }
                None => self.warn_unknown_attr(
                    &attr.path,
                    &format!("required_action \"{alias}\""),
                    RequiredActionAttr::SPECS,
                ),
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.required_actions.insert(
                alias.clone(),
                RequiredAction {
                    alias,
                    name,
                    enabled,
                    default_action,
                    priority,
                    config,
                    span: decl.span,
                },
            );
        }
    }

    pub(super) fn lower_smtp(&mut self, realm_name: &str, block: &BlockAttrs) {
        let mut host = None;
        let mut port = None;
        let mut from = None;
        let mut from_display_name = None;
        let mut reply_to = None;
        let mut ssl = false;
        let mut starttls = false;
        let mut username = None;
        let mut password = None;

        for attr in &block.attrs {
            match SmtpAttr::from_path(&attr.path) {
                Some(SmtpAttr::Host) => {
                    host = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SmtpAttr::Port) => {
                    port = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SmtpAttr::From) => {
                    from = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SmtpAttr::FromName) => {
                    from_display_name = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SmtpAttr::ReplyTo) => {
                    reply_to = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SmtpAttr::Ssl) => self.set_bool(&mut ssl, &attr.value),
                Some(SmtpAttr::StartTls) => self.set_bool(&mut starttls, &attr.value),
                Some(SmtpAttr::Username) => {
                    username = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SmtpAttr::Password) => {
                    self.check_secret_var_expr(&attr.value, "`smtp.password`");
                    password = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()));
                }
                None => self.warn_unknown_attr(&attr.path, "smtp", SmtpAttr::SPECS),
            }
        }

        let (Some(host), Some(from)) = (host, from) else {
            self.diags.push(Diagnostic::error(
                "E111",
                "`smtp` block requires both `host` and `from` attributes",
                block.span,
            ));
            return;
        };

        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.smtp = Some(SmtpConfig {
                host,
                port,
                from,
                from_display_name,
                reply_to,
                ssl,
                starttls,
                username,
                password,
            });
        }
    }

    pub(super) fn lower_password_policy(&mut self, realm_name: &str, block: &BlockAttrs) {
        let mut parts: Vec<String> = Vec::new();
        for attr in &block.attrs {
            match PasswordPolicyAttr::from_path(&attr.path) {
                Some(PasswordPolicyAttr::MinLength) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        parts.push(format!("length({n})"));
                    }
                }
                Some(PasswordPolicyAttr::UpperCase) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        parts.push(format!("upperCase({n})"));
                    }
                }
                Some(PasswordPolicyAttr::LowerCase) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        parts.push(format!("lowerCase({n})"));
                    }
                }
                Some(PasswordPolicyAttr::Digits) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        parts.push(format!("digits({n})"));
                    }
                }
                Some(PasswordPolicyAttr::SpecialChars) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        parts.push(format!("specialChars({n})"));
                    }
                }
                Some(PasswordPolicyAttr::NotUsername) => {
                    if self.expect_bool_val(&attr.value) == Some(true) {
                        parts.push("notUsername".to_string());
                    }
                }
                Some(PasswordPolicyAttr::NotEmail) => {
                    if self.expect_bool_val(&attr.value) == Some(true) {
                        parts.push("notEmail".to_string());
                    }
                }
                Some(PasswordPolicyAttr::History) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        parts.push(format!("passwordHistory({n})"));
                    }
                }
                Some(PasswordPolicyAttr::ExpireDays) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        parts.push(format!("forceExpiredPasswordChange({n})"));
                    }
                }
                Some(PasswordPolicyAttr::HashIterations) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        parts.push(format!("hashIterations({n})"));
                    }
                }
                Some(PasswordPolicyAttr::HashAlgorithm) => {
                    if let Some(s) = self
                        .expect_ident_val(&attr.value, "`hash_algorithm` (e.g. `pbkdf2-sha256`)")
                    {
                        parts.push(format!("hashAlgorithm({s})"));
                    }
                }
                None => {
                    self.warn_unknown_attr(&attr.path, "password_policy", PasswordPolicyAttr::SPECS)
                }
            }
        }
        if !parts.is_empty() {
            if let Some(realm) = self.program.realms.get_mut(realm_name) {
                realm.password_policy = Some(parts.join(" and "));
            }
        }
    }

    pub(super) fn lower_otp_policy(&mut self, realm_name: &str, block: &BlockAttrs) {
        let mut policy = OtpPolicy {
            otp_type: "totp".to_string(),
            algorithm: "HmacSHA1".to_string(),
            digits: 6,
            period: 30,
            look_ahead_window: 1,
            initial_counter: 0,
        };
        for attr in &block.attrs {
            match OtpPolicyAttr::from_path(&attr.path) {
                Some(OtpPolicyAttr::Type) => {
                    self.set_enum(&mut policy.otp_type, &attr.value, "type", &["totp", "hotp"])
                }
                Some(OtpPolicyAttr::Algorithm) => self.set_enum(
                    &mut policy.algorithm,
                    &attr.value,
                    "algorithm",
                    &["HmacSHA1", "HmacSHA256", "HmacSHA512"],
                ),
                Some(OtpPolicyAttr::Digits) => self.set_int(&mut policy.digits, &attr.value),
                Some(OtpPolicyAttr::Period) => {
                    self.set_duration_secs(&mut policy.period, &attr.value)
                }
                Some(OtpPolicyAttr::LookAhead) => {
                    self.set_int(&mut policy.look_ahead_window, &attr.value)
                }
                Some(OtpPolicyAttr::InitialCounter) => {
                    self.set_int(&mut policy.initial_counter, &attr.value)
                }
                None => self.warn_unknown_attr(&attr.path, "otp_policy", OtpPolicyAttr::SPECS),
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.otp_policy = Some(policy);
        }
    }

    pub(super) fn lower_brute_force(&mut self, realm_name: &str, block: &BlockAttrs) {
        let mut bf = BruteForcePolicy {
            permanent_lockout: false,
            max_login_failures: 30,
            wait_increment_seconds: 60,
            max_failure_wait_seconds: 900,
            minimum_quick_login_wait_seconds: 60,
            quick_login_check_milli_seconds: 1000,
            failure_reset_time_seconds: 43_200,
        };
        for attr in &block.attrs {
            match BruteForceAttr::from_path(&attr.path) {
                Some(BruteForceAttr::PermanentLockout) => {
                    self.set_bool(&mut bf.permanent_lockout, &attr.value)
                }
                Some(BruteForceAttr::MaxFailures) => {
                    self.set_int(&mut bf.max_login_failures, &attr.value)
                }
                Some(BruteForceAttr::WaitIncrement) => {
                    self.set_duration_secs(&mut bf.wait_increment_seconds, &attr.value)
                }
                Some(BruteForceAttr::MaxWait) => {
                    self.set_duration_secs(&mut bf.max_failure_wait_seconds, &attr.value)
                }
                Some(BruteForceAttr::MinQuickLoginWait) => {
                    self.set_duration_secs(&mut bf.minimum_quick_login_wait_seconds, &attr.value)
                }
                Some(BruteForceAttr::QuickLoginCheckMs) => {
                    self.set_int(&mut bf.quick_login_check_milli_seconds, &attr.value)
                }
                Some(BruteForceAttr::FailureResetTime) => {
                    self.set_duration_secs(&mut bf.failure_reset_time_seconds, &attr.value)
                }
                None => self.warn_unknown_attr(&attr.path, "brute_force", BruteForceAttr::SPECS),
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.brute_force = Some(bf);
        }
    }

    pub(super) fn lower_webauthn(
        &mut self,
        realm_name: &str,
        passwordless: bool,
        block: &BlockAttrs,
    ) {
        let mut wa = WebAuthnPolicy {
            rp_entity_name: realm_name.to_string(),
            rp_id: None,
            signature_algorithms: vec!["ES256".to_string(), "RS256".to_string()],
            attestation_conveyance_preference: None,
            authenticator_attachment: None,
            require_resident_key: None,
            user_verification_requirement: None,
        };
        let block_label = if passwordless {
            "webauthn_passwordless"
        } else {
            "webauthn"
        };
        for attr in &block.attrs {
            match WebAuthnAttr::from_path(&attr.path) {
                Some(WebAuthnAttr::RpEntityName) => {
                    self.set_str(&mut wa.rp_entity_name, &attr.value)
                }
                Some(WebAuthnAttr::RpId) => wa.rp_id = self.expect_string_val(&attr.value),
                Some(WebAuthnAttr::SignatureAlgorithms) => {
                    if let Some(list) = self.expect_ident_list(
                        &attr.value,
                        "`signature_algorithms` (e.g. `[ES256, RS256]`)",
                    ) {
                        wa.signature_algorithms = list;
                    }
                }
                Some(WebAuthnAttr::AttestationConveyance) => {
                    wa.attestation_conveyance_preference = self.expect_enum_val(
                        &attr.value,
                        "attestation_conveyance",
                        &["none", "indirect", "direct"],
                    );
                }
                Some(WebAuthnAttr::AuthenticatorAttachment) => {
                    wa.authenticator_attachment = self
                        .expect_enum_val(
                            &attr.value,
                            "authenticator_attachment",
                            &["platform", "cross-platform", "not-specified"],
                        )
                        .map(|v| {
                            if v == "not-specified" {
                                "not specified".to_string()
                            } else {
                                v
                            }
                        });
                }
                Some(WebAuthnAttr::RequireResidentKey) => {
                    wa.require_resident_key = self
                        .expect_enum_val(
                            &attr.value,
                            "require_resident_key",
                            &["Yes", "No", "not-specified"],
                        )
                        .map(|v| {
                            if v == "not-specified" {
                                "not specified".to_string()
                            } else {
                                v
                            }
                        });
                }
                Some(WebAuthnAttr::UserVerification) => {
                    wa.user_verification_requirement = self.expect_enum_val(
                        &attr.value,
                        "user_verification",
                        &["required", "preferred", "discouraged"],
                    );
                }
                None => self.warn_unknown_attr(&attr.path, block_label, WebAuthnAttr::SPECS),
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            if passwordless {
                realm.webauthn_passwordless = Some(wa);
            } else {
                realm.webauthn = Some(wa);
            }
        }
    }

    pub(super) fn lower_events(&mut self, realm_name: &str, block: &BlockAttrs) {
        let mut ev = RealmEvents {
            events_enabled: true,
            events_expiration: None,
            admin_events_enabled: false,
            admin_events_details_enabled: false,
            events_listeners: vec!["jboss-logging".to_string()],
            enabled_event_types: Vec::new(),
        };
        for attr in &block.attrs {
            match EventsAttr::from_path(&attr.path) {
                Some(EventsAttr::Enabled) => self.set_bool(&mut ev.events_enabled, &attr.value),
                Some(EventsAttr::Expiration) => {
                    ev.events_expiration = self.expect_duration_secs(&attr.value)
                }
                Some(EventsAttr::AdminEvents) => {
                    self.set_bool(&mut ev.admin_events_enabled, &attr.value)
                }
                Some(EventsAttr::AdminDetails) => {
                    self.set_bool(&mut ev.admin_events_details_enabled, &attr.value)
                }
                Some(EventsAttr::Listeners) => {
                    self.set_str_list(&mut ev.events_listeners, &attr.value)
                }
                Some(EventsAttr::EnabledEventTypes) => {
                    self.set_str_list(&mut ev.enabled_event_types, &attr.value)
                }
                None => self.warn_unknown_attr(&attr.path, "events", EventsAttr::SPECS),
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.events = Some(ev);
        }
    }

    pub(super) fn lower_user_profile(&mut self, realm_name: &str, decl: &UserProfileDecl) {
        let mut unmanaged = None;
        for attr in &decl.attrs {
            match UserProfileAttr::from_path(&attr.path) {
                Some(UserProfileAttr::UnmanagedAttributePolicy) => {
                    unmanaged = self.expect_enum_val(
                        &attr.value,
                        "unmanaged_attribute_policy",
                        &["ENABLED", "ADMIN_VIEW", "ADMIN_EDIT"],
                    );
                }
                None => self.warn_unknown_attr(&attr.path, "user_profile", UserProfileAttr::SPECS),
            }
        }
        let mut attributes = Vec::new();
        for a in &decl.attributes {
            let mut display_name = None;
            let mut required_for = Vec::new();
            let mut view_by = vec!["user".to_string(), "admin".to_string()];
            let mut edit_by = vec!["user".to_string(), "admin".to_string()];
            let mut multivalued = false;
            for attr in &a.attrs {
                match UserProfileFieldAttr::from_path(&attr.path) {
                    Some(UserProfileFieldAttr::DisplayName) => {
                        display_name = self.expect_string_val(&attr.value)
                    }
                    Some(UserProfileFieldAttr::RequiredFor) => {
                        self.set_str_list(&mut required_for, &attr.value)
                    }
                    Some(UserProfileFieldAttr::ViewBy) => {
                        self.set_str_list(&mut view_by, &attr.value)
                    }
                    Some(UserProfileFieldAttr::EditBy) => {
                        self.set_str_list(&mut edit_by, &attr.value)
                    }
                    Some(UserProfileFieldAttr::Multivalued) => {
                        self.set_bool(&mut multivalued, &attr.value)
                    }
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("attribute `{}`", a.name.value),
                        UserProfileFieldAttr::SPECS,
                    ),
                }
            }
            attributes.push(UserProfileAttribute {
                name: a.name.value.clone(),
                display_name,
                required_for,
                view_by,
                edit_by,
                multivalued,
            });
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.user_profile = Some(UserProfile {
                unmanaged_attribute_policy: unmanaged,
                attributes,
            });
        }
    }

    pub(super) fn lower_localization(&mut self, realm_name: &str, decl: &LocalizationDecl) {
        let mut default_locale = "en".to_string();
        let mut supported_locales = Vec::new();
        for attr in &decl.attrs {
            match LocalizationAttr::from_path(&attr.path) {
                Some(LocalizationAttr::DefaultLocale) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        default_locale = s;
                    }
                }
                Some(LocalizationAttr::SupportedLocales) => {
                    if let Some(l) = self.expect_string_list(&attr.value) {
                        supported_locales = l;
                    }
                }
                None => self.warn_unknown_attr(&attr.path, "localization", LocalizationAttr::SPECS),
            }
        }
        let mut messages = BTreeMap::new();
        for loc in &decl.locales {
            let mut map = BTreeMap::new();
            for attr in &loc.attrs {
                if let Some(val) = self.expect_string_val(&attr.value) {
                    map.insert(attr.path.as_dotted(), val);
                }
            }
            if !supported_locales.contains(&loc.name.value) {
                supported_locales.push(loc.name.value.clone());
            }
            messages.insert(loc.name.value.clone(), map);
        }
        if !supported_locales.contains(&default_locale) {
            supported_locales.push(default_locale.clone());
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.localization = Some(Localization {
                default_locale,
                supported_locales,
                messages,
            });
        }
    }
}
