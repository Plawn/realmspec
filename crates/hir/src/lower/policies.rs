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
                Some(RequiredActionAttr::Name) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        name = s;
                    }
                }
                Some(RequiredActionAttr::Enabled) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        enabled = b;
                    }
                }
                Some(RequiredActionAttr::DefaultAction) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        default_action = b;
                    }
                }
                Some(RequiredActionAttr::Priority) => {
                    if let Some(i) = self.expect_int_val(&attr.value) {
                        priority = Some(i);
                    }
                }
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
                Some(SmtpAttr::Ssl) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        ssl = b;
                    }
                }
                Some(SmtpAttr::StartTls) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        starttls = b;
                    }
                }
                Some(SmtpAttr::Username) => {
                    username = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SmtpAttr::Password) => {
                    password = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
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
                    if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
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
                    if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                        policy.otp_type = s;
                    }
                }
                Some(OtpPolicyAttr::Algorithm) => {
                    if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                        policy.algorithm = s;
                    }
                }
                Some(OtpPolicyAttr::Digits) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        policy.digits = n;
                    }
                }
                Some(OtpPolicyAttr::Period) => {
                    if let Some(n) = self.expect_duration_secs(&attr.value) {
                        policy.period = n;
                    }
                }
                Some(OtpPolicyAttr::LookAhead) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        policy.look_ahead_window = n;
                    }
                }
                Some(OtpPolicyAttr::InitialCounter) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        policy.initial_counter = n;
                    }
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
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        bf.permanent_lockout = b;
                    }
                }
                Some(BruteForceAttr::MaxFailures) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        bf.max_login_failures = n;
                    }
                }
                Some(BruteForceAttr::WaitIncrement) => {
                    if let Some(n) = self.expect_duration_secs(&attr.value) {
                        bf.wait_increment_seconds = n;
                    }
                }
                Some(BruteForceAttr::MaxWait) => {
                    if let Some(n) = self.expect_duration_secs(&attr.value) {
                        bf.max_failure_wait_seconds = n;
                    }
                }
                Some(BruteForceAttr::MinQuickLoginWait) => {
                    if let Some(n) = self.expect_duration_secs(&attr.value) {
                        bf.minimum_quick_login_wait_seconds = n;
                    }
                }
                Some(BruteForceAttr::QuickLoginCheckMs) => {
                    if let Some(n) = self.expect_int_val(&attr.value) {
                        bf.quick_login_check_milli_seconds = n;
                    }
                }
                Some(BruteForceAttr::FailureResetTime) => {
                    if let Some(n) = self.expect_duration_secs(&attr.value) {
                        bf.failure_reset_time_seconds = n;
                    }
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
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        wa.rp_entity_name = s;
                    }
                }
                Some(WebAuthnAttr::RpId) => wa.rp_id = self.expect_string_val(&attr.value),
                Some(WebAuthnAttr::SignatureAlgorithms) => {
                    if let Some(list) = self.expect_string_list(&attr.value) {
                        wa.signature_algorithms = list;
                    }
                }
                Some(WebAuthnAttr::AttestationConveyance) => {
                    wa.attestation_conveyance_preference =
                        self.expect_ident_or_string_val(&attr.value);
                }
                Some(WebAuthnAttr::AuthenticatorAttachment) => {
                    wa.authenticator_attachment = self.expect_ident_or_string_val(&attr.value);
                }
                Some(WebAuthnAttr::RequireResidentKey) => {
                    wa.require_resident_key = self.expect_ident_or_string_val(&attr.value);
                }
                Some(WebAuthnAttr::UserVerification) => {
                    wa.user_verification_requirement = self.expect_ident_or_string_val(&attr.value);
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
                Some(EventsAttr::Enabled) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        ev.events_enabled = b;
                    }
                }
                Some(EventsAttr::Expiration) => {
                    if let Some(n) = self.expect_duration_secs(&attr.value) {
                        ev.events_expiration = Some(n);
                    }
                }
                Some(EventsAttr::AdminEvents) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        ev.admin_events_enabled = b;
                    }
                }
                Some(EventsAttr::AdminDetails) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        ev.admin_events_details_enabled = b;
                    }
                }
                Some(EventsAttr::Listeners) => {
                    if let Some(list) = self.expect_string_list(&attr.value) {
                        ev.events_listeners = list;
                    }
                }
                Some(EventsAttr::EnabledEventTypes) => {
                    if let Some(list) = self.expect_string_list(&attr.value) {
                        ev.enabled_event_types = list;
                    }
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
                    unmanaged = self.expect_ident_or_string_val(&attr.value);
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
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            required_for = l;
                        }
                    }
                    Some(UserProfileFieldAttr::ViewBy) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            view_by = l;
                        }
                    }
                    Some(UserProfileFieldAttr::EditBy) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            edit_by = l;
                        }
                    }
                    Some(UserProfileFieldAttr::Multivalued) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            multivalued = b;
                        }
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
