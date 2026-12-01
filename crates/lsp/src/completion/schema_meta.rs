//! Typed attribute metadata (enums, booleans, duration presets) shared by value and block completion.

/// Enum value specs `(value, doc)` for every enum-typed DSL attribute (aligned with HIR lowering).
pub(crate) fn enum_values_for_attr(
    block: Option<&str>,
    attr: &str,
) -> Option<&'static [(&'static str, &'static str)]> {
    match (block, attr) {
        (Some("realm" | "template_realm" | "template"), "ssl") => Some(&[
            (
                "external",
                "Require HTTPS for external requests (recommended default)",
            ),
            (
                "all",
                "Require HTTPS for all requests including internal/loopback",
            ),
            ("none", "Disable HTTPS requirement (triggers W303 warning)"),
        ]),
        (Some("realm" | "template_realm" | "template"), "signature") => Some(&[
            ("RS256", "RSA + SHA-256 (standard OIDC default)"),
            ("ES256", "ECDSA P-256 + SHA-256"),
            ("PS256", "RSASSA-PSS + SHA-256"),
            ("RS384", "RSA + SHA-384"),
            ("RS512", "RSA + SHA-512"),
            ("ES384", "ECDSA P-384 + SHA-384"),
            ("ES512", "ECDSA P-521 + SHA-512"),
        ]),
        (Some("client" | "template_client" | "idp" | "extern_idp"), "pkce") => Some(&[
            ("S256", "SHA-256 PKCE code challenge (recommended)"),
            ("none", "Disable PKCE (triggers W304 on public clients)"),
        ]),
        (Some("idp" | "saml_idp" | "extern_idp" | "extern_saml_idp"), "sync") => Some(&[
            ("import", "Import user profile/mappers only on first login"),
            ("force", "Synchronize user profile/mappers on every login"),
            ("legacy", "Use Keycloak legacy sync behavior"),
        ]),
        (Some("idp" | "extern_idp"), "allow_admin_role_mapping") => Some(&[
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
        ]),
        (Some("otp_policy"), "type") => Some(&[
            ("totp", "Time-based One-Time Password (RFC 6238)"),
            ("hotp", "HMAC counter-based One-Time Password (RFC 4226)"),
        ]),
        (Some("otp_policy"), "algorithm") => Some(&[
            ("HmacSHA256", "HMAC-SHA256 (stronger modern standard)"),
            (
                "HmacSHA1",
                "HMAC-SHA1 (widest authenticator app compatibility)",
            ),
            ("HmacSHA512", "HMAC-SHA512"),
        ]),
        (Some("otp_policy"), "digits") => Some(&[
            ("6", "6-digit OTP code (standard)"),
            ("8", "8-digit OTP code"),
        ]),
        (Some("password_policy"), "hash_algorithm") => Some(&[
            ("\"pbkdf2-sha256\"", "PBKDF2 with HMAC-SHA256"),
            ("\"pbkdf2-sha512\"", "PBKDF2 with HMAC-SHA512"),
            ("\"argon2\"", "Argon2id password hashing (Keycloak 24+)"),
        ]),
        (Some("webauthn" | "webauthn_passwordless"), "signature_algorithms") => Some(&[
            ("ES256", "ECDSA P-256 (COSE -7)"),
            ("RS256", "RSASSA-PKCS1-v1_5 SHA-256 (COSE -257)"),
            ("ES384", "ECDSA P-384 (COSE -35)"),
            ("ES512", "ECDSA P-521 (COSE -36)"),
            ("RS384", "RSASSA-PKCS1-v1_5 SHA-384 (COSE -258)"),
            ("RS512", "RSASSA-PKCS1-v1_5 SHA-512 (COSE -259)"),
            ("PS256", "RSASSA-PSS SHA-256 (COSE -37)"),
            ("Ed25519", "EdDSA Ed25519 (COSE -8)"),
        ]),
        (Some("webauthn" | "webauthn_passwordless"), "attestation_conveyance") => Some(&[
            ("none", "No attestation statement requested"),
            ("indirect", "Allow anonymized attestation"),
            ("direct", "Request direct authenticator attestation"),
        ]),
        (Some("webauthn" | "webauthn_passwordless"), "authenticator_attachment") => Some(&[
            (
                "platform",
                "Built-in platform authenticator (Touch ID, Windows Hello)",
            ),
            ("cross-platform", "Roaming security key (YubiKey, USB/NFC)"),
            (
                "not-specified",
                "Allow both platform and roaming authenticators",
            ),
        ]),
        (Some("webauthn" | "webauthn_passwordless"), "require_resident_key") => Some(&[
            ("Yes", "Require discoverable credential / passkey"),
            ("No", "Do not require resident key"),
            (
                "not-specified",
                "Leave resident key requirement unspecified",
            ),
        ]),
        (Some("webauthn" | "webauthn_passwordless"), "user_verification") => Some(&[
            ("required", "Always require biometric/PIN verification"),
            ("preferred", "Prefer user verification when supported"),
            ("discouraged", "Do not prompt for user verification"),
        ]),
        (Some("user_profile"), "unmanaged_attribute_policy") => Some(&[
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
        ]),
        (Some("ldap"), "vendor") => Some(&[
            ("ad", "Microsoft Active Directory"),
            ("rhds", "Red Hat Directory Server / 389ds"),
            ("tivoli", "IBM Tivoli Directory Server"),
            ("edirectory", "Novell eDirectory"),
            ("other", "Generic OpenLDAP / RFC 2307 directory"),
        ]),
        (Some("ldap"), "edit_mode") => Some(&[
            ("READ_ONLY", "Read-only federation (no writes to LDAP)"),
            ("WRITABLE", "Propagate user changes back to LDAP"),
            (
                "UNSYNCED",
                "Allow local Keycloak edits without writing back to LDAP",
            ),
        ]),
        (Some("sync_groups"), "mode") => Some(&[
            ("READ_ONLY", "Read-only group sync from LDAP"),
            ("LDAP_ONLY", "Query group memberships directly from LDAP"),
            ("IMPORT", "Import groups once on first sync"),
        ]),
        (Some("saml_client"), "name_id_format") => Some(&[
            ("username", "Use Keycloak username as SAML NameID"),
            ("email", "Use user email address as SAML NameID"),
            ("persistent", "Persistent opaque SAML NameID"),
            ("transient", "Transient per-session SAML NameID"),
        ]),
        (Some("authorization"), "policy_enforcement_mode") => Some(&[
            (
                "ENFORCING",
                "Deny requests not explicitly permitted by policy",
            ),
            (
                "PERMISSIVE",
                "Allow requests when no matching policy exists",
            ),
            ("DISABLED", "Disable policy enforcement"),
        ]),
        (Some("authorization" | "role_policy" | "permission"), "decision_strategy") => Some(&[
            (
                "UNANIMOUS",
                "All associated policies must evaluate to PERMIT",
            ),
            (
                "AFFIRMATIVE",
                "At least one associated policy must evaluate to PERMIT",
            ),
        ]),
        (Some("role_policy"), "logic") => Some(&[
            ("POSITIVE", "Grant access when the user holds the role(s)"),
            ("NEGATIVE", "Invert policy outcome"),
        ]),
        _ => None,
    }
}

/// Return true if `(block, attr)` accepts a boolean value.
pub(crate) fn is_bool_attr(block: Option<&str>, attr: &str) -> bool {
    match (block, attr) {
        (Some("smtp"), "ssl") => true,
        (Some("flow_bindings"), "registration") => false,
        (
            _,
            "enabled"
            | "registration"
            | "reset_password"
            | "login_with_email"
            | "duplicate_emails"
            | "remember_me"
            | "verify_email"
            | "edit_username"
            | "starttls"
            | "public"
            | "standard_flow"
            | "implicit_flow"
            | "direct_access_grants"
            | "service_accounts"
            | "full_scope_allowed"
            | "frontchannel_logout"
            | "backchannel_logout_session"
            | "sign_documents"
            | "sign_assertions"
            | "validate_signature"
            | "backchannel_supported"
            | "trust_email"
            | "store_token"
            | "always"
            | "grouped"
            | "enforced"
            | "default"
            | "not_username"
            | "not_email"
            | "permanent_lockout"
            | "admin_events"
            | "admin_details"
            | "multivalued"
            | "email_verified"
            | "temporary"
            | "include_in_token_scope",
        ) => true,
        _ => false,
    }
}

/// Suggested duration presets `(literal, doc)` for duration-typed attributes.
pub(crate) fn duration_presets_for_attr(
    block: Option<&str>,
    attr: &str,
) -> Option<&'static [(&'static str, &'static str)]> {
    match (block, attr) {
        (Some("tokens"), "access") => Some(&[
            ("5m", "5 minutes (Keycloak default)"),
            ("15m", "15 minutes"),
            ("1h", "1 hour"),
        ]),
        (Some("tokens"), "session_idle") => Some(&[
            ("30m", "30 minutes (strict)"),
            ("12h", "12 hours"),
            ("14d", "14 days"),
            ("30d", "30 days"),
        ]),
        (Some("tokens"), "session_max") => Some(&[
            ("10h", "10 hours (Keycloak default)"),
            ("30d", "30 days"),
            ("60d", "60 days"),
            ("90d", "90 days"),
        ]),
        (Some("otp_policy"), "period") => Some(&[
            ("30s", "30 seconds (RFC 6238 standard)"),
            ("60s", "60 seconds"),
        ]),
        (Some("brute_force"), "wait_increment" | "min_quick_login_wait") => {
            Some(&[("1m", "1 minute"), ("5m", "5 minutes")])
        }
        (Some("brute_force"), "max_wait") => Some(&[
            ("15m", "15 minutes"),
            ("30m", "30 minutes"),
            ("1h", "1 hour"),
        ]),
        (Some("brute_force"), "failure_reset_time") => {
            Some(&[("12h", "12 hours"), ("24h", "24 hours")])
        }
        (Some("events"), "expiration") => {
            Some(&[("7d", "7 days"), ("30d", "30 days"), ("90d", "90 days")])
        }
        _ => None,
    }
}
