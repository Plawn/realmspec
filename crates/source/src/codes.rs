//! Single source of truth for all RealmSpec diagnostic codes (lexer, parser, HIR, lints).
//!
//! Consumed by `realmspec schema`, `realmspec check --format sarif`, LSP `codeDescription`,
//! and verified against `book/src/diagnostics.md` in tests.

use crate::Severity;

/// Static metadata for a RealmSpec diagnostic code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticSpec {
    pub code: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
}

/// Complete registry of every diagnostic code emitted by RealmSpec.
pub const DIAGNOSTIC_CODES: &[DiagnosticSpec] = &[
    // ── Lexer & parser errors (E0xx) ────────────────────────────────────────
    DiagnosticSpec {
        code: "E001",
        severity: Severity::Error,
        summary: "Unexpected character in source file",
    },
    DiagnosticSpec {
        code: "E002",
        severity: Severity::Error,
        summary: "Unterminated string literal",
    },
    DiagnosticSpec {
        code: "E003",
        severity: Severity::Error,
        summary: "Integer or duration literal overflows 64-bit range",
    },
    DiagnosticSpec {
        code: "E004",
        severity: Severity::Error,
        summary: "Unterminated raw `hcl { ... }` block",
    },
    DiagnosticSpec {
        code: "E010",
        severity: Severity::Error,
        summary: "Expected specific token or keyword",
    },
    DiagnosticSpec {
        code: "E011",
        severity: Severity::Error,
        summary: "Expected identifier",
    },
    DiagnosticSpec {
        code: "E012",
        severity: Severity::Error,
        summary: "Expected string literal",
    },
    DiagnosticSpec {
        code: "E013",
        severity: Severity::Error,
        summary: "Unexpected top-level token",
    },
    DiagnosticSpec {
        code: "E014",
        severity: Severity::Error,
        summary: "Expected valid flow step or block syntax",
    },
    DiagnosticSpec {
        code: "E015",
        severity: Severity::Error,
        summary: "Invalid list attribute syntax in role or group block",
    },
    DiagnosticSpec {
        code: "E016",
        severity: Severity::Error,
        summary: "Unexpected item inside realm, role, or group block",
    },
    DiagnosticSpec {
        code: "E017",
        severity: Severity::Error,
        summary: "Unexpected item inside client or client_scope block",
    },
    DiagnosticSpec {
        code: "E018",
        severity: Severity::Error,
        summary: "Invalid protocol mapper source or syntax",
    },
    DiagnosticSpec {
        code: "E019",
        severity: Severity::Error,
        summary: "Expected `from realm.<name>` or `from extern.idp.<name>` after `idp`",
    },
    DiagnosticSpec {
        code: "E020",
        severity: Severity::Error,
        summary: "Expected assignment operator (`=`, `+=`, or `-=`)",
    },
    DiagnosticSpec {
        code: "E021",
        severity: Severity::Error,
        summary: "Expected expression",
    },
    // ── Resolution & type errors (E1xx) ─────────────────────────────────────
    DiagnosticSpec {
        code: "E101",
        severity: Severity::Error,
        summary: "Unknown template (`realm`, `client`, `flow`) or client archetype",
    },
    DiagnosticSpec {
        code: "E102",
        severity: Severity::Error,
        summary: "Duplicate top-level definition",
    },
    DiagnosticSpec {
        code: "E103",
        severity: Severity::Error,
        summary: "Unresolved reference (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `var.*`, `let.*`)",
    },
    DiagnosticSpec {
        code: "E104",
        severity: Severity::Error,
        summary: "Unknown flow authenticator or unknown parameter",
    },
    DiagnosticSpec {
        code: "E105",
        severity: Severity::Error,
        summary: "Invalid value type for attribute or expression",
    },
    DiagnosticSpec {
        code: "E106",
        severity: Severity::Error,
        summary: "Unsupported provider or block construct in this context",
    },
    DiagnosticSpec {
        code: "E107",
        severity: Severity::Error,
        summary: "Invalid enum value for attribute (e.g. `ssl`)",
    },
    DiagnosticSpec {
        code: "E108",
        severity: Severity::Error,
        summary: "Invalid reference target (e.g. `audience` or `browser_flow`)",
    },
    DiagnosticSpec {
        code: "E109",
        severity: Severity::Error,
        summary: "Too many arguments passed to flow template",
    },
    DiagnosticSpec {
        code: "E110",
        severity: Severity::Error,
        summary: "Authenticator arguments must be named (`key = value`)",
    },
    DiagnosticSpec {
        code: "E111",
        severity: Severity::Error,
        summary: "Missing required attribute on block (`smtp`, `idp`, `moved`, `import`)",
    },
    DiagnosticSpec {
        code: "E112",
        severity: Severity::Error,
        summary: "Cyclic template inheritance or `let` binding",
    },
    // ── Semantic Keycloak errors (E2xx) ─────────────────────────────────────
    DiagnosticSpec {
        code: "E201",
        severity: Severity::Error,
        summary: "Scope declared in both `default_scopes` and `optional_scopes`",
    },
    DiagnosticSpec {
        code: "E203",
        severity: Severity::Error,
        summary: "Cross-realm IdP references unknown source realm",
    },
    DiagnosticSpec {
        code: "E205",
        severity: Severity::Error,
        summary: "Audience mapper references unknown client",
    },
    DiagnosticSpec {
        code: "E206",
        severity: Severity::Error,
        summary: "Unknown OIDC scope (not built-in and not declared via `client_scope` or `extern scope`)",
    },
    DiagnosticSpec {
        code: "E207",
        severity: Severity::Error,
        summary: "Cyclic composite role inheritance",
    },
    DiagnosticSpec {
        code: "E208",
        severity: Severity::Error,
        summary: "Two distinct declarations sanitize to the same OpenTofu resource address",
    },
    // ── Confined policy errors (E4xx) ───────────────────────────────────────
    DiagnosticSpec {
        code: "E401",
        severity: Severity::Error,
        summary: "Construct not allowed in a confined policy (`--confine`)",
    },
    // ── Warnings (W1xx–W4xx) ────────────────────────────────────────────────
    DiagnosticSpec {
        code: "W101",
        severity: Severity::Warning,
        summary: "Unknown attribute in block (includes Levenshtein typo suggestion)",
    },
    DiagnosticSpec {
        code: "W102",
        severity: Severity::Warning,
        summary: "Unknown protocol mapper flag or option",
    },
    DiagnosticSpec {
        code: "W202",
        severity: Severity::Warning,
        summary: "Public client defines a `secret`",
    },
    DiagnosticSpec {
        code: "W203",
        severity: Severity::Warning,
        summary: "`service_account_roles` set while `service_accounts` is false",
    },
    DiagnosticSpec {
        code: "W204",
        severity: Severity::Warning,
        summary: "IdP maps users into `realm-management.*` group with `allow_admin_role_mapping = false`",
    },
    DiagnosticSpec {
        code: "W205",
        severity: Severity::Warning,
        summary: "Realm sets `verify_email = true` without an `smtp` block",
    },
    DiagnosticSpec {
        code: "W301",
        severity: Severity::Warning,
        summary: "Hardcoded secret/password literal instead of a sensitive `var.*`",
    },
    DiagnosticSpec {
        code: "W302",
        severity: Severity::Warning,
        summary: "Dangerous global wildcard (`*`, `http://*`, `https://*`) in `redirect` or `origins`",
    },
    DiagnosticSpec {
        code: "W303",
        severity: Severity::Warning,
        summary: "Realm disables TLS (`ssl = none`)",
    },
    DiagnosticSpec {
        code: "W304",
        severity: Severity::Warning,
        summary: "Public OIDC client disables PKCE (`pkce = none`)",
    },
    DiagnosticSpec {
        code: "W305",
        severity: Severity::Warning,
        summary: "Legacy OAuth2 grant enabled (`implicit_flow` or `direct_access_grants`)",
    },
    DiagnosticSpec {
        code: "W306",
        severity: Severity::Warning,
        summary: "OIDC client enables `standard_flow = true` with an empty `redirect` list",
    },
    DiagnosticSpec {
        code: "W307",
        severity: Severity::Warning,
        summary: "`smtp` configured without TLS (`ssl = false` and `starttls = false`)",
    },
    DiagnosticSpec {
        code: "W308",
        severity: Severity::Warning,
        summary: "Inconsistent `tokens` durations (`access > session_idle` or `session_idle > session_max`)",
    },
    DiagnosticSpec {
        code: "W309",
        severity: Severity::Warning,
        summary: "Self-registration enabled (`registration = true`) without `verify_email = true`",
    },
    DiagnosticSpec {
        code: "W310",
        severity: Severity::Warning,
        summary: "Confidential client omits `secret` (Keycloak will auto-generate a state-only secret)",
    },
    DiagnosticSpec {
        code: "W401",
        severity: Severity::Warning,
        summary: "Variable `var` declared but never referenced",
    },
    DiagnosticSpec {
        code: "W402",
        severity: Severity::Warning,
        summary: "`let`, `client_scope`, `flow`, `extern idp`, `extern scope`, or `extern claim` declared but never referenced",
    },
    // ── Info diagnostics (I2xx) ─────────────────────────────────────────────
    DiagnosticSpec {
        code: "I204",
        severity: Severity::Info,
        summary: "Auto-enabled `allow_admin_role_mapping = true` on IdP granting `realm-management.*`",
    },
];

/// Look up static metadata for a diagnostic code.
pub fn lookup_diagnostic(code: &str) -> Option<&'static DiagnosticSpec> {
    DIAGNOSTIC_CODES.iter().find(|s| s.code == code)
}
