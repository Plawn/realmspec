mod client;
mod dead_code;

use std::collections::BTreeSet;

use realmspec_source::{Diagnostic, DiagnosticFix, Span};
use realmspec_syntax::token::parse_duration_str;

use crate::ids::{ClientId, RealmName};
use crate::lower::LowerCtx;
use crate::model::{FlowBindingTarget, HclExpr, HirIdpOrigin, Realm};

use client::{is_dangerous_wildcard, is_hardcoded_secret};
use dead_code::check_composite_role_cycles;

impl LowerCtx {
    pub(super) fn validate_program(&mut self) {
        self.check_tf_addr_collisions();
        self.check_provider_lints();
        self.check_unused_vars();
        self.check_unused_externs();

        let auto_brokers = self.collect_auto_brokers();
        let realms: Vec<(RealmName, Realm)> = self
            .program
            .realms
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        for (realm_name, realm) in &realms {
            self.check_realm_lints(realm_name, realm, &auto_brokers);
        }
    }

    pub(super) fn warn_help(
        &mut self,
        code: &'static str,
        msg: impl Into<String>,
        span: Span,
        help: impl Into<String>,
    ) {
        self.diags
            .push(Diagnostic::warning(code, msg, span).with_help(help));
    }

    pub(super) fn err_help(
        &mut self,
        code: &'static str,
        msg: impl Into<String>,
        span: Span,
        help: impl Into<String>,
    ) {
        self.diags
            .push(Diagnostic::error(code, msg, span).with_help(help));
    }

    pub(super) fn warn_hardcoded_secret(
        &mut self,
        expr: &HclExpr,
        what: &str,
        span: Span,
        help: &str,
    ) {
        if is_hardcoded_secret(expr) {
            self.warn_help(
                "W301",
                format!("hardcoded {what} — never commit secrets to git"),
                span,
                help,
            );
        }
    }

    fn check_provider_lints(&mut self) {
        if let Some(provider) = &self.program.provider {
            let pwd = provider.password.clone();
            let span = provider.password_span;
            self.warn_hardcoded_secret(
                &pwd,
                "`password` literal in `provider keycloak`",
                span,
                "declare `var admin_password: secret` and reference `var.admin_password`",
            );
        }
    }

    fn collect_auto_brokers(&self) -> BTreeSet<(RealmName, ClientId)> {
        let mut auto_brokers = BTreeSet::new();
        for realm in self.program.realms.values() {
            for idp in realm.idps.values() {
                if let HirIdpOrigin::SameInstanceRealm {
                    source_realm,
                    broker_client_id,
                    ..
                } = &idp.origin
                {
                    auto_brokers.insert((source_realm.clone(), broker_client_id.clone()));
                }
            }
        }
        auto_brokers
    }

    fn check_realm_lints(
        &mut self,
        realm_name: &RealmName,
        realm: &Realm,
        auto_brokers: &BTreeSet<(RealmName, ClientId)>,
    ) {
        self.check_realm_security_lints(realm_name, realm);
        check_composite_role_cycles(realm_name, realm, &mut self.diags);

        let mut used_scopes: BTreeSet<&str> = BTreeSet::new();
        let mut used_flows: BTreeSet<&str> = BTreeSet::new();

        if let Some(fb) = &realm.flow_bindings {
            for target in [
                &fb.browser_flow,
                &fb.registration_flow,
                &fb.direct_grant_flow,
                &fb.reset_credentials_flow,
                &fb.client_authentication_flow,
                &fb.docker_authentication_flow,
                &fb.first_broker_login_flow,
            ]
            .into_iter()
            .flatten()
            {
                if let FlowBindingTarget::DeclaredFlow(alias) = target {
                    used_flows.insert(alias.as_str());
                }
            }
        }

        for (idp_alias, idp) in &realm.idps {
            if let Some(flow) = &idp.first_broker_login_flow {
                used_flows.insert(flow.as_str());
            }
            if let Some(flow) = &idp.post_broker_login_flow {
                used_flows.insert(flow.as_str());
            }
            if let HirIdpOrigin::ExternalIssuer { client_secret, .. }
            | HirIdpOrigin::Social { client_secret, .. } = &idp.origin
            {
                self.warn_hardcoded_secret(
                    client_secret,
                    &format!("`secret` literal on IdP `{realm_name}/{idp_alias}`"),
                    idp.span,
                    "use a sensitive `var.*` expression instead of a literal string",
                );
            }
        }

        for saml_idp in realm.saml_idps.values() {
            if let Some(flow) = &saml_idp.first_broker_login_flow {
                used_flows.insert(flow.as_str());
            }
            if let Some(flow) = &saml_idp.post_broker_login_flow {
                used_flows.insert(flow.as_str());
            }
        }

        for (ldap_name, ldap) in &realm.ldap_providers {
            if let Some(cred) = &ldap.bind_credential {
                self.warn_hardcoded_secret(
                    cred,
                    &format!(
                        "`bind_credential` literal on LDAP provider `{realm_name}/{ldap_name}`"
                    ),
                    ldap.span,
                    "use a sensitive `var.*` expression instead of a literal string",
                );
            }
        }

        for (username, user) in &realm.users {
            if let Some(pwd) = &user.initial_password {
                self.warn_hardcoded_secret(
                    pwd,
                    &format!("`initial_password` literal on user `{realm_name}/{username}`"),
                    user.span,
                    "use a sensitive `var.*` expression instead of a literal string",
                );
            }
        }

        for (client_id, client) in &realm.clients {
            if let Some(ovr) = &client.browser_flow_override {
                used_flows.insert(ovr.flow_alias.as_str());
            }
            for scope in client
                .default_scopes
                .iter()
                .flatten()
                .chain(client.optional_scopes.iter().flatten())
            {
                used_scopes.insert(scope.as_str());
            }
            self.check_client_lints(realm_name, realm, client_id, client, auto_brokers);
        }

        for (sc_id, sc) in &realm.saml_clients {
            for uri in &sc.valid_redirect_uris {
                if is_dangerous_wildcard(uri) {
                    self.warn_help(
                        "W302",
                        format!(
                            "SAML client `{realm_name}/{sc_id}` uses dangerous wildcard `{uri}` in `redirect`"
                        ),
                        sc.span,
                        "restrict `redirect` to explicit SAML SP hostnames",
                    );
                }
            }
        }

        self.check_unused_realm_symbols(realm_name, realm, &used_scopes, &used_flows);
    }

    fn check_realm_security_lints(&mut self, realm_name: &RealmName, realm: &Realm) {
        // W303: ssl = none
        if realm.ssl_required.eq_ignore_ascii_case("none") {
            self.warn_help(
                "W303",
                format!(
                    "realm `{realm_name}` sets `ssl = none` — tokens and credentials can be transmitted over plain HTTP"
                ),
                realm.span,
                "set `ssl = external` (or `ssl = all`), or suppress in dev with `// realmspec:allow(W303)`",
            );
        }

        // W309: self-registration without email verification
        if realm.registration_allowed && !realm.verify_email {
            self.warn_help(
                "W309",
                format!(
                    "realm `{realm_name}` allows self-registration (`registration = true`) without `verify_email = true`"
                ),
                realm.span,
                "enable `verify_email = true` (with an `smtp` block) to prevent unverified account spoofing",
            );
        }

        // W205: verify_email enabled without an SMTP server
        if realm.verify_email && realm.smtp.is_none() {
            self.diags.push(
                Diagnostic::warning(
                    "W205",
                    format!(
                        "realm `{realm_name}` enables `verify_email = true` without an `smtp` block — Keycloak cannot send verification emails"
                    ),
                    realm.span,
                )
                .with_help("add `smtp { host = ..., from = ... }` to this realm, or set `verify_email = false`")
                .with_fix(DiagnosticFix::InsertAfterLine {
                    title: "Insert `smtp { ... }` block in this realm".to_string(),
                    text: "  smtp {\n    host     = \"smtp.example.com\"\n    port     = 587\n    from     = \"auth@example.com\"\n    starttls = true\n  }\n".to_string(),
                    preferred: true,
                }),
            );
        }

        // W307 & W301 on SMTP
        if let Some(smtp) = &realm.smtp {
            if !smtp.ssl && !smtp.starttls {
                self.warn_help(
                    "W307",
                    format!(
                        "realm `{realm_name}` configures `smtp` with neither `starttls = true` nor `ssl = true` — credentials and password reset links are sent in cleartext"
                    ),
                    realm.span,
                    "enable `starttls = true` (port 587) or `ssl = true` (port 465)",
                );
            }
            if let Some(pwd) = &smtp.password {
                self.warn_hardcoded_secret(
                    pwd,
                    &format!("`smtp.password` literal in realm `{realm_name}`"),
                    realm.span,
                    "use a sensitive `var.*` expression instead of a literal string",
                );
            }
        }

        // W308: inconsistent token / session durations
        let access_s = realm
            .access_token_lifespan
            .as_deref()
            .and_then(parse_duration_str);
        let idle_s = realm
            .sso_session_idle_timeout
            .as_deref()
            .and_then(parse_duration_str);
        let max_s = realm
            .sso_session_max_lifespan
            .as_deref()
            .and_then(parse_duration_str);
        if let (Some(a), Some(idle)) = (access_s, idle_s)
            && a > idle
        {
            self.warn_help(
                "W308",
                format!(
                    "realm `{realm_name}` has `tokens.access` ({a}s) longer than `tokens.session_idle` ({idle}s)"
                ),
                realm.span,
                "ensure `tokens.access <= tokens.session_idle <= tokens.session_max`",
            );
        }
        if let (Some(idle), Some(max)) = (idle_s, max_s)
            && idle > max
        {
            self.warn_help(
                "W308",
                format!(
                    "realm `{realm_name}` has `tokens.session_idle` ({idle}s) longer than `tokens.session_max` ({max}s)"
                ),
                realm.span,
                "ensure `tokens.session_idle <= tokens.session_max`",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use realmspec_source::FileId;
    use realmspec_syntax::parse_source;

    use crate::lower;

    fn lint_codes(src: &str) -> Vec<&'static str> {
        let parsed = parse_source(FileId(0), src);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        res.diagnostics.items().iter().map(|d| d.code).collect()
    }

    #[test]
    fn security_and_dead_code_lints_fire_accurately() {
        let src = r#"
var unused_var: string
extern scope unused_ext_scope

realm "insecure" {
  ssl          = none
  registration = true
  verify_email = false

  tokens {
    access       = 2h
    session_idle = 1h
    session_max  = 30m
  }

  smtp {
    host     = "smtp.example.com"
    from     = "noreply@example.com"
    password = "plain-smtp-password"
  }

  roles {
    a "Role A" { composite = [role.b] }
    b "Role B" { composite = [role.a] }
  }

  client_scope "orphan-scope" {
    description = "Never attached"
  }

  flow "orphan-flow" {
    required auth.cookie
  }

  client "bad-spa" : spa {
    pkce                 = none
    implicit_flow        = true
    direct_access_grants = true
    redirect             = ["*"]
    origins              = ["*"]
  }

  client "broken-web" : web {
    redirect = []
  }

  client "hardcoded-web" : web {
    secret   = "super-secret-in-git"
    redirect = ["https://app.example.com/*"]
  }
}
"#;
        let codes = lint_codes(src);
        for expected in [
            "E207", "W301", "W302", "W303", "W304", "W305", "W306", "W307", "W308", "W309", "W310",
            "W401", "W402",
        ] {
            assert!(
                codes.contains(&expected),
                "expected lint {expected} in {codes:?}"
            );
        }
    }

    #[test]
    fn w401_does_not_match_prefix_var_in_raw_hcl_and_e207_catches_client_role_cycles() {
        let src = r#"
var foo: string
var foobar: string

realm "demo" {
  hcl {
    display_name = var.foobar
  }
  client "app" : spa {
    redirect = ["https://app.example.com/*"]
    roles {
      x { composite = [client.app.y] }
      y { composite = [client.app.x] }
    }
  }
}
"#;
        let parsed = parse_source(FileId(0), src);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        assert!(
            res.diagnostics
                .items()
                .iter()
                .any(|d| d.code == "W401" && d.message.contains("var.foo")),
            "expected W401 for unused var.foo despite var.foobar in raw HCL: {:?}",
            res.diagnostics.items()
        );
        assert!(
            !res.diagnostics
                .items()
                .iter()
                .any(|d| d.code == "W401" && d.message.contains("var.foobar")),
            "var.foobar is used in raw HCL and must not trigger W401"
        );
        assert!(
            res.diagnostics.items().iter().any(|d| d.code == "E207"),
            "expected E207 for cyclic client composite roles"
        );
    }
}
