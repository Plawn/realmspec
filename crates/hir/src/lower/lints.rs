use std::collections::{BTreeMap, BTreeSet};

use realmspec_source::{Diagnostic, Span};

use crate::catalogue::is_builtin_scope;
use crate::lower::LowerCtx;
use crate::model::{FlowBindingTarget, HclExpr, HirIdpOrigin, RoleRef, SymbolKind};

impl LowerCtx {
    pub(super) fn validate_program(&mut self) {
        // W301: hardcoded provider password
        if let Some(provider) = &self.program.provider {
            if is_hardcoded_secret(&provider.password) {
                self.diags.push(
                    Diagnostic::warning(
                        "W301",
                        "hardcoded `password` literal in `provider keycloak` — never commit secrets to git",
                        Span::dummy(),
                    )
                    .with_help("declare a sensitive `var \"admin_password\" { type = string, sensitive = true }` and reference `var.admin_password`"),
                );
            }
        }

        // Collect all raw HCL + string snippets to avoid false positives in W401 (unused var)
        let mut raw_var_haystack = String::new();
        for blk in &self.program.hcl_blocks {
            raw_var_haystack.push_str(blk);
            raw_var_haystack.push('\n');
        }
        for realm in self.program.realms.values() {
            for blk in &realm.hcl_blocks {
                raw_var_haystack.push_str(blk);
                raw_var_haystack.push('\n');
            }
            for blk in &realm.hcl_resources {
                raw_var_haystack.push_str(blk);
                raw_var_haystack.push('\n');
            }
            for c in realm.clients.values() {
                for blk in &c.hcl_blocks {
                    raw_var_haystack.push_str(blk);
                    raw_var_haystack.push('\n');
                }
            }
            for idp in realm.idps.values() {
                for blk in &idp.hcl_blocks {
                    raw_var_haystack.push_str(blk);
                    raw_var_haystack.push('\n');
                }
            }
        }

        // W401: declared `var` never referenced anywhere
        for sym in &self.program.symbols.symbols {
            if sym.kind == SymbolKind::Var && sym.references.is_empty() && !sym.def_span.is_dummy()
            {
                let vname = sym
                    .qualified_name
                    .strip_prefix("var.")
                    .unwrap_or(&sym.qualified_name);
                let raw_needle = format!("var.{vname}");
                if !raw_var_haystack.contains(&raw_needle) {
                    self.diags.push(
                        Diagnostic::warning(
                            "W401",
                            format!("variable `var.{vname}` is declared but never referenced"),
                            sym.def_span,
                        )
                        .with_help("remove the unused `var` declaration or suppress with `# realmspec:allow(W401)`"),
                    );
                }
            }
        }

        // Track auto-generated intra-instance broker clients so W310 does not flag them
        let mut auto_brokers: BTreeSet<(String, String)> = BTreeSet::new();
        for realm in self.program.realms.values() {
            for idp in realm.idps.values() {
                if let HirIdpOrigin::SameInstanceRealm {
                    source_realm,
                    broker_client_id,
                } = &idp.origin
                {
                    auto_brokers.insert((
                        source_realm.as_str().to_string(),
                        broker_client_id.as_str().to_string(),
                    ));
                }
            }
        }

        for (realm_name, realm) in &self.program.realms {
            // W303: ssl = none
            if realm.ssl_required.eq_ignore_ascii_case("none") {
                self.diags.push(
                    Diagnostic::warning(
                        "W303",
                        format!(
                            "realm `{realm_name}` sets `ssl = none` — tokens and credentials can be transmitted over plain HTTP"
                        ),
                        realm.span,
                    )
                    .with_help("set `ssl = external` (or `ssl = all`), or suppress in dev with `# realmspec:allow(W303)`"),
                );
            }

            // W309: self-registration without email verification
            if realm.registration_allowed && !realm.verify_email {
                self.diags.push(
                    Diagnostic::warning(
                        "W309",
                        format!(
                            "realm `{realm_name}` allows self-registration (`registration = true`) without `verify_email = true`"
                        ),
                        realm.span,
                    )
                    .with_help("enable `verify_email = true` (with an `smtp` block) to prevent unverified account spoofing"),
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
                    .with_help("add `smtp { host = ..., from = ... }` to this realm, or set `verify_email = false`"),
                );
            }

            // W307 & W301 on SMTP
            if let Some(smtp) = &realm.smtp {
                if !smtp.ssl && !smtp.starttls {
                    self.diags.push(
                        Diagnostic::warning(
                            "W307",
                            format!(
                                "realm `{realm_name}` configures `smtp` with neither `starttls = true` nor `ssl = true` — credentials and password reset links are sent in cleartext"
                            ),
                            realm.span,
                        )
                        .with_help("enable `starttls = true` (port 587) or `ssl = true` (port 465)"),
                    );
                }
                if let Some(pwd) = &smtp.password {
                    if is_hardcoded_secret(pwd) {
                        self.diags.push(
                            Diagnostic::warning(
                                "W301",
                                format!(
                                    "hardcoded `smtp.password` literal in realm `{realm_name}` — never commit secrets to git"
                                ),
                                realm.span,
                            )
                            .with_help("use a sensitive `var.*` expression instead of a literal string"),
                        );
                    }
                }
            }

            // W308: inconsistent token / session durations
            let access_s = realm
                .access_token_lifespan
                .as_deref()
                .and_then(parse_go_duration_secs);
            let idle_s = realm
                .sso_session_idle_timeout
                .as_deref()
                .and_then(parse_go_duration_secs);
            let max_s = realm
                .sso_session_max_lifespan
                .as_deref()
                .and_then(parse_go_duration_secs);
            if let (Some(a), Some(idle)) = (access_s, idle_s) {
                if a > idle {
                    self.diags.push(
                        Diagnostic::warning(
                            "W308",
                            format!(
                                "realm `{realm_name}` has `tokens.access` ({a}s) longer than `tokens.session_idle` ({idle}s)"
                            ),
                            realm.span,
                        )
                        .with_help("ensure `tokens.access <= tokens.session_idle <= tokens.session_max`"),
                    );
                }
            }
            if let (Some(idle), Some(max)) = (idle_s, max_s) {
                if idle > max {
                    self.diags.push(
                        Diagnostic::warning(
                            "W308",
                            format!(
                                "realm `{realm_name}` has `tokens.session_idle` ({idle}s) longer than `tokens.session_max` ({max}s)"
                            ),
                            realm.span,
                        )
                        .with_help("ensure `tokens.session_idle <= tokens.session_max`"),
                    );
                }
            }

            // E207: cyclic composite roles
            check_composite_role_cycles(realm_name.as_str(), realm, &mut self.diags);

            // Track used client_scopes & flows for W402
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
                match &idp.origin {
                    HirIdpOrigin::ExternalIssuer { client_secret, .. }
                    | HirIdpOrigin::Social { client_secret, .. } => {
                        if is_hardcoded_secret(client_secret) {
                            self.diags.push(
                                Diagnostic::warning(
                                    "W301",
                                    format!(
                                        "hardcoded `secret` literal on IdP `{realm_name}/{idp_alias}` — never commit secrets to git"
                                    ),
                                    idp.span,
                                )
                                .with_help("use a sensitive `var.*` expression instead of a literal string"),
                            );
                        }
                    }
                    HirIdpOrigin::SameInstanceRealm { .. } => {}
                }
            }

            for saml_idp in realm.saml_idps.values() {
                if let Some(flow) = &saml_idp.first_broker_login_flow {
                    used_flows.insert(flow.as_str());
                }
            }

            for (ldap_name, ldap) in &realm.ldap_providers {
                if let Some(cred) = &ldap.bind_credential {
                    if is_hardcoded_secret(cred) {
                        self.diags.push(
                            Diagnostic::warning(
                                "W301",
                                format!(
                                    "hardcoded `bind_credential` literal on LDAP provider `{realm_name}/{ldap_name}` — never commit secrets to git"
                                ),
                                ldap.span,
                            )
                            .with_help("use a sensitive `var.*` expression instead of a literal string"),
                        );
                    }
                }
            }

            for (username, user) in &realm.users {
                if let Some(pwd) = &user.initial_password {
                    if is_hardcoded_secret(pwd) {
                        self.diags.push(
                            Diagnostic::warning(
                                "W301",
                                format!(
                                    "hardcoded `initial_password` literal on user `{realm_name}/{username}` — never commit secrets to git"
                                ),
                                user.span,
                            )
                            .with_help("use a sensitive `var.*` expression instead of a literal string"),
                        );
                    }
                }
            }

            for (client_id, client) in &realm.clients {
                if let Some(ovr) = &client.browser_flow_override {
                    used_flows.insert(ovr.flow_alias.as_str());
                }

                // E201: conflicting default & optional scopes (e.g. `offline_access`)
                if let (Some(def), Some(opt)) = (&client.default_scopes, &client.optional_scopes) {
                    let def_set: BTreeSet<&str> = def.iter().map(|s| s.as_str()).collect();
                    for scope in opt {
                        if def_set.contains(scope.as_str()) {
                            self.diags.push(
                                Diagnostic::error(
                                    "E201",
                                    format!(
                                        "scope `{scope}` on client `{realm_name}/{client_id}` cannot be in both `default_scopes` and `optional_scopes`"
                                    ),
                                    client.span,
                                )
                                .with_help(format!(
                                    "Keycloak rejects attaching `{scope}` as both default and optional; remove it from one of the two lists"
                                )),
                            );
                        }
                    }
                }

                // E206: unknown client scope name (not built-in and not declared via `client_scope`)
                for scope in client
                    .default_scopes
                    .iter()
                    .flatten()
                    .chain(client.optional_scopes.iter().flatten())
                {
                    used_scopes.insert(scope.as_str());
                    if !is_builtin_scope(scope) && !realm.client_scopes.contains_key(scope) {
                        self.diags.push(
                            Diagnostic::error(
                                "E206",
                                format!(
                                    "unknown client scope `{scope}` on `{realm_name}/{client_id}`"
                                ),
                                client.span,
                            )
                            .with_help(format!(
                                "declare `client_scope \"{scope}\" {{ ... }}` in realm `{realm_name}` or use a built-in Keycloak scope"
                            )),
                        );
                    }
                }

                // W202: public client should not have a client_secret
                if client.public && client.secret.is_some() {
                    self.diags.push(
                        Diagnostic::warning(
                            "W202",
                            format!(
                                "public client `{realm_name}/{client_id}` defines a `secret`, which Keycloak ignores for public clients"
                            ),
                            client.span,
                        )
                        .with_help("remove `secret` for a public SPA/CLI client, or use the `: web` archetype (or `public = false`) for a confidential client"),
                    );
                }

                // W301: hardcoded client secret
                if let Some(secret) = &client.secret {
                    if is_hardcoded_secret(secret) {
                        self.diags.push(
                            Diagnostic::warning(
                                "W301",
                                format!(
                                    "hardcoded `secret` literal on client `{realm_name}/{client_id}` — never commit secrets to git"
                                ),
                                client.span,
                            )
                            .with_help("use `var.client_secrets[\"...\"]` or a sensitive `var.*` instead"),
                        );
                    }
                }

                // W310: confidential client missing secret (excluding auto-generated broker clients)
                let is_auto_broker = auto_brokers.contains(&(
                    realm_name.as_str().to_string(),
                    client_id.as_str().to_string(),
                ));
                if !client.public
                    && !is_auto_broker
                    && !client.span.is_dummy()
                    && client.secret.is_none()
                    && (client.standard_flow || client.service_accounts)
                {
                    self.diags.push(
                        Diagnostic::warning(
                            "W310",
                            format!(
                                "confidential client `{realm_name}/{client_id}` does not specify a `secret` — Keycloak will auto-generate a secret only stored in OpenTofu state"
                            ),
                            client.span,
                        )
                        .with_help("set `secret = var.client_secrets[\"...\"]`, or suppress with `# realmspec:allow(W310)` if Keycloak-generated secrets are intentional"),
                    );
                }

                // W302: dangerous global wildcards in redirect or web_origins (when browser flows are active)
                if client.standard_flow || client.implicit_flow {
                    for uri in &client.redirect_uris {
                        if is_dangerous_wildcard(uri) {
                            self.diags.push(
                                Diagnostic::warning(
                                    "W302",
                                    format!(
                                        "client `{realm_name}/{client_id}` uses dangerous wildcard `{uri}` in `redirect` — allows open redirects and OAuth2 token theft"
                                    ),
                                    client.span,
                                )
                                .with_help("restrict `redirect` to explicit hostnames (e.g. `https://app.example.com/*`)"),
                            );
                        }
                    }
                    for origin in &client.web_origins {
                        if is_dangerous_wildcard(origin) {
                            self.diags.push(
                                Diagnostic::warning(
                                    "W302",
                                    format!(
                                        "client `{realm_name}/{client_id}` uses dangerous wildcard `{origin}` in `origins` — allows arbitrary cross-origin token requests"
                                    ),
                                    client.span,
                                )
                                .with_help("omit `origins` to auto-derive concrete origins from `redirect`, or list explicit origins"),
                            );
                        }
                    }
                }

                // W304: public client with PKCE disabled
                if client.public && client.standard_flow && client.pkce.is_none() {
                    self.diags.push(
                        Diagnostic::warning(
                            "W304",
                            format!(
                                "public client `{realm_name}/{client_id}` has PKCE disabled (`pkce = none`) — vulnerable to authorization code interception (OAuth 2.1 requires PKCE)"
                            ),
                            client.span,
                        )
                        .with_help("set `pkce = S256` (the default for `: spa`), or suppress with `# realmspec:allow(W304)`"),
                    );
                }

                // W305: legacy OAuth2 flows enabled
                if client.implicit_flow || client.direct_access_grants {
                    let mut flows = Vec::new();
                    if client.implicit_flow {
                        flows.push("`implicit_flow = true`");
                    }
                    if client.direct_access_grants {
                        flows.push("`direct_access_grants = true`");
                    }
                    self.diags.push(
                        Diagnostic::warning(
                            "W305",
                            format!(
                                "client `{realm_name}/{client_id}` enables legacy OAuth2 grant ({}) — deprecated by OAuth 2.1",
                                flows.join(" and ")
                            ),
                            client.span,
                        )
                        .with_help("prefer Authorization Code + PKCE (`standard_flow = true`), or suppress with `# realmspec:allow(W305)` for legacy clients"),
                    );
                }

                // W306: standard_flow enabled with no redirect URIs
                if client.standard_flow
                    && client.redirect_uris.is_empty()
                    && !client.span.is_dummy()
                {
                    self.diags.push(
                        Diagnostic::warning(
                            "W306",
                            format!(
                                "client `{realm_name}/{client_id}` enables `standard_flow = true` but has an empty `redirect` list — Keycloak will reject all browser logins"
                            ),
                            client.span,
                        )
                        .with_help("add at least one `redirect = [\"https://...\"]` URI, or switch to `: service` if no browser flow is needed"),
                    );
                }

                // W203: service_account_roles requires service_accounts = true
                if !client.service_account_roles.is_empty() && !client.service_accounts {
                    self.diags.push(
                        Diagnostic::warning(
                            "W203",
                            format!(
                                "client `{realm_name}/{client_id}` sets `service_account_roles` while `service_accounts = false` — Keycloak only grants service account roles when `client_credentials` is enabled"
                            ),
                            client.span,
                        )
                        .with_help("use the `: service` archetype or set `service_accounts = true`"),
                    );
                }

                // E205: audience mapper referencing unknown local client
                for aud in &client.audience_mappers {
                    if let Some(target_cid) = &aud.included_client_audience {
                        if !realm.clients.contains_key(target_cid) {
                            self.diags.push(
                                Diagnostic::error(
                                    "E205",
                                    format!(
                                        "audience mapper `{}` on `{realm_name}/{client_id}` references unknown client `{target_cid}`",
                                        aud.name
                                    ),
                                    client.span,
                                )
                                .with_help(format!(
                                    "declare `client \"{target_cid}\" : ...` in realm `{realm_name}` or use a literal string audience"
                                )),
                            );
                        }
                    }
                }
            }

            for (sc_id, sc) in &realm.saml_clients {
                for uri in &sc.valid_redirect_uris {
                    if is_dangerous_wildcard(uri) {
                        self.diags.push(
                            Diagnostic::warning(
                                "W302",
                                format!(
                                    "SAML client `{realm_name}/{sc_id}` uses dangerous wildcard `{uri}` in `redirect`"
                                ),
                                sc.span,
                            )
                            .with_help("restrict `redirect` to explicit SAML SP hostnames"),
                        );
                    }
                }
            }

            // W402: unused `client_scope` or `flow`
            for (scope_name, scope) in &realm.client_scopes {
                if !scope.span.is_dummy() && !used_scopes.contains(scope_name.as_str()) {
                    self.diags.push(
                        Diagnostic::warning(
                            "W402",
                            format!(
                                "client_scope `{realm_name}/{scope_name}` is declared but never attached to any client's `default_scopes` or `optional_scopes`"
                            ),
                            scope.span,
                        )
                        .with_help("attach it to a client, remove it, or suppress with `# realmspec:allow(W402)`"),
                    );
                }
            }

            for (flow_alias, flow) in &realm.flows {
                if !flow.span.is_dummy() && !used_flows.contains(flow_alias.as_str()) {
                    self.diags.push(
                        Diagnostic::warning(
                            "W402",
                            format!(
                                "flow `{realm_name}/{flow_alias}` is declared but never bound via `flow_bindings`, `browser_flow`, or `first_broker_login_flow`"
                            ),
                            flow.span,
                        )
                        .with_help("bind it in `flow_bindings { ... }` or a client's `browser_flow`, or suppress with `# realmspec:allow(W402)`"),
                    );
                }
            }
        }
    }
}

fn check_composite_role_cycles(
    realm_name: &str,
    realm: &crate::model::Realm,
    diags: &mut realmspec_source::DiagnosticBag,
) {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, role) in &realm.roles {
        let children: Vec<&str> = role
            .composite_roles
            .iter()
            .filter_map(|rr| match rr {
                RoleRef::RealmRole { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        if !children.is_empty() {
            adj.insert(name.as_str(), children);
        }
    }

    // 0 = unvisited, 1 = visiting (on stack), 2 = done
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut reported: BTreeSet<String> = BTreeSet::new();

    fn dfs<'a>(
        node: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
        cycles: &mut Vec<(String, Vec<String>)>,
    ) {
        state.insert(node, 1);
        stack.push(node);
        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                match state.get(next).copied().unwrap_or(0) {
                    1 => {
                        if let Some(pos) = stack.iter().position(|&n| n == next) {
                            let mut path: Vec<String> =
                                stack[pos..].iter().map(|s| (*s).to_string()).collect();
                            path.push(next.to_string());
                            cycles.push((next.to_string(), path));
                        }
                    }
                    0 => dfs(next, adj, state, stack, cycles),
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node, 2);
    }

    let mut cycles = Vec::new();
    for &start in adj.keys() {
        if state.get(start).copied().unwrap_or(0) == 0 {
            dfs(start, &adj, &mut state, &mut stack, &mut cycles);
        }
    }

    for (role_name, path) in cycles {
        let sig = path.join(" -> ");
        if reported.insert(sig.clone()) {
            let span = realm
                .roles
                .get(role_name.as_str())
                .map(|r| r.span)
                .unwrap_or(realm.span);
            diags.push(
                Diagnostic::error(
                    "E207",
                    format!("cyclic composite role in realm `{realm_name}`: `{sig}`"),
                    span,
                )
                .with_help(
                    "break the composite role cycle — Keycloak rejects circular role inheritance",
                ),
            );
        }
    }
}

fn is_hardcoded_secret(expr: &HclExpr) -> bool {
    matches!(expr, HclExpr::String(s) if !s.is_empty() && !s.contains("${"))
}

fn is_dangerous_wildcard(uri: &str) -> bool {
    let u = uri.trim();
    matches!(
        u,
        "*" | "/*" | "http://*" | "https://*" | "http://*/*" | "https://*/*"
    )
}

fn parse_go_duration_secs(s: &str) -> Option<u64> {
    let mut total = 0u64;
    let mut num_buf = String::new();
    let mut any = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num_buf.push(ch);
        } else {
            let n: u64 = num_buf.parse().ok()?;
            num_buf.clear();
            let mult = match ch {
                'h' => 3600,
                'm' => 60,
                's' => 1,
                _ => return None,
            };
            total = total.checked_add(n.checked_mul(mult)?)?;
            any = true;
        }
    }
    if any && num_buf.is_empty() {
        Some(total)
    } else {
        None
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
var "unused_var" {
  type = string
}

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
}
