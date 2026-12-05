use std::collections::{BTreeMap, BTreeSet};

use realmspec_source::{Diagnostic, DiagnosticBag, DiagnosticFix};
use realmspec_syntax::token::parse_duration_str;

use crate::catalogue::is_builtin_scope;
use crate::ids::{ClientId, RealmName, RoleName};
use crate::lower::LowerCtx;
use crate::model::{Client, FlowBindingTarget, HclExpr, HirIdpOrigin, Realm, RoleRef, SymbolKind};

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

    fn check_unused_externs(&mut self) {
        for sym in &self.program.symbols.symbols {
            let is_top_or_realm_extern = match sym.kind {
                SymbolKind::ExternIdp | SymbolKind::Let => true,
                SymbolKind::ExternScope | SymbolKind::ExternClaim => {
                    !sym.qualified_name.starts_with("extern.idp.")
                }
                _ => false,
            };
            if is_top_or_realm_extern && sym.references.is_empty() && !sym.def_span.is_dummy() {
                let label = match sym.kind {
                    SymbolKind::ExternScope => "extern scope",
                    SymbolKind::ExternClaim => "extern claim",
                    SymbolKind::ExternIdp => "extern idp",
                    SymbolKind::Let => "let binding",
                    _ => unreachable!(),
                };
                let short = sym
                    .qualified_name
                    .rsplit('.')
                    .next()
                    .unwrap_or(&sym.qualified_name);
                let ref_hint = match sym.kind {
                    SymbolKind::Let => format!("let.{short}"),
                    SymbolKind::ExternIdp => format!("extern.idp.{short}"),
                    _ => short.to_string(),
                };
                self.diags.push(
                    Diagnostic::warning(
                        "W402",
                        format!("{label} `{short}` is declared but never referenced"),
                        sym.def_span,
                    )
                    .with_help(format!(
                        "reference `{ref_hint}`, remove the unused `{label}`, or suppress with `// realmspec:allow(W402)`"
                    )),
                );
            }
        }
    }

    fn check_provider_lints(&mut self) {
        if let Some(provider) = &self.program.provider {
            if is_hardcoded_secret(&provider.password) {
                self.diags.push(
                    Diagnostic::warning(
                        "W301",
                        "hardcoded `password` literal in `provider keycloak` — never commit secrets to git",
                        provider.password_span,
                    )
                    .with_help("declare `var admin_password: secret` and reference `var.admin_password`"),
                );
            }
        }
    }

    fn check_unused_vars(&mut self) {
        // Collect all raw HCL blocks across the program so vars referenced only in raw HCL aren't flagged
        let mut raw_blocks: Vec<&str> = Vec::new();
        for blk in &self.program.hcl_blocks {
            raw_blocks.push(blk.as_str());
        }
        for realm in self.program.realms.values() {
            raw_blocks.extend(realm.hcl_blocks.iter().map(String::as_str));
            raw_blocks.extend(realm.hcl_resources.iter().map(String::as_str));
            for g in realm.groups.values() {
                raw_blocks.extend(g.hcl_blocks.iter().map(String::as_str));
            }
            for sc in realm.client_scopes.values() {
                raw_blocks.extend(sc.hcl_blocks.iter().map(String::as_str));
            }
            for c in realm.clients.values() {
                raw_blocks.extend(c.hcl_blocks.iter().map(String::as_str));
            }
            for sc in realm.saml_clients.values() {
                raw_blocks.extend(sc.hcl_blocks.iter().map(String::as_str));
            }
            for idp in realm.idps.values() {
                raw_blocks.extend(idp.hcl_blocks.iter().map(String::as_str));
            }
            for sidp in realm.saml_idps.values() {
                raw_blocks.extend(sidp.hcl_blocks.iter().map(String::as_str));
            }
        }

        for sym in &self.program.symbols.symbols {
            if sym.kind == SymbolKind::Var && sym.references.is_empty() && !sym.def_span.is_dummy()
            {
                let vname = sym
                    .qualified_name
                    .strip_prefix("var.")
                    .unwrap_or(&sym.qualified_name);
                if !raw_blocks.iter().any(|blk| contains_var_ref(blk, vname)) {
                    self.diags.push(
                        Diagnostic::warning(
                            "W401",
                            format!("variable `var.{vname}` is declared but never referenced"),
                            sym.def_span,
                        )
                        .with_help("remove the unused `var` declaration or suppress with `// realmspec:allow(W401)`"),
                    );
                }
            }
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

        self.check_unused_realm_symbols(realm_name, realm, &used_scopes, &used_flows);
    }

    fn check_realm_security_lints(&mut self, realm_name: &RealmName, realm: &Realm) {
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
                .with_help("set `ssl = external` (or `ssl = all`), or suppress in dev with `// realmspec:allow(W303)`"),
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
            .and_then(parse_duration_str);
        let idle_s = realm
            .sso_session_idle_timeout
            .as_deref()
            .and_then(parse_duration_str);
        let max_s = realm
            .sso_session_max_lifespan
            .as_deref()
            .and_then(parse_duration_str);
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
    }

    fn check_client_lints(
        &mut self,
        realm_name: &RealmName,
        realm: &Realm,
        client_id: &ClientId,
        client: &Client,
        auto_brokers: &BTreeSet<(RealmName, ClientId)>,
    ) {
        // E201: conflicting default & optional scopes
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

        // E206: unknown client scope name
        for scope in client
            .default_scopes
            .iter()
            .flatten()
            .chain(client.optional_scopes.iter().flatten())
        {
            let is_known_extern = self
                .program
                .extern_scopes
                .values()
                .any(|e| e.wire_name == scope.as_str());
            if !is_builtin_scope(scope)
                && !realm.client_scopes.contains_key(scope)
                && !is_known_extern
            {
                self.diags.push(
                    Diagnostic::error(
                        "E206",
                        format!("unknown client scope `{scope}` on `{realm_name}/{client_id}`"),
                        client.span,
                    )
                    .with_help(format!(
                        "declare `client_scope \"{scope}\" {{ ... }}` in realm `{realm_name}`, declare top-level `extern scope {scope}`, or use a built-in Keycloak scope"
                    ))
                    .with_fix(DiagnosticFix::InsertBeforeLine {
                        title: format!("Create `client_scope \"{scope}\"` in this realm"),
                        text: format!(
                            "  client_scope \"{scope}\" {{\n    description = \"Custom scope {scope}\"\n  }}\n\n"
                        ),
                        preferred: true,
                    }),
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
                .with_help("remove `secret` for a public SPA/CLI client, or use the `: web` archetype (or `public = false`) for a confidential client")
                .with_fix(DiagnosticFix::InsertAfterLine {
                    title: "Make client confidential (`public = false`)".to_string(),
                    text: "    public = false\n".to_string(),
                    preferred: false,
                }),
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
                    .with_help("use `var.client_secrets.<id>`, `client_secrets = var.client_secrets` on the realm, or a `var <name>: secret` instead"),
                );
            }
        }

        // W310: confidential client missing secret (excluding broker clients)
        let is_auto_broker =
            client.is_broker || auto_brokers.contains(&(realm_name.clone(), client_id.clone()));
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
                .with_help("set `client_secrets = var.client_secrets` on the realm, set `secret = var.client_secrets.<id>`, or suppress with `// realmspec:allow(W310)` if Keycloak-generated secrets are intentional"),
            );
        }

        // W302: dangerous global wildcards in redirect or web_origins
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
                .with_help("set `pkce = S256` (the default for `: spa`), or suppress with `// realmspec:allow(W304)`"),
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
                .with_help("prefer Authorization Code + PKCE (`standard_flow = true`), or suppress with `// realmspec:allow(W305)` for legacy clients"),
            );
        }

        // W306: standard_flow enabled with no redirect URIs
        if client.standard_flow && client.redirect_uris.is_empty() && !client.span.is_dummy() {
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
                .with_help("use the `: service` archetype or set `service_accounts = true`")
                .with_fix(DiagnosticFix::InsertAfterLine {
                    title: "Enable `service_accounts = true` on this client".to_string(),
                    text: "    service_accounts = true\n".to_string(),
                    preferred: true,
                }),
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

    fn check_unused_realm_symbols(
        &mut self,
        realm_name: &RealmName,
        realm: &Realm,
        used_scopes: &BTreeSet<&str>,
        used_flows: &BTreeSet<&str>,
    ) {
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
                    .with_help("attach it to a client, remove it, or suppress with `// realmspec:allow(W402)`"),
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
                    .with_help("bind it in `flow_bindings { ... }` or a client's `browser_flow`, or suppress with `// realmspec:allow(W402)`"),
                );
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum RoleNode {
    Realm(RoleName),
    Client(ClientId, RoleName),
}

impl RoleNode {
    fn display(&self) -> String {
        match self {
            RoleNode::Realm(r) => r.as_str().to_string(),
            RoleNode::Client(cid, r) => cid.role_expr(r),
        }
    }
}

fn check_composite_role_cycles(realm_name: &RealmName, realm: &Realm, diags: &mut DiagnosticBag) {
    let mut adj: BTreeMap<RoleNode, Vec<RoleNode>> = BTreeMap::new();
    let collect_children = |roles: &[RoleRef]| -> Vec<RoleNode> {
        roles
            .iter()
            .filter_map(|rr| match rr {
                RoleRef::RealmRole { name, .. } => Some(RoleNode::Realm(name.clone())),
                RoleRef::ClientRole {
                    client_id, name, ..
                } => Some(RoleNode::Client(client_id.clone(), name.clone())),
                RoleRef::BuiltinClientRole { .. } => None,
            })
            .collect()
    };

    for (name, role) in &realm.roles {
        let children = collect_children(&role.composite_roles);
        if !children.is_empty() {
            adj.insert(RoleNode::Realm(name.clone()), children);
        }
    }
    for (cid, client) in &realm.clients {
        for (name, role) in &client.roles {
            let children = collect_children(&role.composite_roles);
            if !children.is_empty() {
                adj.insert(RoleNode::Client(cid.clone(), name.clone()), children);
            }
        }
    }

    // 0 = unvisited, 1 = visiting (on stack), 2 = done
    let mut state: BTreeMap<RoleNode, u8> = BTreeMap::new();
    let mut stack: Vec<RoleNode> = Vec::new();
    let mut reported: BTreeSet<String> = BTreeSet::new();

    fn dfs(
        node: &RoleNode,
        adj: &BTreeMap<RoleNode, Vec<RoleNode>>,
        state: &mut BTreeMap<RoleNode, u8>,
        stack: &mut Vec<RoleNode>,
        cycles: &mut Vec<(RoleNode, Vec<String>)>,
    ) {
        state.insert(node.clone(), 1);
        stack.push(node.clone());
        if let Some(neighbors) = adj.get(node) {
            for next in neighbors {
                match state.get(next).copied().unwrap_or(0) {
                    1 => {
                        if let Some(pos) = stack.iter().position(|n| n == next) {
                            let mut path: Vec<String> =
                                stack[pos..].iter().map(RoleNode::display).collect();
                            path.push(next.display());
                            cycles.push((next.clone(), path));
                        }
                    }
                    0 => dfs(next, adj, state, stack, cycles),
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node.clone(), 2);
    }

    let mut cycles = Vec::new();
    let starts: Vec<RoleNode> = adj.keys().cloned().collect();
    for start in &starts {
        if state.get(start).copied().unwrap_or(0) == 0 {
            dfs(start, &adj, &mut state, &mut stack, &mut cycles);
        }
    }

    for (node, path) in cycles {
        let sig = path.join(" -> ");
        if reported.insert(sig.clone()) {
            let span = match &node {
                RoleNode::Realm(r) => realm.roles.get(r).map(|x| x.span),
                RoleNode::Client(cid, r) => realm
                    .clients
                    .get(cid)
                    .and_then(|c| c.roles.get(r))
                    .map(|x| x.span),
            }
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

/// Check if a raw HCL block contains an exact identifier reference `var.<vname>`
/// (ensuring `var.foobar` does not match `var.foo`).
fn contains_var_ref(haystack: &str, vname: &str) -> bool {
    let needle = format!("var.{vname}");
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(&needle) {
        let idx = start + rel;
        let before_ok = idx == 0 || !is_ident_char(bytes[idx - 1]);
        let after_idx = idx + needle.len();
        let after_ok = after_idx >= bytes.len() || !is_ident_char(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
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
