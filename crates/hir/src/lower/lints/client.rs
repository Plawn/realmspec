use std::collections::BTreeSet;

use realmspec_source::{Diagnostic, DiagnosticFix};

use crate::catalogue::is_builtin_scope;
use crate::ids::{ClientId, RealmName};
use crate::lower::LowerCtx;
use crate::model::{Client, HclExpr, Realm};

impl LowerCtx {
    pub(super) fn check_client_lints(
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
            self.warn_hardcoded_secret(
                secret,
                &format!("`secret` literal on client `{realm_name}/{client_id}`"),
                client.span,
                "use `var.client_secrets.<id>`, `client_secrets = var.client_secrets` on the realm, or a `var <name>: secret` instead",
            );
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
            self.warn_help(
                "W310",
                format!(
                    "confidential client `{realm_name}/{client_id}` does not specify a `secret` — Keycloak will auto-generate a secret only stored in OpenTofu state"
                ),
                client.span,
                "set `client_secrets = var.client_secrets` on the realm, set `secret = var.client_secrets.<id>`, or suppress with `// realmspec:allow(W310)` if Keycloak-generated secrets are intentional",
            );
        }

        // W302: dangerous global wildcards in redirect or web_origins
        if client.standard_flow || client.implicit_flow {
            for uri in &client.redirect_uris {
                if is_dangerous_wildcard(uri) {
                    self.warn_help(
                        "W302",
                        format!(
                            "client `{realm_name}/{client_id}` uses dangerous wildcard `{uri}` in `redirect` — allows open redirects and OAuth2 token theft"
                        ),
                        client.span,
                        "restrict `redirect` to explicit hostnames (e.g. `https://app.example.com/*`)",
                    );
                }
            }
            for origin in &client.web_origins {
                if is_dangerous_wildcard(origin) {
                    self.warn_help(
                        "W302",
                        format!(
                            "client `{realm_name}/{client_id}` uses dangerous wildcard `{origin}` in `origins` — allows arbitrary cross-origin token requests"
                        ),
                        client.span,
                        "omit `origins` to auto-derive concrete origins from `redirect`, or list explicit origins",
                    );
                }
            }
        }

        // W304: public client with PKCE disabled
        if client.public && client.standard_flow && client.pkce.is_none() {
            self.warn_help(
                "W304",
                format!(
                    "public client `{realm_name}/{client_id}` has PKCE disabled (`pkce = none`) — vulnerable to authorization code interception (OAuth 2.1 requires PKCE)"
                ),
                client.span,
                "set `pkce = S256` (the default for `: spa`), or suppress with `// realmspec:allow(W304)`",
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
            self.warn_help(
                "W305",
                format!(
                    "client `{realm_name}/{client_id}` enables legacy OAuth2 grant ({}) — deprecated by OAuth 2.1",
                    flows.join(" and ")
                ),
                client.span,
                "prefer Authorization Code + PKCE (`standard_flow = true`), or suppress with `// realmspec:allow(W305)` for legacy clients",
            );
        }

        // W306: standard_flow enabled with no redirect URIs
        if client.standard_flow && client.redirect_uris.is_empty() && !client.span.is_dummy() {
            self.warn_help(
                "W306",
                format!(
                    "client `{realm_name}/{client_id}` enables `standard_flow = true` but has an empty `redirect` list — Keycloak will reject all browser logins"
                ),
                client.span,
                "add at least one `redirect = [\"https://...\"]` URI, or switch to `: service` if no browser flow is needed",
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
            if let Some(target_cid) = &aud.included_client_audience
                && !realm.clients.contains_key(target_cid)
            {
                self.err_help(
                    "E205",
                    format!(
                        "audience mapper `{}` on `{realm_name}/{client_id}` references unknown client `{target_cid}`",
                        aud.name
                    ),
                    client.span,
                    format!(
                        "declare `client \"{target_cid}\" : ...` in realm `{realm_name}` or use a literal string audience"
                    ),
                );
            }
        }
    }
}

pub(super) fn is_hardcoded_secret(expr: &HclExpr) -> bool {
    matches!(expr, HclExpr::String(s) if !s.is_empty() && !s.contains("${"))
}

pub(super) fn is_dangerous_wildcard(uri: &str) -> bool {
    let u = uri.trim();
    matches!(
        u,
        "*" | "/*" | "http://*" | "https://*" | "http://*/*" | "https://*/*"
    )
}
