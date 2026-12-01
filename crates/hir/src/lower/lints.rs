use std::collections::BTreeSet;

use realmspec_source::Diagnostic;

use crate::catalogue::is_builtin_scope;
use crate::lower::LowerCtx;

impl LowerCtx {
    pub(super) fn validate_program(&mut self) {
        for (realm_name, realm) in &self.program.realms {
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

            for (client_id, client) in &realm.clients {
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
        }
    }
}
