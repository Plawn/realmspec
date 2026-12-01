use realmspec_hir::catalogue::{
    AUTHENTICATORS, BUILTIN_OIDC_SCOPES, CLIENT_ARCHETYPES, IDP_PROVIDER_KINDS,
    STANDARD_OIDC_CLAIMS, VAR_TYPES,
};
use realmspec_hir::{Realm, SymbolKind, specs_for_block};

use crate::context::{
    enclosing_context, enclosing_list_assign_attr, extract_prefix_before_cursor, is_in_comment,
    is_inside_string,
};
use crate::protocol::{CompletionItem, CompletionItemKind, TextDocumentPositionParams};
use crate::server::LspServer;

impl LspServer {
    pub(crate) fn handle_completion(
        &self,
        params: &TextDocumentPositionParams,
    ) -> Vec<CompletionItem> {
        let Some((fid, offset)) = self.resolve_position(&params.text_document.uri, params.position)
        else {
            return Vec::new();
        };
        let Some(snap) = self.snapshot.as_ref() else {
            return Vec::new();
        };
        let Some(file) = snap.db.get(fid) else {
            return Vec::new();
        };

        // Never trigger completion inside line comments
        if is_in_comment(&file.text, offset) {
            return Vec::new();
        }

        let prefix = extract_prefix_before_cursor(&file.text, offset);
        let (block, enclosing_realm) = enclosing_context(&file.text, offset);
        let mut items: Vec<CompletionItem> = Vec::new();

        if prefix.ends_with("auth.") || prefix.ends_with("cond.") {
            let ns = if prefix.ends_with("auth.") {
                "auth."
            } else {
                "cond."
            };
            for spec in AUTHENTICATORS {
                if let Some(short) = spec.dsl_path.strip_prefix(ns) {
                    items.push(CompletionItem {
                        label: short.to_string(),
                        kind: CompletionItemKind::Function,
                        detail: Some(format!("Keycloak `{}`", spec.keycloak_id)),
                        documentation: Some(spec.doc.to_string()),
                    });
                }
            }
            return items;
        }

        if prefix.ends_with("var.") {
            for v in snap.program.variables.values() {
                items.push(CompletionItem {
                    label: v.name.as_str().to_string(),
                    kind: CompletionItemKind::Variable,
                    detail: Some(v.var_type.display_dsl()),
                    documentation: v.description.clone(),
                });
            }
            return items;
        }

        // `var.<map_var>.<cursor>` -> suggest known map keys and confidential client IDs
        if let Some(after_var) = prefix.rsplit("var.").next()
            && after_var.ends_with('.')
            && after_var.matches('.').count() == 1
        {
            let vname = after_var.trim_end_matches('.');
            if let Some(v) = snap.program.variables.get(vname)
                && v.var_type.is_map()
            {
                let mut seen = std::collections::BTreeSet::new();
                for k in &v.required_keys {
                    seen.insert(k.clone());
                    items.push(CompletionItem {
                        label: k.clone(),
                        kind: CompletionItemKind::Property,
                        detail: Some(format!("key of `var.{vname}`")),
                        documentation: None,
                    });
                }
                for r in snap.program.realms.values() {
                    for c in r.clients.values() {
                        if !c.public && seen.insert(c.id.to_string()) {
                            items.push(CompletionItem {
                                label: c.id.to_string(),
                                kind: CompletionItemKind::Property,
                                detail: Some(format!("client ID in realm `{}`", r.name)),
                                documentation: c.name.clone(),
                            });
                        }
                    }
                }
                return items;
            }
        }

        if prefix.ends_with("realm.") {
            for r in snap.program.realms.values() {
                items.push(CompletionItem {
                    label: r.name.as_str().to_string(),
                    kind: CompletionItemKind::Module,
                    detail: Some(r.display_name.clone().unwrap_or_else(|| "realm".into())),
                    documentation: None,
                });
            }
            return items;
        }

        // Cross-realm paths: `realm.<name>.`, `realm.<name>.client.`, `realm.<name>.group.`
        if let Some(after_realm) = prefix.rsplit("realm.").next() {
            let parts: Vec<&str> = after_realm.split('.').collect();
            if parts.len() == 2 && parts[1].is_empty() {
                if snap.program.realms.contains_key(parts[0]) {
                    items.push(CompletionItem {
                        label: "client".to_string(),
                        kind: CompletionItemKind::Keyword,
                        detail: Some(format!("clients in realm `{}`", parts[0])),
                        documentation: None,
                    });
                    items.push(CompletionItem {
                        label: "group".to_string(),
                        kind: CompletionItemKind::Keyword,
                        detail: Some(format!("groups in realm `{}`", parts[0])),
                        documentation: None,
                    });
                    return items;
                }
            } else if parts.len() == 3 && parts[2].is_empty() {
                if let Some(r) = snap.program.realms.get(parts[0]) {
                    match parts[1] {
                        "client" => {
                            for c in r.clients.values() {
                                items.push(CompletionItem {
                                    label: c.id.as_str().to_string(),
                                    kind: CompletionItemKind::Class,
                                    detail: Some(format!(
                                        "{} client in `{}`",
                                        if c.is_broker {
                                            "broker"
                                        } else if c.public {
                                            "public"
                                        } else {
                                            "confidential"
                                        },
                                        r.name
                                    )),
                                    documentation: c.name.clone(),
                                });
                            }
                            return items;
                        }
                        "group" => {
                            for g in r.groups.values() {
                                items.push(CompletionItem {
                                    label: g.path.replace('/', "."),
                                    kind: CompletionItemKind::Struct,
                                    detail: Some(format!("group `/{}` in `{}`", g.path, r.name)),
                                    documentation: None,
                                });
                            }
                            return items;
                        }
                        _ => {}
                    }
                }
            }
        }

        // Scope realm-local symbol completions (`role.`, `client.`, `group.`, `flow.`) to the
        // enclosing realm when inside one, falling back to all realms otherwise.
        let target_realms: Vec<&Realm> = match enclosing_realm
            .as_deref()
            .and_then(|name| snap.program.realms.get(name))
        {
            Some(r) => vec![r],
            None => snap.program.realms.values().collect(),
        };

        if prefix.ends_with("role.") {
            for r in target_realms {
                for role in r.roles.values() {
                    items.push(CompletionItem {
                        label: role.name.as_str().to_string(),
                        kind: CompletionItemKind::EnumMember,
                        detail: Some(format!("realm `{}` role", r.name)),
                        documentation: role.description.clone(),
                    });
                }
            }
            return items;
        }

        if prefix.ends_with("client.") {
            for r in target_realms {
                for c in r.clients.values() {
                    items.push(CompletionItem {
                        label: c.id.as_str().to_string(),
                        kind: CompletionItemKind::Class,
                        detail: Some(format!(
                            "{} client in `{}`",
                            if c.public { "public" } else { "confidential" },
                            r.name
                        )),
                        documentation: c.name.clone(),
                    });
                }
            }
            return items;
        }

        if prefix.ends_with("group.") {
            for r in target_realms {
                for g in r.groups.values() {
                    items.push(CompletionItem {
                        label: g.path.replace('/', "."),
                        kind: CompletionItemKind::Struct,
                        detail: Some(format!("group `/{}` in `{}`", g.path, r.name)),
                        documentation: None,
                    });
                }
            }
            return items;
        }

        if prefix.ends_with("flow.") {
            for r in target_realms {
                for f in r.flows.values() {
                    items.push(CompletionItem {
                        label: f.alias.as_str().to_string(),
                        kind: CompletionItemKind::Function,
                        detail: Some(format!("flow in `{}`", r.name)),
                        documentation: f.description.clone(),
                    });
                }
            }
            return items;
        }

        if prefix.trim_end().ends_with(':') {
            // `var <name>: <cursor>` -> strongly-typed variable types
            if prefix.trim_start().starts_with("var ") {
                for (ty, doc) in VAR_TYPES {
                    let insert = match *ty {
                        "map" => "map(secret)".to_string(),
                        "list" | "set" => format!("{ty}(string)"),
                        "object" => "object({ key = string })".to_string(),
                        "tuple" => "tuple([string, number])".to_string(),
                        _ => (*ty).to_string(),
                    };
                    items.push(CompletionItem {
                        label: insert,
                        kind: CompletionItemKind::TypeParameter,
                        detail: Some("RealmSpec variable type".to_string()),
                        documentation: Some((*doc).to_string()),
                    });
                }
                return items;
            }
            if prefix.trim_start().starts_with("idp ") {
                for (kind, doc) in IDP_PROVIDER_KINDS {
                    items.push(CompletionItem {
                        label: (*kind).to_string(),
                        kind: CompletionItemKind::TypeParameter,
                        detail: Some("Identity Provider kind".to_string()),
                        documentation: Some((*doc).to_string()),
                    });
                }
                return items;
            }
            for (arch, doc) in CLIENT_ARCHETYPES {
                items.push(CompletionItem {
                    label: (*arch).to_string(),
                    kind: CompletionItemKind::TypeParameter,
                    detail: Some("client archetype".to_string()),
                    documentation: Some((*doc).to_string()),
                });
            }
            for sym in &snap.program.symbols.symbols {
                if matches!(
                    sym.kind,
                    SymbolKind::RealmTemplate | SymbolKind::ClientTemplate
                ) {
                    let short = sym
                        .qualified_name
                        .rsplit('.')
                        .next()
                        .unwrap_or(&sym.qualified_name);
                    items.push(CompletionItem {
                        label: short.to_string(),
                        kind: CompletionItemKind::Interface,
                        detail: Some(format!("{:?}", sym.kind)),
                        documentation: None,
                    });
                }
            }
            return items;
        }

        // Inside a quoted string -> no symbol completion
        if is_inside_string(&file.text, offset) {
            return items;
        }

        // After `claim ` -> offer standard OIDC claims and declared `extern claim` symbols
        if prefix.trim_end().ends_with("claim") || prefix.ends_with("claim ") {
            for (claim, doc) in STANDARD_OIDC_CLAIMS {
                items.push(CompletionItem {
                    label: (*claim).to_string(),
                    kind: CompletionItemKind::Constant,
                    detail: Some("standard OIDC claim".to_string()),
                    documentation: Some((*doc).to_string()),
                });
            }
            for ext in snap.program.extern_claims.values() {
                items.push(CompletionItem {
                    label: ext.name.clone(),
                    kind: CompletionItemKind::Constant,
                    detail: Some(format!("extern claim (\"{}\")", ext.wire_name)),
                    documentation: ext.doc.clone(),
                });
            }
            for r in &target_realms {
                for ext in r.extern_claims.values() {
                    items.push(CompletionItem {
                        label: ext.name.clone(),
                        kind: CompletionItemKind::Constant,
                        detail: Some(format!(
                            "extern claim in `{}` (\"{}\")",
                            r.name, ext.wire_name
                        )),
                        documentation: ext.doc.clone(),
                    });
                }
            }
            return items;
        }

        // Inside `default_scopes = [ ... ]` / `optional_scopes = [ ... ]` -> offer bare scope symbols
        if matches!(
            enclosing_list_assign_attr(&file.text, offset).as_deref(),
            Some("default_scopes" | "optional_scopes" | "scopes.default" | "scopes.optional")
        ) {
            for (scope, doc) in BUILTIN_OIDC_SCOPES {
                items.push(CompletionItem {
                    label: (*scope).to_string(),
                    kind: CompletionItemKind::Constant,
                    detail: Some("built-in OIDC scope".to_string()),
                    documentation: Some((*doc).to_string()),
                });
            }
            for ext in snap.program.extern_scopes.values() {
                items.push(CompletionItem {
                    label: ext.name.clone(),
                    kind: CompletionItemKind::Constant,
                    detail: Some(format!("extern scope (\"{}\")", ext.wire_name)),
                    documentation: ext.doc.clone(),
                });
            }
            for r in &target_realms {
                for scope_name in r.client_scopes.keys() {
                    items.push(CompletionItem {
                        label: scope_name.as_str().to_string(),
                        kind: CompletionItemKind::Constant,
                        detail: Some(format!("custom client_scope in `{}`", r.name)),
                        documentation: None,
                    });
                }
                for ext in r.extern_scopes.values() {
                    items.push(CompletionItem {
                        label: ext.name.clone(),
                        kind: CompletionItemKind::Constant,
                        detail: Some(format!(
                            "extern scope in `{}` (\"{}\")",
                            r.name, ext.wire_name
                        )),
                        documentation: ext.doc.clone(),
                    });
                }
            }
            return items;
        }

        // Block-context-aware completions:
        // 1. Typed attributes from single-source-of-truth `realmspec_hir::attrs`
        if let Some(specs) = block.as_deref().and_then(specs_for_block) {
            for spec in specs {
                items.push(CompletionItem {
                    label: spec.canonical.to_string(),
                    kind: CompletionItemKind::Property,
                    detail: if spec.aliases.is_empty() {
                        None
                    } else {
                        Some(format!("aliases: {}", spec.aliases.join(", ")))
                    },
                    documentation: Some(spec.doc.to_string()),
                });
            }
        }

        // 2. Child block / statement keywords valid in this enclosing context
        for &(kw, doc) in child_keywords_for_block(block.as_deref()) {
            items.push(CompletionItem {
                label: kw.to_string(),
                kind: CompletionItemKind::Keyword,
                detail: None,
                documentation: Some(doc.to_string()),
            });
        }

        items
    }
}

fn child_keywords_for_block(block: Option<&str>) -> &'static [(&'static str, &'static str)] {
    match block {
        Some("client" | "template_client") => &[
            ("roles", "Declare client-scoped roles"),
            (
                "map",
                "Declare a protocol mapper (`realm_roles`, `client_roles`, `groups`, `user_attribute`, `user_property`, `hardcoded`)",
            ),
            (
                "authorization",
                "Configure Authorization Services / UMA policies & permissions",
            ),
            ("hcl", "Verbatim balanced-brace HCL escape hatch"),
        ],
        Some("saml_client" | "saml_idp") => &[("hcl", "Verbatim balanced-brace HCL escape hatch")],
        Some("client_scope") => &[
            ("map", "Declare a protocol mapper attached to this scope"),
            ("hcl", "Verbatim balanced-brace HCL escape hatch"),
        ],
        Some("idp") => &[
            (
                "map",
                "Map IdP claim or source realm group (`map realm.core.group.x -> group.y` or `map claim roles == ... -> role.x`)",
            ),
            ("hcl", "Verbatim balanced-brace HCL escape hatch"),
        ],
        Some("user_profile") => &[("attribute", "Declare a Keycloak User Profile attribute")],
        Some("localization") => &[(
            "locale",
            "Declare custom message bundle overrides for a locale",
        )],
        Some("ldap") => &[
            (
                "map_attr",
                "Map an LDAP attribute to a Keycloak user attribute",
            ),
            ("sync_groups", "Configure LDAP group synchronization"),
        ],
        Some("authorization") => &[
            ("resource", "Declare a protected authorization resource"),
            ("role_policy", "Declare a role-based authorization policy"),
            (
                "permission",
                "Declare an authorization permission binding resources/scopes to policies",
            ),
        ],
        Some("access_gate") => &[(
            "gate",
            "Gate a client behind a role & group (`gate client.<id> as \"app\"`)",
        )],
        Some("flow" | "subflow") => &[
            ("required", "Step must succeed (`REQUIRED`)"),
            ("alternative", "Alternative branch (`ALTERNATIVE`)"),
            ("conditional", "Conditional subflow (`CONDITIONAL`)"),
            ("disabled", "Disabled step (`DISABLED`)"),
            ("subflow", "Nested authentication subflow"),
        ],
        Some("realm" | "template_realm" | "template") => &[
            (
                "tokens",
                "Token and SSO session lifespans (`5m`, `14d`, `60d`)",
            ),
            (
                "themes",
                "Configure login, account, and email themes separately",
            ),
            (
                "roles",
                "Declare realm roles (supports `{ composite = [...] }`)",
            ),
            ("group", "Declare a group tree with role bindings"),
            ("client", "Declare an OIDC or SAML client"),
            ("client_scope", "Declare a reusable OIDC client scope"),
            (
                "extern",
                "Declare an external OIDC scope or JWT claim (`extern scope ...` / `extern claim ...`)",
            ),
            ("flow", "Declare an authentication flow"),
            ("flow_bindings", "Bind default realm authentication flows"),
            ("required_action", "Configure a realm required action"),
            ("access_gate", "Declare per-app access gating"),
            ("idp", "Declare an Identity Provider"),
            ("smtp", "Configure realm SMTP server"),
            ("password_policy", "Structured password policy"),
            ("otp_policy", "TOTP/HOTP policy"),
            ("brute_force", "Brute-force detection policy"),
            ("webauthn", "WebAuthn 2FA policy"),
            ("webauthn_passwordless", "WebAuthn passwordless policy"),
            ("events", "Login & admin events"),
            ("user_profile", "Declarative Keycloak User Profile schema"),
            (
                "localization",
                "Realm internationalization & custom message bundles",
            ),
            ("organization", "Keycloak 26+ Organization"),
            ("ldap", "LDAP user federation provider"),
            ("user", "Optional declarative user (e.g. seed/service user)"),
            ("moved", "Emit an OpenTofu `moved {}` block"),
            ("import", "Emit an OpenTofu `import {}` block"),
            ("hcl", "Verbatim HCL inside `keycloak_realm`"),
            (
                "hcl_resource",
                "Verbatim sibling HCL resource in `<realm>.gen.tf`",
            ),
        ],
        None => &[
            ("provider", "Configure `provider keycloak`"),
            (
                "var",
                "Declare a typed input variable (`var name: type [= default]`)",
            ),
            (
                "extern",
                "Declare an external OIDC scope or JWT claim (`extern scope` / `extern claim`)",
            ),
            (
                "template",
                "Declare a reusable template (`template realm`, `template client`, `template flow`)",
            ),
            ("realm", "Declare a Keycloak realm"),
            (
                "moved",
                "Emit an OpenTofu `moved {}` block into `migrations.gen.tf`",
            ),
            (
                "import",
                "Emit an OpenTofu `import {}` block into `migrations.gen.tf`",
            ),
            (
                "hcl",
                "Verbatim HCL block (`hcl { ... }` or `hcl in realm.<x> { ... }`)",
            ),
        ],
        _ => &[],
    }
}
