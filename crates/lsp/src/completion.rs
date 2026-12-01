use realmspec_hir::catalogue::{
    AUTHENTICATORS, BUILTIN_OIDC_SCOPES, CLIENT_ARCHETYPES, IDP_PROVIDER_KINDS, VAR_TYPES,
};
use realmspec_hir::{SymbolKind, specs_for_block};
use serde_json::{Value, json};

use crate::server::LspServer;
use crate::util::*;

impl LspServer {
    pub(crate) fn handle_completion(&self, params: &Value) -> Value {
        let Some((fid, offset)) = self.resolve_position(params) else {
            return json!([]);
        };
        let Some(snap) = self.snapshot.as_ref() else {
            return json!([]);
        };
        let Some(file) = snap.db.get(fid) else {
            return json!([]);
        };

        let prefix = extract_prefix_before_cursor(&file.text, offset);
        let mut items: Vec<Value> = Vec::new();

        if prefix.ends_with("auth.") || prefix.ends_with("cond.") {
            let ns = if prefix.ends_with("auth.") {
                "auth."
            } else {
                "cond."
            };
            for spec in AUTHENTICATORS {
                if let Some(short) = spec.dsl_path.strip_prefix(ns) {
                    items.push(json!({
                        "label": short,
                        "kind": 3, // Function
                        "detail": format!("Keycloak `{}`", spec.keycloak_id),
                        "documentation": spec.doc
                    }));
                }
            }
            return Value::Array(items);
        }

        if prefix.ends_with("var.") {
            for v in snap.program.variables.values() {
                items.push(json!({
                    "label": v.name.as_str(),
                    "kind": 6, // Variable
                    "detail": v.var_type,
                    "documentation": v.description.clone().unwrap_or_default()
                }));
            }
            return Value::Array(items);
        }

        if prefix.ends_with("realm.") {
            for r in snap.program.realms.values() {
                items.push(json!({
                    "label": r.name.as_str(),
                    "kind": 9, // Module
                    "detail": r.display_name.clone().unwrap_or_else(|| "realm".into())
                }));
            }
            return Value::Array(items);
        }

        if prefix.ends_with("role.") {
            for r in snap.program.realms.values() {
                for role in r.roles.values() {
                    items.push(json!({
                        "label": role.name.as_str(),
                        "kind": 13, // EnumMember
                        "detail": format!("realm `{}` role", r.name),
                        "documentation": role.description.clone().unwrap_or_default()
                    }));
                }
            }
            return Value::Array(items);
        }

        if prefix.ends_with("client.") {
            for r in snap.program.realms.values() {
                for c in r.clients.values() {
                    items.push(json!({
                        "label": c.id.as_str(),
                        "kind": 7, // Class
                        "detail": format!("{} client in `{}`", if c.public { "public" } else { "confidential" }, r.name),
                        "documentation": c.name.clone().unwrap_or_default()
                    }));
                }
            }
            return Value::Array(items);
        }

        if prefix.ends_with("group.") {
            for r in snap.program.realms.values() {
                for g in r.groups.values() {
                    items.push(json!({
                        "label": g.path.replace('/', "."),
                        "kind": 22, // Struct
                        "detail": format!("group `/{}` in `{}`", g.path, r.name)
                    }));
                }
            }
            return Value::Array(items);
        }

        if prefix.ends_with("flow.") {
            for r in snap.program.realms.values() {
                for f in r.flows.values() {
                    items.push(json!({
                        "label": f.alias.as_str(),
                        "kind": 3, // Function
                        "detail": format!("flow in `{}`", r.name),
                        "documentation": f.description.clone().unwrap_or_default()
                    }));
                }
            }
            return Value::Array(items);
        }

        if prefix.trim_end().ends_with(':') {
            if prefix.trim_start().starts_with("idp ") {
                for (kind, doc) in IDP_PROVIDER_KINDS {
                    items.push(json!({
                        "label": kind,
                        "kind": 25, // TypeParameter
                        "detail": "Identity Provider kind",
                        "documentation": doc
                    }));
                }
                return Value::Array(items);
            }
            for (arch, doc) in CLIENT_ARCHETYPES {
                items.push(json!({
                    "label": arch,
                    "kind": 25, // TypeParameter
                    "detail": "client archetype",
                    "documentation": doc
                }));
            }
            for sym in &snap.program.symbols.symbols {
                if matches!(
                    sym.kind,
                    SymbolKind::RealmTemplate | SymbolKind::ClientMixin
                ) {
                    let short = sym
                        .qualified_name
                        .rsplit('.')
                        .next()
                        .unwrap_or(&sym.qualified_name);
                    items.push(json!({
                        "label": short,
                        "kind": 8, // Interface
                        "detail": format!("{:?}", sym.kind)
                    }));
                }
            }
            return Value::Array(items);
        }

        // Inside `var "..." { type = <cursor> }` -> offer OpenTofu variable types
        if enclosing_block_kind(&file.text, offset).as_deref() == Some("var")
            && prefix.trim_start().starts_with("type")
            && prefix.contains('=')
        {
            for (ty, doc) in VAR_TYPES {
                let insert = match *ty {
                    "map" | "list" | "set" => format!("{ty}(string)"),
                    "object" => "object({ key = string })".to_string(),
                    "tuple" => "tuple([string, number])".to_string(),
                    _ => (*ty).to_string(),
                };
                items.push(json!({
                    "label": insert,
                    "kind": 25, // TypeParameter
                    "detail": "OpenTofu variable type",
                    "documentation": doc
                }));
            }
            return Value::Array(items);
        }

        // Inside a quoted string -> offer built-in & custom client scopes
        if is_inside_string(&file.text, offset) {
            for (scope, doc) in BUILTIN_OIDC_SCOPES {
                items.push(json!({
                    "label": scope,
                    "kind": 21, // Constant
                    "detail": "built-in OIDC scope",
                    "documentation": doc
                }));
            }
            for r in snap.program.realms.values() {
                for scope_name in r.client_scopes.keys() {
                    items.push(json!({
                        "label": scope_name.as_str(),
                        "kind": 21,
                        "detail": format!("custom client_scope in `{}`", r.name)
                    }));
                }
            }
            return Value::Array(items);
        }

        // Block-context-aware completions:
        // 1. Typed attributes from single-source-of-truth `realmspec_hir::attrs`
        let block = enclosing_block_kind(&file.text, offset);
        if let Some(specs) = block.as_deref().and_then(specs_for_block) {
            for spec in specs {
                let mut item = json!({
                    "label": spec.canonical,
                    "kind": 10, // Property
                    "documentation": spec.doc
                });
                if !spec.aliases.is_empty() {
                    item["detail"] = json!(format!("aliases: {}", spec.aliases.join(", ")));
                }
                items.push(item);
            }
        }

        // 2. Child block / statement keywords valid in this enclosing context
        let sub_blocks: &[(&str, &str)] = match block.as_deref() {
            Some("client") | Some("mixin") => &[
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
            Some("client_scope") => &[
                ("map", "Declare a protocol mapper attached to this scope"),
                ("hcl", "Verbatim balanced-brace HCL escape hatch"),
            ],
            Some("idp") => &[
                (
                    "map",
                    "Map IdP claim to a group or role (`map claim \"...\" == ... -> group.x`)",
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
                "Gate a client behind a role & group (`gate client.<id> [\"role\"]`)",
            )],
            Some("flow") | Some("subflow") => &[
                ("required", "Step must succeed (`REQUIRED`)"),
                ("alternative", "Alternative branch (`ALTERNATIVE`)"),
                ("conditional", "Conditional subflow (`CONDITIONAL`)"),
                ("disabled", "Disabled step (`DISABLED`)"),
                ("subflow", "Nested authentication subflow"),
            ],
            Some("realm") | Some("template") => &[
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
                ("var", "Declare an OpenTofu input variable"),
                ("template", "Declare a reusable `template realm <name>`"),
                ("mixin", "Declare a reusable `mixin client <name>`"),
                ("flow", "Declare a reusable `flow template <name>(...)`"),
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
        };

        for (kw, doc) in sub_blocks {
            items.push(json!({
                "label": kw,
                "kind": 14, // Keyword
                "documentation": doc
            }));
        }

        Value::Array(items)
    }
}
