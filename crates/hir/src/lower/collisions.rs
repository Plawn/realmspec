//! Compile-time OpenTofu resource address (`TfAddr`) collision detection (`E208`).
//!
//! Mirrors `realmspec_codegen_hcl::tf_ident` so colliding DSL names (e.g. `my-app` vs `my_app`,
//! or `group "a_b"` vs `group "a" { group "b" {} }`) are caught during HIR validation rather
//! than failing later during `tofu validate`.

use std::collections::BTreeMap;

use realmspec_source::{Diagnostic, DiagnosticBag, Span};

use crate::ids::RealmName;
use crate::lower::LowerCtx;
use crate::model::{HirIdpOrigin, Idp, Realm, SocialIdpKind};

/// Exact mirror of `realmspec_codegen_hcl::tf_ident`.
/// Lowercases ASCII alphanumerics, maps all other characters to `_`, joins parts with `__`,
/// and prefixes `_` when the resulting label starts with an ASCII digit.
pub(crate) fn tf_ident(parts: &[&str]) -> String {
    let mut raw = parts
        .iter()
        .map(|p| {
            p.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("__");
    if raw.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        raw.insert(0, '_');
    }
    raw
}

struct AddrRegistry<'a> {
    seen: BTreeMap<String, (&'static str, String, Span)>,
    diags: &'a mut DiagnosticBag,
}

impl<'a> AddrRegistry<'a> {
    fn new(diags: &'a mut DiagnosticBag) -> Self {
        Self {
            seen: BTreeMap::new(),
            diags,
        }
    }

    fn record(
        &mut self,
        tf_type: &str,
        addr: String,
        kind: &'static str,
        dsl_name: String,
        span: Span,
    ) {
        if let Some((first_kind, first_name, first_span)) = self.seen.get(&addr) {
            let mut diag = Diagnostic::error(
                "E208",
                format!(
                    "{kind} `{dsl_name}` collides with {first_kind} `{first_name}` on OpenTofu resource address `{tf_type}.{addr}`"
                ),
                span,
            )
            .with_help(
                "OpenTofu rejects duplicate resource addresses; rename one of the colliding declarations so their sanitized addresses (lowercase ASCII alphanumerics + `_`) are distinct",
            );
            if !first_span.is_dummy() && *first_span != span {
                diag = diag.with_label(
                    *first_span,
                    format!("first declared here, also mapping to `{tf_type}.{addr}`"),
                );
            }
            self.diags.push(diag);
        } else {
            self.seen.insert(addr, (kind, dsl_name, span));
        }
    }
}

fn idp_tf_type(idp: &Idp) -> &'static str {
    match &idp.origin {
        HirIdpOrigin::Social {
            kind: SocialIdpKind::GitHub,
            ..
        } => "keycloak_oidc_github_identity_provider",
        HirIdpOrigin::Social {
            kind: SocialIdpKind::Google,
            ..
        } => "keycloak_oidc_google_identity_provider",
        _ => "keycloak_oidc_identity_provider",
    }
}

impl LowerCtx {
    pub(super) fn check_tf_addr_collisions(&mut self) {
        // 1. Program-level realm address collisions (e.g. `realm "my-app"` vs `realm "my_app"`)
        let realms: Vec<(RealmName, Realm)> = self
            .program
            .realms
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (realm_name, realm) in &realms {
                reg.record(
                    "keycloak_realm",
                    tf_ident(&[realm_name.as_str()]),
                    "realm",
                    realm_name.as_str().to_string(),
                    realm.span,
                );
            }
        }

        // 2. Per-realm resource address collisions
        for (realm_name, realm) in &realms {
            self.check_realm_tf_addr_collisions(realm_name, realm);
        }
    }

    fn check_realm_tf_addr_collisions(&mut self, realm_name: &RealmName, realm: &Realm) {
        let r = realm_name.as_str();

        // Roles: realm roles + client roles share `keycloak_role`
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (role_name, role) in &realm.roles {
                reg.record(
                    "keycloak_role",
                    tf_ident(&[r, "role", role_name.as_str()]),
                    "role",
                    format!("{r}/{role_name}"),
                    role.span,
                );
            }
            for (cid, client) in &realm.clients {
                for (role_name, role) in &client.roles {
                    reg.record(
                        "keycloak_role",
                        tf_ident(&[r, "client", cid.as_str(), "role", role_name.as_str()]),
                        "client role",
                        format!("{r}/{cid}.{role_name}"),
                        role.span,
                    );
                }
            }
        }

        // OIDC clients
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (cid, client) in &realm.clients {
                reg.record(
                    "keycloak_openid_client",
                    tf_ident(&[r, "client", cid.as_str()]),
                    "client",
                    format!("{r}/{cid}"),
                    client.span,
                );
            }
        }

        // SAML clients
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (cid, sc) in &realm.saml_clients {
                reg.record(
                    "keycloak_saml_client",
                    tf_ident(&[r, "saml_client", cid.as_str()]),
                    "SAML client",
                    format!("{r}/{cid}"),
                    sc.span,
                );
            }
        }

        // Client scopes
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (sname, scope) in &realm.client_scopes {
                reg.record(
                    "keycloak_openid_client_scope",
                    tf_ident(&[r, "scope", sname.as_str()]),
                    "client_scope",
                    format!("{r}/{sname}"),
                    scope.span,
                );
            }
        }

        // Groups (catches `group "a_b"` vs `group "a" { group "b" {} }`, `a-b` vs `a_b`, etc.)
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (gpath, group) in &realm.groups {
                reg.record(
                    "keycloak_group",
                    tf_ident(&[r, "group", gpath.as_str()]),
                    "group",
                    format!("{r}/{gpath}"),
                    group.span,
                );
            }
        }

        // Authentication flows
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (alias, flow) in &realm.flows {
                reg.record(
                    "keycloak_authentication_flow",
                    tf_ident(&[r, "flow", alias.as_str()]),
                    "flow",
                    format!("{r}/{alias}"),
                    flow.span,
                );
            }
        }

        // OIDC / Social IdPs (also share `keycloak_custom_identity_provider_mapper` prefix)
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (alias, idp) in &realm.idps {
                reg.record(
                    idp_tf_type(idp),
                    tf_ident(&[r, "idp", alias.as_str()]),
                    "idp",
                    format!("{r}/{alias}"),
                    idp.span,
                );
            }
        }

        // SAML IdPs
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (alias, sidp) in &realm.saml_idps {
                reg.record(
                    "keycloak_saml_identity_provider",
                    tf_ident(&[r, "saml_idp", alias.as_str()]),
                    "SAML idp",
                    format!("{r}/{alias}"),
                    sidp.span,
                );
            }
        }

        // Required actions
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (alias, ra) in &realm.required_actions {
                reg.record(
                    "keycloak_required_action",
                    tf_ident(&[r, "req_action", alias.as_str()]),
                    "required_action",
                    format!("{r}/{alias}"),
                    ra.span,
                );
            }
        }

        // Organizations
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (name, org) in &realm.organizations {
                reg.record(
                    "keycloak_organization",
                    tf_ident(&[r, "org", name.as_str()]),
                    "organization",
                    format!("{r}/{name}"),
                    org.span,
                );
            }
        }

        // LDAP providers
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (name, ldap) in &realm.ldap_providers {
                reg.record(
                    "keycloak_ldap_user_federation",
                    tf_ident(&[r, "ldap", name.as_str()]),
                    "ldap provider",
                    format!("{r}/{name}"),
                    ldap.span,
                );
            }
        }

        // Users
        {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (username, user) in &realm.users {
                reg.record(
                    "keycloak_user",
                    tf_ident(&[r, "user", username.as_str()]),
                    "user",
                    format!("{r}/{username}"),
                    user.span,
                );
            }
        }

        // Localization locales (only non-empty locales emit resources)
        if let Some(loc) = &realm.localization {
            let mut reg = AddrRegistry::new(&mut self.diags);
            for (locale, msgs) in &loc.messages {
                if msgs.is_empty() {
                    continue;
                }
                reg.record(
                    "keycloak_realm_localization",
                    tf_ident(&[r, "locale", locale.as_str()]),
                    "locale",
                    format!("{r}/{locale}"),
                    realm.span,
                );
            }
        }

        // Client authorization namespaces (scopes, resources, role_policies, permissions)
        for (cid, client) in &realm.clients {
            let Some(authz) = &client.authorization else {
                continue;
            };
            let c_addr = tf_ident(&[r, "client", cid.as_str()]);

            let scope_spans: Vec<Span> = authz
                .scopes
                .iter()
                .map(|s| {
                    self.program
                        .symbols
                        .lookup(&format!("realm.{r}.client.{cid}.authz.scope.{s}"))
                        .map(|sym| sym.def_span)
                        .unwrap_or(client.span)
                })
                .collect();
            {
                let mut reg = AddrRegistry::new(&mut self.diags);
                for (scope, span) in authz.scopes.iter().zip(scope_spans) {
                    reg.record(
                        "keycloak_openid_client_authorization_scope",
                        tf_ident(&[&c_addr, "authz_scope", scope.as_str()]),
                        "authorization scope",
                        format!("{r}/{cid}/{scope}"),
                        span,
                    );
                }
            }

            let res_spans: Vec<Span> = authz
                .resources
                .iter()
                .map(|res| {
                    self.program
                        .symbols
                        .lookup(&format!(
                            "realm.{r}.client.{cid}.authz.resource.{}",
                            res.name
                        ))
                        .map(|sym| sym.def_span)
                        .unwrap_or(client.span)
                })
                .collect();
            {
                let mut reg = AddrRegistry::new(&mut self.diags);
                for (res, span) in authz.resources.iter().zip(res_spans) {
                    reg.record(
                        "keycloak_openid_client_authorization_resource",
                        tf_ident(&[&c_addr, "authz_res", res.name.as_str()]),
                        "authorization resource",
                        format!("{r}/{cid}/{}", res.name),
                        span,
                    );
                }
            }

            let pol_spans: Vec<Span> = authz
                .role_policies
                .iter()
                .map(|pol| {
                    self.program
                        .symbols
                        .lookup(&format!("realm.{r}.client.{cid}.authz.policy.{}", pol.name))
                        .map(|sym| sym.def_span)
                        .unwrap_or(client.span)
                })
                .collect();
            {
                let mut reg = AddrRegistry::new(&mut self.diags);
                for (pol, span) in authz.role_policies.iter().zip(pol_spans) {
                    reg.record(
                        "keycloak_openid_client_role_policy",
                        tf_ident(&[&c_addr, "authz_pol", pol.name.as_str()]),
                        "authorization role_policy",
                        format!("{r}/{cid}/{}", pol.name),
                        span,
                    );
                }
            }

            {
                let mut reg = AddrRegistry::new(&mut self.diags);
                for perm in &authz.permissions {
                    reg.record(
                        "keycloak_openid_client_authorization_permission",
                        tf_ident(&[&c_addr, "authz_perm", perm.name.as_str()]),
                        "authorization permission",
                        format!("{r}/{cid}/{}", perm.name),
                        perm.span,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use realmspec_source::FileId;
    use realmspec_syntax::parse_source;

    use crate::lower::lower;

    fn e208_messages(src: &str) -> Vec<String> {
        let parsed = parse_source(FileId(0), src);
        assert!(
            parsed.diagnostics.is_empty(),
            "unexpected parse errors: {:?}",
            parsed.diagnostics
        );
        let lowered = lower(&[parsed.ast]);
        lowered
            .diagnostics
            .items()
            .iter()
            .filter(|d| d.code == "E208")
            .map(|d| d.message.clone())
            .collect()
    }

    #[test]
    fn detects_realm_and_group_hierarchy_tf_addr_collisions() {
        let src = r#"
realm "my-app" {}
realm "my_app" {}

realm "core" {
  group "a_b" {}
  group "a" {
    group "b" {}
  }
}
"#;
        let msgs = e208_messages(src);
        assert_eq!(msgs.len(), 2, "expected 2 E208 diagnostics, got: {msgs:?}");
        assert!(
            msgs.iter().any(|m| m.contains("my-app")
                && m.contains("my_app")
                && m.contains("keycloak_realm.my_app")),
            "expected realm collision message, got: {msgs:?}"
        );
        assert!(
            msgs.iter().any(|m| m.contains("a/b")
                && m.contains("a_b")
                && m.contains("keycloak_group.core__group__a_b")),
            "expected group hierarchy collision message, got: {msgs:?}"
        );
    }

    #[test]
    fn detects_collisions_across_all_realm_resource_namespaces() {
        let src = r#"
var sec: secret

extern idp ext_a : oidc {
  issuer = "https://a.example.com"
}
extern idp ext_b : oidc {
  issuer = "https://b.example.com"
}
extern idp saml_a : saml {
  entity_id = "https://a.example.com/saml"
  sso_url   = "https://a.example.com/sso"
}
extern idp saml_b : saml {
  entity_id = "https://b.example.com/saml"
  sso_url   = "https://b.example.com/sso"
}

realm "ops" {
  roles {
    read-only "A"
    read_only "B"
  }

  client_scope "api-v1" {}
  client_scope "api_v1" {}

  client "web-app" : spa {
    redirect = ["https://app.example.com/*"]
    roles {
      can-edit "A"
      can_edit "B"
    }
  }
  client "web_app" : spa {
    redirect = ["https://app2.example.com/*"]
  }

  client "erp-sp" : saml {
    acs_url = "https://erp.example.com/acs"
  }
  client "erp_sp" : saml {
    acs_url = "https://erp2.example.com/acs"
  }

  flow "my-flow" { required auth.cookie }
  flow "my_flow" { required auth.cookie }

  idp from extern.idp.ext_a as "corp-idp" {
    client_id = "a"
    secret    = var.sec
  }
  idp from extern.idp.ext_b as "corp_idp" {
    client_id = "b"
    secret    = var.sec
  }

  idp from extern.idp.saml_a as "sso-sp" {}
  idp from extern.idp.saml_b as "sso_sp" {}

  required_action "VERIFY-EMAIL" { name = "A" }
  required_action "VERIFY_EMAIL" { name = "B" }

  organization "acme-inc" { domains = ["a.example.com"] }
  organization "acme_inc" { domains = ["b.example.com"] }

  ldap "corp-ad" {
    connection_url = "ldaps://a.example.com:636"
    users_dn       = "ou=users,dc=example,dc=com"
  }
  ldap "corp_ad" {
    connection_url = "ldaps://b.example.com:636"
    users_dn       = "ou=users,dc=example,dc=com"
  }

  user "alice-smith" {}
  user "alice_smith" {}

  client "authz-srv" : service {
    secret = var.sec
    authorization {
      scopes = [read-all, read_all]
      resource "doc-item" { uris = ["/a"] }
      resource "doc_item" { uris = ["/b"] }
      role_policy "ops-pol" { roles = [role.read-only] }
      role_policy "ops_pol" { roles = [role.read-only] }
      permission "doc-perm" {
        resources = [resource.doc-item]
        policies  = [policy.ops-pol]
      }
      permission "doc_perm" {
        resources = [resource.doc-item]
        policies  = [policy.ops-pol]
      }
    }
  }
}
"#;
        let msgs = e208_messages(src);
        let expected_addrs = [
            "keycloak_role.ops__role__read_only",
            "keycloak_role.ops__client__web_app__role__can_edit",
            "keycloak_openid_client_scope.ops__scope__api_v1",
            "keycloak_openid_client.ops__client__web_app",
            "keycloak_saml_client.ops__saml_client__erp_sp",
            "keycloak_authentication_flow.ops__flow__my_flow",
            "keycloak_oidc_identity_provider.ops__idp__corp_idp",
            "keycloak_saml_identity_provider.ops__saml_idp__sso_sp",
            "keycloak_required_action.ops__req_action__verify_email",
            "keycloak_organization.ops__org__acme_inc",
            "keycloak_ldap_user_federation.ops__ldap__corp_ad",
            "keycloak_user.ops__user__alice_smith",
            "keycloak_openid_client_authorization_scope.ops__client__authz_srv__authz_scope__read_all",
            "keycloak_openid_client_authorization_resource.ops__client__authz_srv__authz_res__doc_item",
            "keycloak_openid_client_role_policy.ops__client__authz_srv__authz_pol__ops_pol",
            "keycloak_openid_client_authorization_permission.ops__client__authz_srv__authz_perm__doc_perm",
        ];
        for addr in expected_addrs {
            assert!(
                msgs.iter().any(|m| m.contains(addr)),
                "missing E208 for `{addr}` in: {msgs:#?}"
            );
        }
        assert_eq!(
            msgs.len(),
            expected_addrs.len(),
            "unexpected extra E208s: {msgs:#?}"
        );
    }

    #[test]
    fn no_false_positives_for_distinct_addresses() {
        let src = r#"
realm "alpha" {
  roles {
    reader "Reader"
    writer "Writer"
  }
  group "eng" {
    group "platform" {}
  }
  group "ops" {}
}
realm "beta" {
  roles {
    reader "Reader in beta"
  }
}
"#;
        let msgs = e208_messages(src);
        assert!(
            msgs.is_empty(),
            "expected no E208 diagnostics, got: {msgs:?}"
        );
    }
}
