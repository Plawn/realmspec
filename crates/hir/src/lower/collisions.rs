//! Compile-time OpenTofu resource address (`TfAddr`) collision detection (`E208`).
//!
//! Uses [`crate::ids::tf_ident`] (shared with `realmspec-codegen-hcl`) so colliding DSL names
//! (e.g. `my-app` vs `my_app`, or `group "a_b"` vs `group "a" { group "b" {} }`) are caught
//! during HIR validation rather than failing later during `tofu validate`.

use std::collections::BTreeMap;

use realmspec_source::{Diagnostic, DiagnosticBag, Span};

use crate::ids::{RealmName, TfAddr, tf_ident};
use crate::lower::LowerCtx;
use crate::model::{HirIdpOrigin, Idp, Realm, SocialIdpKind, SymbolTable};

struct AddrRegistry<'a> {
    seen: BTreeMap<TfAddr, (&'static str, String, Span)>,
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
        addr: TfAddr,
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

fn check_unique<'a, I>(diags: &mut DiagnosticBag, entries: I)
where
    I: IntoIterator<Item = (&'a str, TfAddr, &'static str, String, Span)>,
{
    let mut reg = AddrRegistry::new(diags);
    for (tf_type, addr, kind, dsl_name, span) in entries {
        reg.record(tf_type, addr, kind, dsl_name, span);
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
        let diags = &mut self.diags;
        let symbols = &self.program.symbols;

        check_unique(
            diags,
            self.program.realms.iter().map(|(rn, realm)| {
                (
                    "keycloak_realm",
                    tf_ident(&[rn]),
                    "realm",
                    rn.to_string(),
                    realm.span,
                )
            }),
        );

        for (realm_name, realm) in &self.program.realms {
            check_realm_collisions(realm_name, realm, symbols, diags);
        }
    }
}

fn check_realm_collisions(
    realm_name: &RealmName,
    realm: &Realm,
    symbols: &SymbolTable,
    diags: &mut DiagnosticBag,
) {
    let r = realm_name.as_str();

    // Realm roles + client roles share `keycloak_role`
    {
        let mut reg = AddrRegistry::new(diags);
        for (rn, role) in &realm.roles {
            reg.record(
                "keycloak_role",
                tf_ident(&[r, "role", rn]),
                "role",
                format!("{r}/{rn}"),
                role.span,
            );
        }
        for (cid, client) in &realm.clients {
            for (rn, role) in &client.roles {
                reg.record(
                    "keycloak_role",
                    tf_ident(&[r, "client", cid, "role", rn]),
                    "client role",
                    format!("{r}/{cid}.{rn}"),
                    role.span,
                );
            }
        }
    }

    macro_rules! check_map {
        ($map:expr, $tf_type:expr, $seg:expr, $kind:expr, $span:expr) => {
            check_unique(
                diags,
                ($map).iter().map(|(k, v)| {
                    let s: Span = ($span)(v);
                    (
                        $tf_type,
                        tf_ident(&[r, $seg, k.as_ref()]),
                        $kind,
                        format!("{r}/{k}"),
                        s,
                    )
                }),
            );
        };
    }

    check_map!(
        realm.clients,
        "keycloak_openid_client",
        "client",
        "client",
        |c: &crate::model::Client| c.span
    );
    check_map!(
        realm.saml_clients,
        "keycloak_saml_client",
        "saml_client",
        "SAML client",
        |c: &crate::model::SamlClient| c.span
    );
    check_map!(
        realm.client_scopes,
        "keycloak_openid_client_scope",
        "scope",
        "client_scope",
        |s: &crate::model::ClientScope| s.span
    );
    check_map!(
        realm.groups,
        "keycloak_group",
        "group",
        "group",
        |g: &crate::model::Group| g.span
    );
    check_map!(
        realm.flows,
        "keycloak_authentication_flow",
        "flow",
        "flow",
        |f: &crate::model::Flow| f.span
    );
    check_map!(
        realm.saml_idps,
        "keycloak_saml_identity_provider",
        "saml_idp",
        "SAML idp",
        |i: &crate::model::SamlIdp| i.span
    );
    check_map!(
        realm.required_actions,
        "keycloak_required_action",
        "req_action",
        "required_action",
        |ra: &crate::model::RequiredAction| ra.span
    );
    check_map!(
        realm.organizations,
        "keycloak_organization",
        "org",
        "organization",
        |o: &crate::model::Organization| o.span
    );
    check_map!(
        realm.ldap_providers,
        "keycloak_ldap_user_federation",
        "ldap",
        "ldap provider",
        |l: &crate::model::LdapProvider| l.span
    );
    check_map!(
        realm.users,
        "keycloak_user",
        "user",
        "user",
        |u: &crate::model::DeclarativeUser| u.span
    );

    check_unique(
        diags,
        realm.idps.iter().map(|(alias, idp)| {
            (
                idp_tf_type(idp),
                tf_ident(&[r, "idp", alias]),
                "idp",
                format!("{r}/{alias}"),
                idp.span,
            )
        }),
    );

    if let Some(loc) = &realm.localization {
        check_unique(
            diags,
            loc.messages
                .iter()
                .filter(|(_, m)| !m.is_empty())
                .map(|(locale, _)| {
                    (
                        "keycloak_realm_localization",
                        tf_ident(&[r, "locale", locale]),
                        "locale",
                        format!("{r}/{locale}"),
                        realm.span,
                    )
                }),
        );
    }

    for (cid, client) in &realm.clients {
        let Some(authz) = &client.authorization else {
            continue;
        };
        let c_addr = tf_ident(&[r, "client", cid]);
        let sym_span = |sub: &str, name: &str| {
            symbols
                .lookup(&format!("realm.{r}.client.{cid}.authz.{sub}.{name}"))
                .map(|s| s.def_span)
                .unwrap_or(client.span)
        };

        check_unique(
            diags,
            authz.scopes.iter().map(|s| {
                (
                    "keycloak_openid_client_authorization_scope",
                    tf_ident(&[&c_addr, "authz_scope", s]),
                    "authorization scope",
                    format!("{r}/{cid}/{s}"),
                    sym_span("scope", s),
                )
            }),
        );
        check_unique(
            diags,
            authz.resources.iter().map(|res| {
                (
                    "keycloak_openid_client_authorization_resource",
                    tf_ident(&[&c_addr, "authz_res", &res.name]),
                    "authorization resource",
                    format!("{r}/{cid}/{}", res.name),
                    sym_span("resource", &res.name),
                )
            }),
        );
        check_unique(
            diags,
            authz.role_policies.iter().map(|pol| {
                (
                    "keycloak_openid_client_role_policy",
                    tf_ident(&[&c_addr, "authz_pol", &pol.name]),
                    "authorization role_policy",
                    format!("{r}/{cid}/{}", pol.name),
                    sym_span("policy", &pol.name),
                )
            }),
        );
        check_unique(
            diags,
            authz.permissions.iter().map(|perm| {
                (
                    "keycloak_openid_client_authorization_permission",
                    tf_ident(&[&c_addr, "authz_perm", &perm.name]),
                    "authorization permission",
                    format!("{r}/{cid}/{}", perm.name),
                    perm.span,
                )
            }),
        );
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
