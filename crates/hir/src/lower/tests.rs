use realmspec_source::FileId;
use realmspec_syntax::parse_source;

use super::*;

#[test]
fn detects_conflicting_default_and_optional_scopes() {
    let src = r#"
realm "core" {
  client "boards" : spa {
default_scopes  = [roles, offline_access, email]
optional_scopes = [offline_access]
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty());
    let res = lower(&[parsed.ast]);
    assert!(
        res.diagnostics.items().iter().any(|d| d.code == "E201"),
        "{:?}",
        res.diagnostics.items()
    );
}

#[test]
fn auto_enables_allow_admin_role_mapping_for_realm_admin() {
    let src = r#"
realm "core" {
  group "ledger-admin" {}
}

realm "ledger" {
  roles { admin "Admin" }
  group "ledger-admins" {
roles = [role.admin, builtin.realm-management.realm-admin]
  }
  idp from realm.core {
allow_from_source_groups = [realm.core.group.ledger-admin]
map realm.core.group.ledger-admin -> group.ledger-admins (sync = force)
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    assert!(
        !res.diagnostics.has_errors(),
        "{:?}",
        res.diagnostics.items()
    );
    let ledger = res.program.realms.get("ledger").unwrap();
    assert!(ledger.idps["core"].allow_admin_role_mapping);
    assert!(ledger.builtin_roles.contains(&(
        ClientId::from("realm-management"),
        RoleName::from("realm-admin")
    )));
    let core = res.program.realms.get("core").unwrap();
    assert!(core.clients.contains_key("ledger-broker"));
    assert!(
        core.clients["ledger-broker"]
            .group_mappers
            .iter()
            .any(|m| m.claim_name == "groups")
    );
}

#[test]
fn strong_typing_externs_and_template_cycles() {
    let bad = r#"
var bad_url: url = "not-a-url"
var plain: string = "x"
var not_a_map: string

template client a : b {}
template client b : a {}

realm "r" {
  client "web" : web {
secret         = var.plain
redirect       = ["https://app.example/*"]
default_scopes = ["profile"]
  }
  client "cyc" : a {
redirect = ["https://cyc.example/*"]
  }
  client "dot" : web {
secret   = var.not_a_map.key
redirect = ["https://dot.example/*"]
  }
}
"#;
    let parsed = parse_source(FileId(0), bad);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
    assert!(codes.contains(&"E105"), "expected E105 in {codes:?}");
    assert!(codes.contains(&"E112"), "expected E112 in {codes:?}");
    assert!(
        res.diagnostics
            .items()
            .iter()
            .filter(|d| d.code == "E105")
            .count()
            >= 4,
        "expected multiple E105 type errors: {:?}",
        res.diagnostics.items()
    );

    let good = r#"
extern scope read_org = "read:org"
extern scope legacy_scope
extern claim acme_roles = "https://acme.example/roles"
var secrets: map(secret)

template client mcp_spa : spa {
  redirect += ["http://localhost/*"]
}

realm "r" {
  client_secrets = var.secrets

  client "app" : mcp_spa {
redirect       += ["https://app.example/*"]
default_scopes -= [web-origins, acr]
default_scopes += [read_org, legacy_scope]
map realm_roles -> claim acme_roles (access)
  }

  client "api" : service {}
}
"#;
    let parsed = parse_source(FileId(0), good);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    assert!(
        !res.diagnostics.has_errors(),
        "{:?}",
        res.diagnostics.items()
    );
    assert_eq!(
        res.diagnostics.warning_count(),
        0,
        "{:?}",
        res.diagnostics.items()
    );
    let realm = &res.program.realms["r"];
    let app = &realm.clients["app"];
    let scopes: Vec<&str> = app
        .default_scopes
        .as_ref()
        .unwrap()
        .iter()
        .map(|s| s.as_str())
        .collect();
    assert!(!scopes.contains(&"web-origins"));
    assert!(!scopes.contains(&"acr"));
    assert!(scopes.contains(&"read:org"));
    assert!(scopes.contains(&"legacy_scope"));
    assert_eq!(
        app.realm_role_mappers[0].claim_name,
        "https://acme.example/roles"
    );
    assert!(realm.clients["api"].secret.is_some());
    assert!(
        res.program.variables["secrets"]
            .required_keys
            .contains("api")
    );
}

#[test]
fn broker_client_requires_typed_symbol_in_source_realm() {
    let bad = r#"
realm "core" {}
realm "other" {
  client "wrong-broker" : broker {}
}
realm "spoke" {
  idp from realm.core as "a" {
broker_client = "raw-string"
  }
  idp from realm.core as "b" {
broker_client = realm.core.client.missing-broker
  }
  idp from realm.core as "c" {
broker_client = realm.other.client.wrong-broker
  }
}
"#;
    let parsed = parse_source(FileId(0), bad);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
    assert!(codes.contains(&"E105"), "expected E105 in {codes:?}");
    assert!(codes.contains(&"E103"), "expected E103 in {codes:?}");
    assert!(codes.contains(&"E108"), "expected E108 in {codes:?}");
}

#[test]
fn extern_claim_enum_values_typecheck_and_resolve_wire_values() {
    let good = r#"
var ext_secret: secret

extern idp corp : oidc {
  issuer = "https://idp.corp.example"
}

extern claim corp_roles = "https://corp.example/roles" {
  admin
  ops = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
}

realm "r" {
  roles {
contributor "Contributor"
operator    "Operator"
  }

  idp from extern.idp.corp {
client_id = "r-client"
secret    = var.ext_secret

map claim corp_roles == corp_roles.ops   -> role.contributor (sync = force)
map claim corp_roles == corp_roles.admin -> role.operator    (sync = force)
  }
}
"#;
    let parsed = parse_source(FileId(0), good);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    assert!(
        !res.diagnostics.has_errors(),
        "{:?}",
        res.diagnostics.items()
    );
    assert_eq!(
        res.diagnostics.warning_count(),
        0,
        "{:?}",
        res.diagnostics.items()
    );
    let mappers = &res.program.realms["r"].idps["corp"].role_mappers;
    assert_eq!(mappers.len(), 2);
    assert_eq!(mappers[0].claim, "https://corp.example/roles");
    assert_eq!(
        mappers[0].expected_value,
        "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
    );
    assert_eq!(mappers[1].claim, "https://corp.example/roles");
    assert_eq!(mappers[1].expected_value, "admin");

    let bad = r#"
var ext_secret: secret
extern idp corp : oidc {
  issuer = "https://idp.corp.example"
}
extern claim a = "a" { x }
extern claim b = "b" { y }

realm "r" {
  roles { r1 "R1" }
  idp from extern.idp.corp {
client_id = "r-client"
secret    = var.ext_secret

map claim a == b.y      -> role.r1 (sync = force)
map claim a == a.ghost  -> role.r1 (sync = force)
map a.x                 -> role.r1 (sync = force)
  }
}
"#;
    let parsed = parse_source(FileId(0), bad);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
    assert!(
        codes.contains(&"E105"),
        "expected E105 mismatch in {codes:?}"
    );
    assert!(
        codes.contains(&"E103"),
        "expected E103 unknown variant in {codes:?}"
    );
}

#[test]
fn extern_idp_contract_inherits_attrs_and_resolves_scoped_symbols() {
    let src = r#"
var partner_secret: secret

extern idp partner : keycloak_oidc {
  display_name = "Partner SSO"
  issuer       = "https://identity.partner.example/realms/internal"

  scope read_org = "read:org"
  claim roles = "https://partner.example/roles" {
admin
ops = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
  }
  group "infra" {
group "ops"
  }
}

extern idp corp_saml : saml {
  display_name = "Corp SAML"
  entity_id    = "https://idp.corp.example/saml"
  sso_url      = "https://idp.corp.example/sso"
}

realm "orbit" {
  roles {
admin    "Orbit admin"
operator "Orbit operator"
  }

  group "admins" {
roles = [role.admin]
  }

  idp from extern.idp.partner {
client_id      = "orbit-broker"
secret         = var.partner_secret
default_scopes = [openid, profile, email, read_org]
sync           = import

map claim roles == roles.ops            -> role.operator (sync = force)
map claim roles == roles.admin          -> role.admin    (sync = force)
map extern.idp.partner.group.infra.ops  -> group.admins  (sync = force)
  }

  idp from extern.idp.corp_saml as "corp" {
sync = force
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    assert!(
        !res.diagnostics.has_errors(),
        "{:?}",
        res.diagnostics.items()
    );
    assert_eq!(
        res.diagnostics.warning_count(),
        0,
        "{:?}",
        res.diagnostics.items()
    );

    let orbit = &res.program.realms["orbit"];
    let idp = &orbit.idps["partner"];
    assert_eq!(idp.display_name.as_deref(), Some("Partner SSO"));
    assert_eq!(idp.provider_id, "keycloak-oidc");
    assert_eq!(idp.default_scopes, "openid profile email read:org");
    match &idp.origin {
        HirIdpOrigin::ExternalIssuer { issuer, .. } => {
            assert_eq!(issuer, "https://identity.partner.example/realms/internal");
        }
        other => panic!("expected ExternalIssuer, got {other:?}"),
    }
    assert_eq!(idp.role_mappers.len(), 2);
    assert_eq!(idp.role_mappers[0].claim, "https://partner.example/roles");
    assert_eq!(
        idp.role_mappers[0].expected_value,
        "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
    );
    assert_eq!(idp.role_mappers[1].expected_value, "admin");
    assert_eq!(idp.mappers.len(), 1);
    assert_eq!(idp.mappers[0].claim, "groups");
    assert_eq!(idp.mappers[0].expected_value, "ops");

    let saml = &orbit.saml_idps["corp"];
    assert_eq!(saml.display_name.as_deref(), Some("Corp SAML"));
    assert_eq!(saml.entity_id, "https://idp.corp.example/saml");
    assert_eq!(saml.sso_url, "https://idp.corp.example/sso");
    assert_eq!(saml.sync_mode, SyncMode::Force);
}

#[test]
fn extern_idp_errors_and_unused_warning() {
    let src = r#"
var sec: secret

extern idp unused_ext : oidc {
  issuer = "https://unused.example"
}

extern idp partner : oidc {
  issuer = "https://partner.example"
  group "known"
}

extern idp other : oidc {
  issuer = "https://other.example"
}

realm "r" {
  group "dst" {}

  idp from extern.idp.ghost as "missing" {
client_id = "c"
secret    = var.sec
  }

  idp from extern.idp.partner as "p" {
client_id = "c"
secret    = var.sec
map extern.idp.partner.group.unknown -> group.dst (sync = force)
  }

  idp from extern.idp.other {
client_id = "c"
secret    = var.sec
map extern.idp.partner.group.known -> group.dst (sync = force)
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
    assert!(codes.contains(&"W402"), "expected W402 unused in {codes:?}");
    assert!(codes.contains(&"E103"), "expected E103 in {codes:?}");
    assert!(codes.contains(&"E105"), "expected E105 in {codes:?}");
}

#[test]
fn extern_idp_rejects_unprefixed_syntax() {
    let bare_from = r#"
extern idp partner : oidc { issuer = "https://idp.partner.example" }
realm "r" {
  idp from partner { client_id = "c" }
}
"#;
    let parsed = parse_source(FileId(0), bare_from);
    assert!(
        parsed.diagnostics.iter().any(|d| d.code == "E019"),
        "expected E019 on bare `idp from partner`: {:?}",
        parsed.diagnostics
    );

    let bare_group = r#"
var sec: secret
extern idp partner : oidc {
  issuer = "https://idp.partner.example"
  group "ops"
}
realm "r" {
  group "admins" {}
  idp from extern.idp.partner {
client_id = "c"
secret    = var.sec
map partner.group.ops -> group.admins (sync = force)
  }
}
"#;
    let parsed = parse_source(FileId(0), bare_group);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    assert!(
        res.diagnostics.items().iter().any(|d| d.code == "E105"),
        "expected E105 on unprefixed `partner.group.ops`: {:?}",
        res.diagnostics.items()
    );
}

#[test]
fn typed_default_provider_and_authorization_symbols() {
    let good = r#"
var sec: secret
extern idp partner : oidc { issuer = "https://idp.partner.example" }

template flow idp_first(target_idp) {
  required auth.cookie
  alternative auth.idp_redirector(default_provider = target_idp)
}

realm "r" {
  roles { admin "Admin" }

  idp from extern.idp.partner {
client_id = "c"
secret    = var.sec
  }

  flow "direct" {
required auth.cookie
alternative auth.idp_redirector(default_provider = idp.partner)
  }

  flow "templated" from idp_first(idp.partner)

  flow_bindings {
browser      = flow.direct
direct_grant = flow.templated
  }

  client "api" : service {
secret = var.sec
authorization {
  policy_enforcement_mode = ENFORCING
  scopes                  = [read, write]

  resource "projects" {
    uris   = ["/api/projects/*"]
    scopes = [read, write]
  }

  role_policy "admins" {
    roles = [role.admin]
  }

  permission "projects-write" {
    resources = [resource.projects]
    scopes    = [write]
    policies  = [policy.admins]
  }
}
  }
}
"#;
    let parsed = parse_source(FileId(0), good);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    assert!(
        !res.diagnostics.has_errors(),
        "{:?}",
        res.diagnostics.items()
    );
    assert_eq!(
        res.diagnostics.warning_count(),
        0,
        "{:?}",
        res.diagnostics.items()
    );
    assert!(
        res.program.symbols.unresolved_refs().is_empty(),
        "{:?}",
        res.program.symbols.unresolved_refs()
    );

    let idp_sym = res
        .program
        .symbols
        .lookup("realm.r.idp.partner")
        .expect("idp symbol defined");
    assert_eq!(idp_sym.references.len(), 2);

    let res_sym = res
        .program
        .symbols
        .lookup("realm.r.client.api.authz.resource.projects")
        .expect("authz resource symbol defined");
    assert_eq!(res_sym.references.len(), 1);

    let pol_sym = res
        .program
        .symbols
        .lookup("realm.r.client.api.authz.policy.admins")
        .expect("authz policy symbol defined");
    assert_eq!(pol_sym.references.len(), 1);

    let bad = r#"
var sec: secret
realm "r" {
  flow "bad-str" {
alternative auth.idp_redirector(default_provider = "partner")
  }
  flow "bad-missing" {
alternative auth.idp_redirector(default_provider = idp.ghost)
  }
  client "api" : service {
secret = var.sec
authorization {
  scopes = ["read"]
  resource "projects" {
    uris   = ["/api/projects/*"]
    scopes = [unknown_scope]
  }
  permission "p" {
    resources = [resource.missing, "projects"]
    policies  = [policy.missing]
  }
}
  }
}
"#;
    let parsed = parse_source(FileId(0), bad);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let res = lower(&[parsed.ast]);
    let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
    assert!(codes.contains(&"E103"), "expected E103 in {codes:?}");
    assert!(codes.contains(&"E105"), "expected E105 in {codes:?}");
}
