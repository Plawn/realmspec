use realmspec_hir::lower;
use realmspec_source::FileId;
use realmspec_syntax::parse_source;

use crate::*;

#[test]
fn emits_one_file_per_realm() {
    let src = r#"
realm "core" {
  display_name = "acme.example"
  roles { admin "Admin" }
}
realm "orbit" {
  display_name = "Orbit"
}
"#;
    let parsed = parse_source(FileId(0), src);
    let lowered = lower(&[parsed.ast]);
    assert!(!lowered.diagnostics.has_errors());
    let generated = emit(&lowered.program);
    assert!(generated.files.contains_key("core.gen.tf"));
    assert!(generated.files.contains_key("orbit.gen.tf"));
    assert!(generated.files["core.gen.tf"].contains("resource \"keycloak_realm\" \"core\""));
    assert!(generated.files["orbit.gen.tf"].contains("resource \"keycloak_realm\" \"orbit\""));
}

#[test]
fn emits_hcl_escape_hatches_at_all_scopes() {
    let src = r#"
realm "core" {
  display_name = "acme.example"

  hcl {
    internationalization_enabled = true

    # HCL comments with } braces and strings with "{" must not confuse capture
    smtp_server {
      host = "smtp.acme.example"
      from = "auth@acme.example"
      reply_to_display_name = "core {auth}"
    }
  }

  client "grafana" : web {
    redirect = ["https://grafana.acme.example/callback"]
    hcl {
      /* ternary & lifecycle work natively */
      consent_required = var.keycloak_url != "" ? false : true
      lifecycle {
        ignore_changes = [client_secret]
      }
    }
  }

  hcl_resource {
    resource "keycloak_required_action" "core__configure_totp" {
      realm_id = keycloak_realm.core.id
      alias    = "CONFIGURE_TOTP"
      name     = "Configure OTP"
      enabled  = true
    }
  }

  moved {
    from = keycloak_realm.old_core
    to   = keycloak_realm.core
  }
}

hcl {
  output "core_realm_id" {
    value = keycloak_realm.core.id
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let lowered = lower(&[parsed.ast]);
    assert!(
        !lowered.diagnostics.has_errors(),
        "{:?}",
        lowered.diagnostics.items()
    );

    let generated = emit(&lowered.program);
    let core = &generated.files["core.gen.tf"];
    assert!(core.contains("  internationalization_enabled = true"));
    assert!(core.contains("  smtp_server {\n    host = \"smtp.acme.example\""));
    assert!(core.contains("reply_to_display_name = \"core {auth}\""));
    assert!(core.contains("consent_required = var.keycloak_url != \"\" ? false : true"));
    assert!(core.contains("  lifecycle {\n    ignore_changes = [client_secret]"));
    assert!(core.contains("resource \"keycloak_required_action\" \"core__configure_totp\""));
    assert!(core.contains("moved {\n  from = keycloak_realm.old_core"));

    let raw = &generated.files["raw.gen.tf"];
    assert!(raw.contains("output \"core_realm_id\""));
}

#[test]
fn rejects_removed_top_level_hcl_in_realm() {
    let src = r#"
hcl in realm.ghost {
  locals { x = 1 }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.iter().any(|d| d.code == "E010"));
}

#[test]
fn emits_v1_1_and_v1_2_features_cleanly() {
    let src = r#"
moved {
  from = "keycloak_role.old[\"admin\"]"
  to   = keycloak_role.core__role__admin
}

var bot_secret: secret

realm "core" {
  roles {
    reader "Read-only"
    writer "Write"
    admin  "Super admin" { composite = [role.reader, role.writer] }
  }

  group "users" {}

  default_roles  = [role.reader]
  default_groups = [group.users]

  client_scope "forge-api" {
    description            = "Claims partagés Forge"
    include_in_token_scope = true
    audience               = client.forge
    map user_attribute "org_id" -> claim org_id (type = String, access)
    map user_property "email"   -> claim mail   (type = String, id, access)
    map hardcoded "prod"        -> claim env    (access)
    map client_roles            -> claim app_roles (client = client.forge, access)
  }

  client "forge" : spa {
    full_scope_allowed = false
    redirect           = ["https://forge.acme.example/*"]
    default_scopes     = [roles, profile, email, forge-api]
    scope_mappings     = [role.admin]
  }

  client "bot" : service {
    secret                = var.bot_secret
    service_account_roles = [role.admin, builtin.realm-management.view-users]
  }

  import {
    to = keycloak_role.core__role__admin
    id = "${keycloak_realm.core.id}/0000-0000"
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let lowered = lower(&[parsed.ast]);
    assert!(
        !lowered.diagnostics.has_errors(),
        "{:?}",
        lowered.diagnostics.items()
    );
    assert_eq!(
        lowered.diagnostics.warning_count(),
        0,
        "{:?}",
        lowered.diagnostics.items()
    );

    let generated = emit(&lowered.program);
    let mig = &generated.files["migrations.gen.tf"];
    assert!(mig.contains("from = keycloak_role.old[\"admin\"]"));
    assert!(mig.contains("to = keycloak_role.core__role__admin"));

    let core = &generated.files["core.gen.tf"];
    // Composite roles
    assert!(core.contains("composite_roles = [\n    keycloak_role.core__role__reader.id,\n    keycloak_role.core__role__writer.id,\n  ]"));
    // Default roles & groups
    assert!(core.contains("resource \"keycloak_default_roles\" \"core__default_roles\""));
    assert!(core.contains("resource \"keycloak_default_groups\" \"core__default_groups\""));
    // Client scope + mappers + depends_on
    assert!(core.contains("resource \"keycloak_openid_client_scope\" \"core__scope__forge_api\""));
    assert!(core.contains("resource \"keycloak_openid_user_attribute_protocol_mapper\""));
    assert!(
        core.contains("client_scope_id = keycloak_openid_client_scope.core__scope__forge_api.id")
    );
    assert!(core.contains("resource \"keycloak_openid_user_property_protocol_mapper\""));
    assert!(core.contains("resource \"keycloak_openid_hardcoded_claim_protocol_mapper\""));
    assert!(core.contains("resource \"keycloak_openid_user_client_role_protocol_mapper\""));
    assert!(core.contains("depends_on = [keycloak_openid_client_scope.core__scope__forge_api]"));
    // Scope mappings
    assert!(core.contains(
        "resource \"keycloak_generic_role_mapper\" \"core__client__forge__scope_map__1\""
    ));
    // Service account roles (realm + builtin)
    assert!(core.contains("resource \"keycloak_openid_client_service_account_realm_role\""));
    assert!(core.contains("resource \"keycloak_openid_client_service_account_role\""));
    // Realm import block
    assert!(core.contains("import {\n  to = keycloak_role.core__role__admin"));
}

#[test]
fn lints_e206_unknown_scope_and_w203_service_account_roles() {
    let src = r#"
realm "core" {
  roles { admin "Admin" }
  client "app" : spa {
    default_scopes        = [roles, nonexistent-scope]
    service_account_roles = [role.admin]
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty());
    let lowered = lower(&[parsed.ast]);
    assert!(lowered.diagnostics.items().iter().any(|d| d.code == "E206"));
    assert!(lowered.diagnostics.items().iter().any(|d| d.code == "W203"));
}

#[test]
fn emits_v1_3_security_smtp_events_actions_and_flow_bindings() {
    let src = r#"
var smtp_password: secret

realm "secure" {
  display_name = "Secure Realm"
  verify_email = true

  smtp {
    host      = "smtp.acme.example"
    port      = 587
    from      = "auth@acme.example"
    from_name = "acme.example"
    starttls  = true
    username  = "mailer"
    password  = var.smtp_password
  }

  password_policy {
    min_length    = 12
    upper_case    = 1
    digits        = 1
    special_chars = 1
    not_username  = true
    history       = 5
  }

  otp_policy {
    type       = totp
    algorithm  = HmacSHA256
    digits     = 6
    period     = 30s
    look_ahead = 1
  }

  brute_force {
    permanent_lockout  = false
    max_failures       = 5
    wait_increment     = 1m
    max_wait           = 15m
    failure_reset_time = 12h
  }

  webauthn {
    rp_entity_name           = "acme.example"
    rp_id                    = "auth.acme.example"
    signature_algorithms     = [ES256, RS256]
    authenticator_attachment = platform
    user_verification        = required
  }

  events {
    enabled             = true
    expiration          = 30d
    admin_events        = true
    admin_details       = true
    enabled_event_types = ["LOGIN", "LOGIN_ERROR", "LOGOUT"]
  }

  flow "custom-browser" {
    required auth.cookie
  }

  flow_bindings {
    browser            = flow.custom-browser
    first_broker_login = "first broker login"
  }

  required_action "CONFIGURE_TOTP" {
    name     = "Configure OTP"
    enabled  = true
    default  = true
    priority = 10
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let lowered = lower(&[parsed.ast]);
    assert!(
        !lowered.diagnostics.has_errors(),
        "{:?}",
        lowered.diagnostics.items()
    );
    assert_eq!(
        lowered.diagnostics.warning_count(),
        0,
        "{:?}",
        lowered.diagnostics.items()
    );

    let generated = emit(&lowered.program);
    let tf = &generated.files["secure.gen.tf"];
    assert!(tf.contains("password_policy = \"length(12) and upperCase(1) and digits(1) and specialChars(1) and notUsername and passwordHistory(5)\""));
    assert!(tf.contains("smtp_server {\n    host = \"smtp.acme.example\"\n    port = 587"));
    assert!(tf.contains("password = var.smtp_password"));
    assert!(tf.contains("otp_policy {\n    type = \"totp\"\n    algorithm = \"HmacSHA256\""));
    assert!(tf.contains("security_defenses {\n    brute_force_detection {\n      permanent_lockout = false\n      max_login_failures = 5\n      wait_increment_seconds = 60\n      max_failure_wait_seconds = 900"));
    assert!(tf.contains("web_authn_policy {\n    relying_party_entity_name = \"acme.example\""));
    assert!(tf.contains("resource \"keycloak_realm_events\" \"secure__events\""));
    assert!(tf.contains("events_expiration = 2592000"));
    assert!(tf.contains("resource \"keycloak_authentication_bindings\" \"secure__auth_bindings\""));
    assert!(tf.contains(
        "browser_flow = keycloak_authentication_flow.secure__flow__custom_browser.alias"
    ));
    assert!(tf.contains("first_broker_login_flow = \"first broker login\""));
    assert!(
        tf.contains("resource \"keycloak_required_action\" \"secure__req_action__configure_totp\"")
    );
}

#[test]
fn lints_w205_verify_email_without_smtp() {
    let src = r#"
realm "no_smtp" {
  verify_email = true
}
"#;
    let parsed = parse_source(FileId(0), src);
    let lowered = lower(&[parsed.ast]);
    assert!(lowered.diagnostics.items().iter().any(|d| d.code == "W205"));
}

#[test]
fn emits_v1_3b_and_v1_4_full_vocabulary() {
    let src = r#"
var gh_secret: secret
var ldap_pass: secret
var seed_pass: secret

extern idp github : github {
  scope gh_user_email = "user:email"
}

extern idp corp_saml : saml {
  display_name = "Corp SAML"
  entity_id    = "https://idp.corp.local/saml"
  sso_url      = "https://idp.corp.local/sso"
}

realm "enterprise" {
  display_name = "Enterprise"
  roles {
    ops "Operations"
  }
  group "staff" {}

  user_profile {
    unmanaged_attribute_policy = ADMIN_EDIT
    attribute "department" {
      display_name = "Department"
      required_for = ["user"]
      view_by      = ["user", "admin"]
      edit_by      = ["admin"]
    }
  }

  localization {
    default_locale    = "fr"
    supported_locales = ["fr", "en"]
    locale "fr" {
      loginTitle = "Connexion Enterprise"
    }
  }

  organization "acme" {
    alias       = "acme"
    description = "Acme Corp"
    domains     = ["acme.com", "acme.io"]
  }

  ldap "corp-ad" {
    connection_url  = "ldaps://ldap.corp.local:636"
    users_dn        = "ou=users,dc=corp,dc=local"
    bind_dn         = "cn=svc,dc=corp,dc=local"
    bind_credential = var.ldap_pass
    vendor          = ad
    map_attr "department" -> "department"
    sync_groups {
      groups_dn = "ou=groups,dc=corp,dc=local"
      mode      = READ_ONLY
    }
  }

  idp from extern.idp.github {
    client_id               = "gh-client"
    secret                  = var.gh_secret
    default_scopes          = [gh_user_email]
    first_broker_login_flow = "first broker login"
    map claim org == "acme" -> role.ops (sync = force)
  }

  idp from extern.idp.corp_saml as "corp-saml" {}

  client "legacy-erp" : saml {
    name     = "Legacy ERP"
    root_url = "https://erp.corp.local"
    acs_url  = "https://erp.corp.local/saml/acs"
  }

  client "api" : web {
    name     = "API"
    redirect = ["https://api.corp.local/cb"]
    authorization {
      policy_enforcement_mode = ENFORCING
      scopes                  = [read, write]
      resource "project" {
        uris   = ["/api/projects/*"]
        scopes = [read, write]
      }
      role_policy "ops-only" {
        roles = [role.ops]
      }
      permission "project-write" {
        resources = [resource.project]
        scopes    = [write]
        policies  = [policy.ops-only]
      }
    }
  }

  user "seed-ops" {
    email            = "ops@corp.local"
    first_name       = "Seed"
    last_name        = "Ops"
    email_verified   = true
    initial_password = var.seed_pass
    roles            = [role.ops]
    groups           = [group.staff]
    attributes       = { department = "infra" }
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let lowered = lower(&[parsed.ast]);
    assert!(
        !lowered.diagnostics.has_errors(),
        "{:?}",
        lowered.diagnostics.items()
    );

    let generated = emit(&lowered.program);
    let tf = &generated.files["enterprise.gen.tf"];
    assert!(tf.contains("organizations_enabled = true"));
    assert!(tf.contains("internationalization {\n    supported_locales = [\"fr\", \"en\"]\n    default_locale = \"fr\"\n  }"));
    assert!(tf.contains("resource \"keycloak_realm_user_profile\" \"enterprise__user_profile\""));
    assert!(tf.contains("resource \"keycloak_realm_localization\" \"enterprise__locale__fr\""));
    assert!(tf.contains("resource \"keycloak_organization\" \"enterprise__org__acme\""));
    assert!(
        tf.contains("resource \"keycloak_ldap_user_federation\" \"enterprise__ldap__corp_ad\"")
    );
    assert!(tf.contains("resource \"keycloak_ldap_user_attribute_mapper\""));
    assert!(tf.contains("resource \"keycloak_ldap_group_mapper\""));
    assert!(tf.contains(
        "resource \"keycloak_oidc_github_identity_provider\" \"enterprise__idp__github\""
    ));
    assert!(tf.contains("first_broker_login_flow_alias = \"first broker login\""));
    assert!(tf.contains("identity_provider_mapper = \"oidc-role-idp-mapper\""));
    assert!(tf.contains(
        "resource \"keycloak_saml_identity_provider\" \"enterprise__saml_idp__corp_saml\""
    ));
    assert!(
        tf.contains("resource \"keycloak_saml_client\" \"enterprise__saml_client__legacy_erp\"")
    );
    assert!(tf.contains("resource \"keycloak_openid_client_authorization_scope\""));
    assert!(tf.contains("resource \"keycloak_openid_client_authorization_resource\""));
    assert!(tf.contains("resource \"keycloak_openid_client_authorization_role_policy\""));
    assert!(tf.contains("resource \"keycloak_openid_client_authorization_permission\""));
    assert!(tf.contains("resource \"keycloak_user\" \"enterprise__user__seed_ops\""));
    assert!(tf.contains("resource \"keycloak_user_roles\" \"enterprise__user__seed_ops\""));
    assert!(tf.contains("resource \"keycloak_user_groups\" \"enterprise__user__seed_ops\""));
}

#[test]
fn emits_inlined_let_bindings_without_extra_variables() {
    let src = r#"
let domain = "acme.example"
let local_dev = ["http://localhost:5173/*"]

realm "core" {
  let title = "Acme (${let.domain})"
  display_name = let.title

  client "web" : spa {
    root_url = "https://app.${let.domain}"
    redirect = ["https://app.${let.domain}/*"]
    redirect += let.local_dev
  }
}
"#;
    let parsed = parse_source(FileId(0), src);
    assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
    let lowered = lower(&[parsed.ast]);
    assert!(
        lowered.diagnostics.items().is_empty(),
        "{:?}",
        lowered.diagnostics.items()
    );

    let generated = emit(&lowered.program);
    assert!(
        !generated.files.contains_key("variables.gen.tf"),
        "let bindings must not emit variables.gen.tf"
    );
    assert!(
        !generated.files.contains_key("raw.gen.tf"),
        "let bindings must not emit raw.gen.tf"
    );

    let core_tf = &generated.files["core.gen.tf"];
    assert!(core_tf.contains("display_name = \"Acme (acme.example)\""));
    assert!(core_tf.contains("root_url = \"https://app.acme.example\""));
    assert!(core_tf.contains("\"https://app.acme.example/*\""));
    assert!(core_tf.contains("\"http://localhost:5173/*\""));
    assert!(core_tf.contains("\"https://app.acme.example\""));
    assert!(core_tf.contains("\"http://localhost:5173\""));
}
