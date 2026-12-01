use realmspec_source::FileId;
use realmspec_syntax::parse_source;

use crate::lower::lower;
use crate::model::{HclExpr, SymbolKind};

fn compile(src: &str) -> crate::lower::LowerResult {
    let parsed = parse_source(FileId(0), src);
    assert!(
        parsed.diagnostics.is_empty(),
        "unexpected parse errors: {:?}",
        parsed.diagnostics
    );
    lower(&[parsed.ast])
}

#[test]
fn expands_global_and_realm_lets_with_interpolation_indexing_and_auto_origins() {
    let src = r#"
/// Primary company domain
let domain = "acme.example"
let local_redirects = [
  "http://localhost:5173/*",
  "http://127.0.0.1:5173/*",
]
let app_hosts = {
  grafana = "https://grafana.${let.domain}",
  catalog = "https://catalog.${let.domain}",
}
let access_ttl = 5m
let ports = [5173, 8080]
let prod_mode = true

var kc_url: url = "https://auth.${let.domain}"
var admin_pwd: secret

provider keycloak {
  url       = var.kc_url
  realm     = "master"
  client_id = "admin-cli"
  username  = "admin"
  password  = var.admin_pwd
}

template realm standard {
  let theme_name = "default-theme"
  theme = let.theme_name
  tokens {
access       = let.access_ttl
session_idle = 14d
session_max  = 60d
  }
}

template client local_dev {
  redirect += let.local_redirects
}

realm "core" : standard {
  /// Shadowed realm-local theme
  let theme_name = "core-theme"
  let realm_label = "Core (${let.domain})"
  let core_roles = [role.viewer, role.editor]

  display_name = let.realm_label
  enabled      = let.prod_mode && !false

  roles {
viewer "Read access on ${let.domain}"
editor "Write access"
  }

  group "staff" {
roles = let.core_roles
  }

  client "grafana" : spa, local_dev {
name     = "Grafana"
root_url = let.app_hosts.grafana
redirect += [
  "${let.app_hosts.grafana}/login/generic_oauth",
  "http://localhost:${let.ports[1]}/callback",
]
  }

  client "catalog" : spa {
name     = "Catalog"
root_url = let.app_hosts["catalog"]
redirect = ["${let.app_hosts.catalog}/*"]
  }
}
"#;
    let res = compile(src);
    assert!(
        res.diagnostics.items().is_empty(),
        "expected 0 diagnostics, got: {:?}",
        res.diagnostics.items()
    );

    // No OpenTofu variable emitted for `let` bindings
    assert!(!res.program.variables.contains_key("domain"));
    assert!(res.program.lets.contains_key("domain"));
    assert_eq!(res.program.lets["domain"].value_preview, "\"acme.example\"");

    // `var` default expanded cleanly
    assert_eq!(
        res.program.variables["kc_url"].default,
        Some(HclExpr::String("https://auth.acme.example".into()))
    );

    let core = &res.program.realms["core"];
    assert_eq!(core.display_name.as_deref(), Some("Core (acme.example)"));
    assert_eq!(core.login_theme.as_deref(), Some("core-theme"));
    assert_eq!(core.access_token_lifespan.as_deref(), Some("5m0s"));
    assert!(core.enabled);
    assert_eq!(
        core.roles["viewer"].description.as_deref(),
        Some("Read access on acme.example")
    );
    assert_eq!(core.groups["staff"].roles.len(), 2);

    let grafana = &core.clients["grafana"];
    assert_eq!(
        grafana.root_url.as_deref(),
        Some("https://grafana.acme.example")
    );
    assert!(
        grafana
            .redirect_uris
            .contains(&"https://grafana.acme.example/login/generic_oauth".to_string())
    );
    assert!(
        grafana
            .redirect_uris
            .contains(&"http://localhost:5173/*".to_string())
    );
    assert!(
        grafana
            .redirect_uris
            .contains(&"http://localhost:8080/callback".to_string())
    );
    // Automatic web_origins derivation works on let-expanded URLs!
    assert!(
        grafana
            .web_origins
            .contains(&"https://grafana.acme.example".to_string())
    );
    assert!(
        grafana
            .web_origins
            .contains(&"http://localhost:5173".to_string())
    );
    assert!(
        grafana
            .web_origins
            .contains(&"http://localhost:8080".to_string())
    );

    let catalog = &core.clients["catalog"];
    assert_eq!(
        catalog.root_url.as_deref(),
        Some("https://catalog.acme.example")
    );

    // SymbolTable tracks let definitions & exact references (including inside strings)
    let domain_sym = res
        .program
        .symbols
        .lookup("let.domain")
        .expect("let.domain");
    assert_eq!(domain_sym.kind, SymbolKind::Let);
    assert!(
        domain_sym.references.len() >= 4,
        "expected references to let.domain, got {:?}",
        domain_sym.references
    );
    for &rspan in &domain_sym.references {
        assert_eq!(&src[rspan.start..rspan.end], "let.domain");
    }
}

#[test]
fn reports_let_cycles_duplicates_unknowns_and_unused_w402() {
    let src = r#"
let a = let.b
let b = let.a
let dup = "one"
let dup = "two"
let unused_const = "hello"
let domain = "acme.example"
let list_val = ["a", "b"]
let map_val = { known = "ok" }

realm "demo" {
  display_name = let.doman
  theme        = "${domain}"
  client "app" : spa {
name     = "${let.list_val}"
root_url = let.map_val.knwon
redirect = ["https://${let.domain}/*"]
  }
}
"#;
    let res = compile(src);
    let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
    assert!(codes.contains(&"E112"), "expected E112 cycle: {codes:?}");
    assert!(
        codes.contains(&"E102"),
        "expected E102 duplicate: {codes:?}"
    );
    assert!(codes.contains(&"E103"), "expected E103 unknown: {codes:?}");
    assert!(
        codes.contains(&"E105"),
        "expected E105 non-scalar interp: {codes:?}"
    );
    assert!(
        codes.contains(&"W402"),
        "expected W402 unused let: {codes:?}"
    );

    // Typo suggestion for `let.doman` -> `let.domain`
    assert!(
        res.diagnostics
            .items()
            .iter()
            .any(|d| d.code == "E103" && d.help.as_deref().unwrap_or("").contains("let.domain")),
        "expected typo suggestion for let.doman: {:?}",
        res.diagnostics.items()
    );
    // Helpful hint for `${domain}` -> `${let.domain}`
    assert!(
        res.diagnostics
            .items()
            .iter()
            .any(|d| d.code == "E103" && d.help.as_deref().unwrap_or("").contains("${let.domain}")),
        "expected prefix hint for ${{domain}}: {:?}",
        res.diagnostics.items()
    );
    // Typo suggestion for map key `knwon` -> `known`
    assert!(
        res.diagnostics
            .items()
            .iter()
            .any(|d| d.code == "E103" && d.help.as_deref().unwrap_or("").contains("known")),
        "expected typo suggestion for map key knwon: {:?}",
        res.diagnostics.items()
    );
}

#[test]
fn lets_preserve_secret_and_wildcard_security_lints() {
    let src = r#"
let hardcoded = "hunter2"
let wild = "*"

realm "sec" {
  client "web-app" : web {
secret   = let.hardcoded
redirect = [let.wild]
  }
}
"#;
    let res = compile(src);
    let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
    assert!(
        codes.contains(&"W301"),
        "expected W301 hardcoded secret via let: {codes:?}"
    );
    assert!(
        codes.contains(&"W302"),
        "expected W302 wildcard redirect via let: {codes:?}"
    );
}
