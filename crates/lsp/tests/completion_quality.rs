use realmspec_lsp::LspServer;
use serde_json::{Value, json};

const CURSOR: &str = "<|>";

/// Open a single virtual `.realm` document containing `<|>` and request completion at `<|>`.
fn complete_at(doc_with_cursor: &str) -> Vec<Value> {
    complete_at_with_caps(doc_with_cursor, json!({}))
}

fn complete_at_with_caps(doc_with_cursor: &str, init_params: Value) -> Vec<Value> {
    let idx = doc_with_cursor
        .find(CURSOR)
        .expect("test fixture must contain `<|>` cursor marker");
    let src = format!(
        "{}{}",
        &doc_with_cursor[..idx],
        &doc_with_cursor[idx + CURSOR.len()..]
    );
    let before = &doc_with_cursor[..idx];
    let line = before.matches('\n').count() as u32;
    let col = before
        .rsplit('\n')
        .next()
        .unwrap_or("")
        .encode_utf16()
        .count() as u32;

    let mut server = LspServer::new();
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": init_params,
    }));

    let uri = "file:///tmp/realmspec_completion_quality.realm";
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": uri,
                "languageId": "realmspec",
                "version": 1,
                "text": src,
            }
        }
    }));

    let resp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": line, "character": col }
        }
    }));
    resp[0]["result"]
        .as_array()
        .expect("completion result array")
        .clone()
}

fn labels(items: &[Value]) -> Vec<&str> {
    items.iter().filter_map(|i| i["label"].as_str()).collect()
}

#[test]
fn rhs_value_completions_never_leak_block_attributes() {
    // 1. Enum RHS: `ssl = ` offers `external`, `all`, `none` — never realm attrs like `display_name`
    let items = complete_at(
        r#"realm "core" {
  ssl = <|>
}
"#,
    );
    let l = labels(&items);
    assert_eq!(l, vec!["external", "all", "none"]);
    assert!(!l.contains(&"display_name"));

    // 2. Boolean RHS: `enabled = ` offers bool vars + `true`/`false`
    let items = complete_at(
        r#"var enable_flag: bool = true
var unrelated: string = "x"
realm "core" {
  enabled = <|>
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"var.enable_flag"), "{l:?}");
    assert!(l.contains(&"true"), "{l:?}");
    assert!(l.contains(&"false"), "{l:?}");
    assert!(!l.contains(&"var.unrelated"), "{l:?}");
    assert!(!l.contains(&"display_name"), "{l:?}");

    // 3. Duration RHS inside `tokens`: `access = ` offers duration presets
    let items = complete_at(
        r#"realm "core" {
  tokens {
    access = <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"5m"), "{l:?}");
    assert!(!l.contains(&"session_idle"), "{l:?}");

    // 4. Secret RHS inside `client "api" : web` prioritizes `var.client_secrets.api` + secret vars
    let items = complete_at(
        r#"var client_secrets: map(secret)
var api_secret: secret
var public_url: url = "https://example.com"
realm "core" {
  client "api" : web {
    secret = <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"var.client_secrets.api"), "{l:?}");
    assert!(l.contains(&"var.api_secret"), "{l:?}");
    assert!(!l.contains(&"var.public_url"), "{l:?}");
    assert!(!l.contains(&"redirect"), "{l:?}");

    // 5. `flow_bindings` `registration` is a flow reference, NOT a boolean
    let items = complete_at(
        r#"realm "core" {
  flow "custom-reg" {
    required auth.cookie
  }
  flow_bindings {
    registration = <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"flow.custom-reg"), "{l:?}");
    assert!(!l.contains(&"true"), "{l:?}");

    // 6. `broker_client = ` inside `idp from realm.core` offers `realm.core.client.<broker>`
    let items = complete_at(
        r#"realm "core" {
  client "orbit-broker" : broker {}
  client "web-app" : spa { redirect = ["https://app.example/*"] }
}
realm "orbit" {
  idp from realm.core {
    broker_client = <|>
  }
}
"#,
    );
    let broker_item = items
        .iter()
        .find(|i| i["label"] == "realm.core.client.orbit-broker")
        .expect("broker client suggested");
    assert_eq!(broker_item["preselect"], true);
    assert!(broker_item["sortText"].as_str().unwrap().starts_with("0_"));

    // 7. `audience = ` inside `client` offers `self` and other clients, excluding itself
    let items = complete_at(
        r#"realm "core" {
  client "api" : service {}
  client "web" : spa {
    audience = <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"self"), "{l:?}");
    assert!(l.contains(&"client.api"), "{l:?}");
    assert!(!l.contains(&"client.web"), "{l:?}");

    // 8. `access_gate.flow_template = ` offers `template flow` names
    let items = complete_at(
        r#"template flow gated(r, l) {
  required auth.cookie
}
realm "core" {
  access_gate {
    flow_template = <|>
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["gated"]);

    // 9. `var flag: bool = ` offers `true`/`false` and never `var.*`
    let items = complete_at(
        r#"var other: bool = false
var flag: bool = <|>
"#,
    );
    let l = labels(&items);
    assert_eq!(l, vec!["true", "false"]);
}

#[test]
fn scope_and_role_list_completions_prevent_duplicates_and_e201() {
    // `default_scopes = [profile, <cursor>]` with `optional_scopes = [offline_access]`
    // must exclude `profile` (already present before cursor) and `offline_access` (prevents E201)
    let items = complete_at(
        r#"realm "core" {
  client_scope "tenant" {}
  client "web" : spa {
    default_scopes  = [profile, <|>]
    optional_scopes = [offline_access]
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"tenant"), "{l:?}");
    assert!(l.contains(&"email"), "{l:?}");
    assert!(!l.contains(&"profile"), "already present in list: {l:?}");
    assert!(
        !l.contains(&"offline_access"),
        "present in optional_scopes (E201): {l:?}"
    );

    // `roles = [role.admin, <cursor>]` excludes `role.admin`, offers remaining realm/client/builtin roles
    let items = complete_at(
        r#"realm "core" {
  roles {
    admin "Admin"
    viewer "Viewer"
  }
  client "api" : service {
    roles {
      billing-write "Write billing"
    }
  }
  group "ops" {
    roles = [role.admin, <|>]
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"role.viewer"), "{l:?}");
    assert!(l.contains(&"client.api.role.billing-write"), "{l:?}");
    assert!(l.contains(&"builtin.realm-management.realm-admin"), "{l:?}");
    assert!(!l.contains(&"role.admin"), "{l:?}");
}

#[test]
fn mid_word_dotted_and_colon_completions_work_with_partial_input() {
    // 1. Mid-word `role.gr` still completes `grafana-admin`
    let items = complete_at(
        r#"realm "core" {
  roles {
    grafana-admin "Grafana"
  }
  group "g" {
    roles = [role.gr<|>]
  }
}
"#,
    );
    assert!(labels(&items).contains(&"grafana-admin"));

    // 2. Client-scoped role path: `client.api.` -> `role`, and `client.api.role.bi` -> `billing-write`
    let items = complete_at(
        r#"realm "core" {
  client "api" : service {
    roles { billing-write "Write" }
  }
  group "g" {
    roles = [client.api.<|>]
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["role"]);

    let items = complete_at(
        r#"realm "core" {
  client "api" : service {
    roles { billing-write "Write" }
  }
  group "g" {
    roles = [client.api.role.bi<|>]
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["billing-write"]);

    // 3. Built-in Keycloak client roles: `builtin.` and `builtin.realm-management.re`
    let items = complete_at(
        r#"realm "core" {
  group "g" {
    roles = [builtin.<|>]
  }
}
"#,
    );
    assert!(labels(&items).contains(&"realm-management"));

    let items = complete_at(
        r#"realm "core" {
  group "g" {
    roles = [builtin.realm-management.re<|>]
  }
}
"#,
    );
    assert!(labels(&items).contains(&"realm-admin"));

    // 4. Nested group completion: `group.infra.` -> `admins`, `editors`
    let items = complete_at(
        r#"realm "core" {
  group "infra" {
    group "admins" {}
    group "editors" {}
  }
  default_groups = [group.infra.<|>]
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"admins"), "{l:?}");
    assert!(l.contains(&"editors"), "{l:?}");

    // 5. `realm "demo" : st` suggests ONLY RealmTemplates, never client archetypes/templates
    let items = complete_at(
        r#"template realm standard { enabled = true }
template client mcp_callbacks { redirect += ["http://localhost/*"] }
realm "demo" : st<|>
"#,
    );
    let l = labels(&items);
    assert_eq!(l, vec!["standard"]);

    // 6. `client "web" : spa, mc` suggests ONLY ClientTemplates, excluding `spa` and RealmTemplates
    let items = complete_at(
        r#"template realm standard { enabled = true }
template client mcp_callbacks { redirect += ["http://localhost/*"] }
realm "core" {
  client "web" : spa, mc<|>
}
"#,
    );
    let l = labels(&items);
    assert_eq!(l, vec!["mcp_callbacks"]);

    // 7. `var m: map(<cursor>)` suggests element types
    let items = complete_at("var secrets: map(<|>)\n");
    let l = labels(&items);
    assert!(l.contains(&"secret"), "{l:?}");
    assert!(l.contains(&"string"), "{l:?}");
    assert!(!l.contains(&"map"), "{l:?}");
}

#[test]
fn flow_mapper_and_gate_statement_completions() {
    // 1. Flow step after `required ` offers `subflow` + authenticators
    let items = complete_at(
        r#"realm "core" {
  flow "custom" {
    required <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"subflow"), "{l:?}");
    assert!(l.contains(&"auth.cookie"), "{l:?}");
    assert!(l.contains(&"cond.user_role"), "{l:?}");

    // 2. Authenticator call arguments & `template flow` parameter completion
    let items = complete_at(
        r#"template flow gated(required_role, app_label) {
  conditional subflow "gate" {
    required cond.user_role(role = <|>)
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"required_role"), "{l:?}");

    let items = complete_at(
        r#"template flow gated(required_role, app_label) {
  conditional subflow "gate" {
    required cond.user_role(role = required_role, <|>)
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["negate"]);

    // 3. Client `map` step-by-step completions + source-specific options
    let items = complete_at(
        r#"realm "core" {
  client "web" : spa {
    map <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"realm_roles"), "{l:?}");
    assert!(l.contains(&"groups"), "{l:?}");

    let items = complete_at(
        r#"realm "core" {
  client "web" : spa {
    map realm_roles <|>
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["->"]);

    let items = complete_at(
        r#"realm "core" {
  client "web" : spa {
    map groups -> claim groups (<|>)
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"full_path"), "{l:?}");
    assert!(l.contains(&"id"), "{l:?}");
    assert!(!l.contains(&"client"), "only for client_roles: {l:?}");

    let items = complete_at(
        r#"realm "core" {
  client "web" : spa {
    map user_attribute "dept" -> claim dept (type = <|>)
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"String"), "{l:?}");
    assert!(l.contains(&"boolean"), "{l:?}");

    // 4. IdP `map` statement completions (claim dedup, == variants, -> targets, sync options)
    let items = complete_at(
        r#"extern idp corp : oidc {
  issuer = "https://idp.corp.example"
  claim roles = "https://corp.example/roles" {
    admin
    ops
  }
}
realm "spoke" {
  roles { spoke-admin "Admin" }
  idp from extern.idp.corp {
    map claim <|>
  }
}
"#,
    );
    let role_count = labels(&items).iter().filter(|&&l| l == "roles").count();
    assert_eq!(role_count, 1, "claim `roles` must be deduplicated");

    let items = complete_at(
        r#"extern idp corp : oidc {
  issuer = "https://idp.corp.example"
  claim roles = "https://corp.example/roles" {
    admin
    ops
  }
}
realm "spoke" {
  idp from extern.idp.corp {
    map claim roles == <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"roles.admin"), "{l:?}");
    assert!(l.contains(&"roles.ops"), "{l:?}");

    // 5. `access_gate` `gate` completions
    let items = complete_at(
        r#"realm "core" {
  client "grafana" : web {}
  access_gate {
    gate <|>
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["client.grafana"]);
}

#[test]
fn block_filtering_archetypes_raw_hcl_strings_and_snippets() {
    // 1. Already-defined attributes are filtered out, markdown docs & snippets emitted
    let items = complete_at(
        r#"realm "core" {
  smtp {
    host = "smtp.example.com"
    <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(!l.contains(&"host"), "already defined attr filtered: {l:?}");
    let from_item = items.iter().find(|i| i["label"] == "from").unwrap();
    assert_eq!(from_item["documentation"]["kind"], "markdown");
    assert_eq!(from_item["insertTextFormat"], 2);
    assert_eq!(from_item["insertText"], "from = \"$1\"");

    // 2. Respect `snippetSupport: false` client capability
    let plain_items = complete_at_with_caps(
        r#"realm "core" {
  smtp {
    <|>
  }
}
"#,
        json!({
            "capabilities": {
                "textDocument": {
                    "completion": {
                        "completionItem": {
                            "snippetSupport": false
                        }
                    }
                }
            }
        }),
    );
    let plain_from = plain_items.iter().find(|i| i["label"] == "from").unwrap();
    assert!(plain_from.get("insertText").is_none());
    assert!(plain_from.get("insertTextFormat").is_none());

    // 3. Archetype-aware filtering: `: spa` hides `secret` (W202) and `service_account_roles` (W203)
    let items = complete_at(
        r#"realm "core" {
  client "webapp" : spa {
    <|>
  }
}
"#,
    );
    let l = labels(&items);
    assert!(l.contains(&"redirect"), "{l:?}");
    assert!(!l.contains(&"secret"), "W202 anti-pattern hidden: {l:?}");
    assert!(
        !l.contains(&"service_account_roles"),
        "W203 anti-pattern hidden: {l:?}"
    );

    // 4. Singleton child blocks already present are filtered out
    let items = complete_at(
        r#"realm "core" {
  tokens {
    access = 5m
  }
  <|>
}
"#,
    );
    let l = labels(&items);
    assert!(!l.contains(&"tokens"), "singleton already declared: {l:?}");
    assert!(
        l.contains(&"client"),
        "repeatable block still offered: {l:?}"
    );

    // 5. Role body `{ ... }` inside `roles { ... }` offers `composite`
    let items = complete_at(
        r#"realm "core" {
  roles {
    admin "Full access" {
      <|>
    }
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["composite"]);

    // 6. Inside `hcl { ... }` raw block offers zero RealmSpec DSL completions
    let items = complete_at(
        r#"realm "core" {
  hcl {
    <|>
  }
}
"#,
    );
    assert!(
        items.is_empty(),
        "must not complete DSL inside hcl: {items:?}"
    );

    // 7. Incomplete declaration header `realm "core" ` does not dump top-level keywords
    let items = complete_at("realm \"core\" <|>");
    assert!(
        items.is_empty(),
        "must not dump keywords mid-header: {items:?}"
    );

    // 8. Targeted completions: `required_action "<cursor>"`, `authorization` typed refs, and `default_provider = `
    let items = complete_at(
        r#"realm "core" {
  required_action "<|>"
}
"#,
    );
    assert!(labels(&items).contains(&"CONFIGURE_TOTP"));

    let items = complete_at(
        r#"realm "core" {
  client "api" : service {
    authorization {
      scopes = [read, write]
      resource "projects" { uris = ["/api/projects/*"] }
      role_policy "admins-only" { roles = [] }
      permission "p" {
        resources = [<|>]
      }
    }
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["resource.projects"]);

    let items = complete_at(
        r#"realm "core" {
  client "api" : service {
    authorization {
      scopes = [read, write]
      resource "projects" { uris = ["/api/projects/*"] }
      role_policy "admins-only" { roles = [] }
      permission "p" {
        policies = [policy.<|>]
      }
    }
  }
}
"#,
    );
    assert_eq!(labels(&items), vec!["admins-only"]);

    let items = complete_at(
        r#"var sec: secret
extern idp partner : oidc { issuer = "https://idp.partner.example" }
realm "core" {
  idp from extern.idp.partner {
    client_id = "c"
    secret    = var.sec
  }
  flow "browser" {
    alternative auth.idp_redirector(default_provider = <|>)
  }
}
"#,
    );
    assert!(
        labels(&items).contains(&"idp.partner"),
        "{:?}",
        labels(&items)
    );
}
