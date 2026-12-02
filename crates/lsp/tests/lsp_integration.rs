use realmspec_lsp::LspServer;
use serde_json::json;

#[test]
fn lsp_lifecycle_diagnostics_definition_hover_and_completion() {
    let mut server = LspServer::new();

    // 1. Initialize
    let init_res = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }));
    assert_eq!(init_res.len(), 1);
    assert_eq!(init_res[0]["result"]["capabilities"]["hoverProvider"], true);

    // 2. Open a file with a scope conflict (E201) + valid role ref
    let uri = "file:///tmp/realmspec_lsp_test.realm";
    let src = r#"realm "core" {
  tokens {
    session_idle = 14d
  }
  roles {
    grafana-admin "Grafana admin role"
  }
  group "admins" {
    roles = [role.grafana-admin]
  }
  client "boards" : spa {
    default_scopes  = [roles, offline_access]
    optional_scopes = [offline_access]
  }
}
"#;
    let diags_msgs = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": uri,
                "languageId": "realmspec",
                "version": 1,
                "text": src
            }
        }
    }));
    let pub_diag = diags_msgs
        .iter()
        .find(|m| m["method"] == "textDocument/publishDiagnostics")
        .expect("publishDiagnostics emitted");
    let diag_list = pub_diag["params"]["diagnostics"].as_array().unwrap();
    assert!(
        diag_list.iter().any(|d| d["code"] == "E201"),
        "expected E201 diagnostic: {diag_list:?}"
    );

    // 3. Go to definition on `role.grafana-admin` (line 8, col 16)
    let def_res = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 8, "character": 16 }
        }
    }));
    assert_eq!(def_res[0]["result"]["range"]["start"]["line"], 5);

    // 4. Hover on `role.grafana-admin` shows role description
    let hover_res = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 8, "character": 16 }
        }
    }));
    let hover_md = hover_res[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(hover_md.contains("Grafana admin role"), "{hover_md}");

    // 5. Hover on `14d` shows Keycloak duration `336h0m0s`
    let dur_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 2, "character": 20 }
        }
    }));
    assert!(
        dur_hover[0]["result"]["contents"]["value"]
            .as_str()
            .unwrap()
            .contains("336h0m0s")
    );

    // 6. Document symbols lists realm, role, group, client
    let syms_res = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "textDocument/documentSymbol",
        "params": { "textDocument": { "uri": uri } }
    }));
    assert!(syms_res[0]["result"].as_array().unwrap().len() >= 4);

    // 7. Completion after `role.` inside a group offers `grafana-admin`, while inside a comment offers nothing
    let updated = r#"realm "core" {
  tokens {
    session_idle = 14d
  }
  roles {
    grafana-admin "Grafana admin role"
  }
  group "admins" {
    roles = [role.grafana-admin]
  }
  group "ops" {
    roles = [role.]
  }
  // role.
  client "boards" : spa {
    default_scopes  = [roles, offline_access]
    optional_scopes = [offline_access]
  }
}
"#;
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didChange",
        "params": {
            "textDocument": { "uri": uri, "version": 2 },
            "contentChanges": [{ "text": updated }]
        }
    }));
    let comp_res = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 11, "character": 18 }
        }
    }));
    let labels: Vec<&str> = comp_res[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(labels.contains(&"grafana-admin"), "{labels:?}");

    let comment_comp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 60,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 13, "character": 10 }
        }
    }));
    assert!(
        comment_comp[0]["result"].as_array().unwrap().is_empty(),
        "completion must not fire inside comments"
    );

    // 8. Rename `grafana-admin` -> `metrics-admin` updates both def and reference
    let rename_res = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "textDocument/rename",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 8, "character": 16 },
            "newName": "metrics-admin"
        }
    }));
    let edits = rename_res[0]["result"]["changes"][uri].as_array().unwrap();
    assert_eq!(edits.len(), 2, "expected def + ref edits: {edits:?}");
    assert!(edits.iter().all(|e| e["newText"] == "metrics-admin"));

    // 9. Document formatting returns edits on unformatted source
    let fmt_res = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "textDocument/formatting",
        "params": { "textDocument": { "uri": uri } }
    }));
    assert!(fmt_res[0]["result"].is_array());

    // 10. Block-context completion inside `smtp { ... }` returns SMTP fields only
    let smtp_uri = "file:///tmp/realmspec_lsp_smtp.realm";
    let smtp_src = "realm \"r\" {\n  smtp {\n    \n  }\n}\n";
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": smtp_uri,
                "languageId": "realmspec",
                "version": 1,
                "text": smtp_src
            }
        }
    }));
    let smtp_comp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": smtp_uri },
            "position": { "line": 2, "character": 4 }
        }
    }));
    let smtp_labels: Vec<&str> = smtp_comp[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(smtp_labels.contains(&"starttls"));
    assert!(!smtp_labels.contains(&"brute_force"));

    // 11. Hover on an attribute name inside `smtp { starttls = true }` shows AttrSpec doc
    let smtp_hover_src = "realm \"r\" {\n  smtp {\n    host = \"mail.example.com\"\n    from = \"a@b.c\"\n    from_name = \"Auth\"\n    starttls = true\n  }\n}\n";
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didChange",
        "params": {
            "textDocument": { "uri": smtp_uri, "version": 2 },
            "contentChanges": [{ "text": smtp_hover_src }]
        }
    }));
    let attr_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": smtp_uri },
            "position": { "line": 5, "character": 6 }
        }
    }));
    let attr_md = attr_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(attr_md.contains("smtp.starttls"), "{attr_md}");
    assert!(attr_md.contains("STARTTLS"), "{attr_md}");

    // Hover on canonical `from_name`
    let from_name_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": smtp_uri },
            "position": { "line": 4, "character": 8 }
        }
    }));
    let from_name_md = from_name_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(from_name_md.contains("smtp.from_name"), "{from_name_md}");

    // 12. Semantic tokens full returns valid 5-tuple delta-encoded data
    let sem = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "textDocument/semanticTokens/full",
        "params": { "textDocument": { "uri": uri } }
    }));
    let sem_data = sem[0]["result"]["data"].as_array().unwrap();
    assert!(!sem_data.is_empty(), "expected semantic tokens");
    assert_eq!(sem_data.len() % 5, 0, "tokens must be 5-u32 tuples");
    let tuples: Vec<Vec<u64>> = sem_data
        .chunks(5)
        .map(|c| c.iter().map(|v| v.as_u64().unwrap()).collect())
        .collect();
    assert!(
        tuples.iter().any(|t| t[3] == 3 && (t[4] & 3) == 3),
        "expected enumMember definition token: {tuples:?}"
    );
    assert!(
        tuples.iter().any(|t| t[3] == 7),
        "expected duration number token: {tuples:?}"
    );
    assert!(
        tuples.iter().any(|t| t[3] == 1 && (t[4] & 8) == 8),
        "expected archetype type token: {tuples:?}"
    );

    // 13. Hover & semantic tokens on var types and IdP kind
    let types_uri = "file:///tmp/realmspec_lsp_types.realm";
    let types_src = "var keycloak_url: url = \"https://idp.example\"\nvar secrets: map(secret)\nextern idp ext : keycloak_oidc {\n  issuer = \"https://idp.example\"\n}\n";
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": types_uri,
                "languageId": "realmspec",
                "version": 1,
                "text": types_src
            }
        }
    }));
    let var_type_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": types_uri },
            "position": { "line": 0, "character": 19 }
        }
    }));
    let vt_md = var_type_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(vt_md.contains("Type") && vt_md.contains("url"), "{vt_md}");

    let idp_kind_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 14,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": types_uri },
            "position": { "line": 2, "character": 20 }
        }
    }));
    let ik_md = idp_kind_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(ik_md.contains("keycloak_oidc"), "{ik_md}");

    let types_sem = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 15,
        "method": "textDocument/semanticTokens/full",
        "params": { "textDocument": { "uri": types_uri } }
    }));
    let type_tokens = types_sem[0]["result"]["data"]
        .as_array()
        .unwrap()
        .chunks(5)
        .filter(|c| c[3].as_u64() == Some(1))
        .count();
    assert!(
        type_tokens >= 3,
        "expected >= 3 type semantic tokens, got {type_tokens}"
    );

    // 14. W101 typo diagnostic includes `codeDescription.href` & structured `data` for quick fix
    let typo_uri = "file:///tmp/realmspec_lsp_typo.realm";
    let typo_src = "realm \"r\" {\n  smtp {\n    host = \"mail.example\"\n    from = \"a@b.c\"\n    strttls = true\n  }\n}\n";
    let typo_notifs = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": typo_uri,
                "languageId": "realmspec",
                "version": 1,
                "text": typo_src
            }
        }
    }));
    let typo_diag = typo_notifs
        .iter()
        .find(|m| {
            m["method"] == "textDocument/publishDiagnostics" && m["params"]["uri"] == typo_uri
        })
        .unwrap()["params"]["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["code"] == "W101")
        .cloned()
        .expect("expected W101 diagnostic");
    assert_eq!(
        typo_diag["codeDescription"]["href"],
        "https://plawn.github.io/realmspec/diagnostics.html#w101"
    );
    assert_eq!(typo_diag["data"]["kind"], "replacePrimary");
    assert_eq!(typo_diag["data"]["replacement"], "starttls");

    let qf = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 16,
        "method": "textDocument/codeAction",
        "params": {
            "textDocument": { "uri": typo_uri },
            "context": { "diagnostics": [typo_diag] }
        }
    }));
    let actions = qf[0]["result"].as_array().unwrap();
    assert!(
        actions
            .iter()
            .any(|a| a["title"] == "Replace with `starttls`" && a["isPreferred"] == true),
        "expected W101 typo quick fix: {actions:?}"
    );

    // 15. Ctrl+Click on broker client in `access_gate` & `idp`, hover on `gate.always`, and Ctrl+Click on `client_scope`
    let gate_uri = "file:///tmp/realmspec_lsp_gate_scope.realm";
    let gate_src = r#"realm "core" {
  client "web" : spa {
    redirect       = ["https://web.example/*"]
    default_scopes = [roles, tenant]
  }
  client_scope "tenant" {
    description = "Tenant scope"
  }
  client "ledger-broker" : broker {}
  access_gate {
    gate client.ledger-broker as "ledger" {
      always  = true
      grouped = false
    }
  }
}
realm "ledger" {
  idp from realm.core {
    broker_client = realm.core.client.ledger-broker
  }
}
"#;
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": gate_uri,
                "languageId": "realmspec",
                "version": 1,
                "text": gate_src
            }
        }
    }));
    let scope_def = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 17,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": gate_uri },
            "position": { "line": 3, "character": 30 }
        }
    }));
    assert_eq!(scope_def[0]["result"]["range"]["start"]["line"], 5);

    // Both `gate client.ledger-broker` and `broker_client = realm.core.client.ledger-broker` jump to `client "ledger-broker" : broker {}` (line 8)
    let broker_def = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 18,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": gate_uri },
            "position": { "line": 10, "character": 18 }
        }
    }));
    assert_eq!(broker_def[0]["result"]["range"]["start"]["line"], 8);

    let idp_broker_def = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 180,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": gate_uri },
            "position": { "line": 18, "character": 38 }
        }
    }));
    assert_eq!(idp_broker_def[0]["result"]["range"]["start"]["line"], 8);

    let always_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 19,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": gate_uri },
            "position": { "line": 11, "character": 8 }
        }
    }));
    let always_md = always_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(always_md.contains("gate.always"), "{always_md}");

    // 16. `extern claim` typed enum values: Ctrl+Click, Hover, and `<claim>.` completion
    let ext_uri = "file:///tmp/realmspec_lsp_extern_claim.realm";
    let ext_src = r#"var s: secret
extern idp corp : oidc { issuer = "https://idp.corp.example" }
extern claim corp_roles = "https://corp.example/roles" {
  admin
  ops = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
}
realm "r" {
  roles { contributor "Contributor" }
  idp from extern.idp.corp {
    client_id = "c"
    secret    = var.s
    map claim corp_roles == corp_roles.ops -> role.contributor (sync = force)
  }
}
"#;
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": ext_uri,
                "languageId": "realmspec",
                "version": 1,
                "text": ext_src
            }
        }
    }));
    let ext_def = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": ext_uri },
            "position": { "line": 11, "character": 40 }
        }
    }));
    assert_eq!(ext_def[0]["result"]["range"]["start"]["line"], 4);

    let ext_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": ext_uri },
            "position": { "line": 11, "character": 40 }
        }
    }));
    let ext_md = ext_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(
        ext_md.contains("3f2504e0-4f89-11d3-9a0c-0305e82c3301"),
        "{ext_md}"
    );

    let ext_comp_src = ext_src.replace("corp_roles.ops", "corp_roles.");
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didChange",
        "params": {
            "textDocument": { "uri": ext_uri, "version": 2 },
            "contentChanges": [{ "text": ext_comp_src }]
        }
    }));
    let ext_comp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 22,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": ext_uri },
            "position": { "line": 11, "character": 39 }
        }
    }));
    let ext_labels: Vec<&str> = ext_comp[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(ext_labels.contains(&"ops"), "{ext_labels:?}");
    assert!(ext_labels.contains(&"admin"), "{ext_labels:?}");
}

#[test]
fn lsp_protocol_errors_hover_precedence_scoping_and_saml_context() {
    let mut server = LspServer::new();
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    }));

    // 1. Unknown request method returns JSON-RPC -32601 (Method Not Found)
    let unknown = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/nonExistentMethod",
        "params": {}
    }));
    assert_eq!(unknown[0]["error"]["code"], -32601);

    // 2. Open multi-realm doc with `themes { email = ... }`, SAML client, and strings containing `{`
    let uri = "file:///tmp/realmspec_lsp_regressions.realm";
    let src = r#"realm "alpha" {
  roles { alpha-only "Alpha role" }
  themes {
    email = "custom-email"
  }
  smtp {
    host = "mail.{brace}.example"
    from = "noreply@example.com"
    starttls = true
  }
  client "sp" : saml {
    acs_url = "https://sp.example/acs"
    
  }
  client "spa" : spa {
    redirect = ["https://spa.example/*"]
    default_scopes = []
  }
}
realm "beta" {
  roles { beta-only "Beta role" }
  group "g" {
    roles = [role.]
  }
}
"#;
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": uri,
                "languageId": "realmspec",
                "version": 1,
                "text": src
            }
        }
    }));

    // Hover on `email` attribute key inside `themes { email = ... }` must show `themes.email`, NOT OIDC scope!
    let email_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 3, "character": 6 }
        }
    }));
    let email_md = email_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(
        email_md.contains("themes.email"),
        "expected themes.email attr doc, got: {email_md}"
    );

    // Hover on `starttls` after a string containing `{brace}` must still detect `smtp` block!
    let starttls_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 8, "character": 6 }
        }
    }));
    let starttls_md = starttls_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(starttls_md.contains("smtp.starttls"), "{starttls_md}");

    // Completion inside `client "sp" : saml { ... }` must offer SAML attributes (`acs_url`, `sign_documents`)
    let saml_comp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 12, "character": 4 }
        }
    }));
    let saml_labels: Vec<&str> = saml_comp[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(saml_labels.contains(&"sign_documents"), "{saml_labels:?}");
    assert!(!saml_labels.contains(&"pkce"), "{saml_labels:?}");

    // Completion inside `host = "..."` must NOT offer OIDC scopes
    let host_str_comp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 6, "character": 15 }
        }
    }));
    assert!(
        host_str_comp[0]["result"].as_array().unwrap().is_empty(),
        "OIDC scopes must not be offered inside non-scope strings"
    );

    // Completion inside `default_scopes = []` MUST offer OIDC scope symbols
    let scope_str_comp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 16, "character": 22 }
        }
    }));
    let scope_labels: Vec<&str> = scope_str_comp[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(scope_labels.contains(&"offline_access"), "{scope_labels:?}");

    // `role.` completion inside realm `beta` must offer `beta-only` and NOT leak `alpha-only`
    let beta_role_comp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 22, "character": 18 }
        }
    }));
    let beta_roles: Vec<&str> = beta_role_comp[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(beta_roles.contains(&"beta-only"), "{beta_roles:?}");
    assert!(!beta_roles.contains(&"alpha-only"), "{beta_roles:?}");

    // 3. Post-shutdown request must be rejected with -32600 (Invalid Request)
    let shut = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "shutdown",
        "params": null
    }));
    assert!(shut[0]["result"].is_null());

    let after_shut = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 3, "character": 6 }
        }
    }));
    assert_eq!(after_shut[0]["error"]["code"], -32600);
}

#[test]
fn extern_idp_completion_definition_and_hover() {
    let dir = std::env::temp_dir().join(format!("realmspec_lsp_extern_idp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let file = dir.join("main.realm");
    let src = r#"var sec: secret

extern idp partner : keycloak_oidc {
  issuer = "https://identity.partner.example/realms/internal"
  scope read_org = "read:org"
  claim roles = "https://partner.example/roles" {
    admin
    ops = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
  }
  group "platform-admins"
}

realm "orbit" {
  roles {
    op "Operator"
  }
  group "admins" {}

  idp from extern.idp.partner {
    client_id      = "orbit-broker"
    secret         = var.sec
    default_scopes = [openid, read_org]
    map claim roles == roles.ops                 -> role.op      (sync = force)
    map extern.idp.partner.group.platform-admins -> group.admins (sync = force)
  }
}
"#;
    std::fs::write(&file, src).unwrap();

    let mut server = LspServer::new();
    let root_uri = format!("file://{}", dir.display());
    let uri = format!("file://{}", file.display());

    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "rootUri": root_uri }
    }));
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "initialized",
        "params": {}
    }));

    // 1. Go-to-definition on `extern.idp.partner` in `idp from extern.idp.partner` (line 18, col 24)
    let def_idp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 18, "character": 24 }
        }
    }));
    assert_eq!(def_idp[0]["result"]["range"]["start"]["line"], 2);

    // 2. Go-to-definition on `read_org` in `default_scopes = [openid, read_org]` (line 21, col 32)
    let def_scope = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 21, "character": 32 }
        }
    }));
    assert_eq!(def_scope[0]["result"]["range"]["start"]["line"], 4);

    // 3. Go-to-definition on `roles.ops` (line 22, col 29)
    let def_val = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 22, "character": 29 }
        }
    }));
    assert_eq!(def_val[0]["result"]["range"]["start"]["line"], 7);

    // 4. Go-to-definition on `extern.idp.partner.group.platform-admins` (line 23, col 36)
    let def_grp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 23, "character": 36 }
        }
    }));
    assert_eq!(def_grp[0]["result"]["range"]["start"]["line"], 9);

    // 5. Hover on `extern.idp.partner` in `idp from extern.idp.partner` mentions `ExternIdp`
    let hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 18, "character": 24 }
        }
    }));
    let hover_md = hover[0]["result"]["contents"]["value"].as_str().unwrap();
    assert!(hover_md.contains("ExternIdp"), "{hover_md}");

    // 6. Completions: `from `, `default_scopes = [`, `claim `, `roles.`, `extern.idp.partner.group.`
    let comp_from = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 18, "character": 11 }
        }
    }));
    let from_labels: Vec<&str> = comp_from[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(
        from_labels.contains(&"extern.idp.partner"),
        "{from_labels:?}"
    );
    assert!(from_labels.contains(&"extern.idp."), "{from_labels:?}");
    assert!(from_labels.contains(&"realm."), "{from_labels:?}");

    let comp_scopes = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 21, "character": 22 }
        }
    }));
    let scope_labels: Vec<&str> = comp_scopes[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(scope_labels.contains(&"read_org"), "{scope_labels:?}");

    let comp_claims = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 22, "character": 14 }
        }
    }));
    let claim_labels: Vec<&str> = comp_claims[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(claim_labels.contains(&"roles"), "{claim_labels:?}");

    let comp_variants = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 22, "character": 29 }
        }
    }));
    let var_labels: Vec<&str> = comp_variants[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(var_labels.contains(&"ops"), "{var_labels:?}");
    assert!(var_labels.contains(&"admin"), "{var_labels:?}");

    let comp_groups = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 23, "character": 33 }
        }
    }));
    let grp_labels: Vec<&str> = comp_groups[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(grp_labels.contains(&"platform-admins"), "{grp_labels:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn let_bindings_definition_hover_rename_and_completion() {
    let dir = std::env::temp_dir().join("realmspec_lsp_lets");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let main_path = dir.join("main.realm");
    let src = r#"/// Primary domain
let domain = "acme.example"

realm "core" {
  let base_url = "https://app.${let.domain}"
  display_name = let.domain

  client "web" : spa {
    root_url = let.base_url
    redirect = ["https://web.${let.domain}/*"]
  }
}
"#;
    std::fs::write(&main_path, src).unwrap();

    let root_uri = format!("file://{}", dir.display());
    let uri = format!("file://{}", main_path.display());

    let mut server = LspServer::new();
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "rootUri": root_uri }
    }));
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "initialized",
        "params": {}
    }));

    // 1. Go-to-definition on `let.domain` inside `"https://web.${let.domain}/*"` (line 9)
    let def_interp = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/definition",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 9, "character": 36 }
        }
    }));
    assert_eq!(def_interp[0]["result"]["range"]["start"]["line"], 1);

    // 2. Hover on `let.base_url` (line 8) shows evaluated value preview
    let hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 8, "character": 20 }
        }
    }));
    let hover_md = hover[0]["result"]["contents"]["value"].as_str().unwrap();
    assert!(
        hover_md.contains("https://app.acme.example"),
        "expected resolved value preview in hover: {hover_md}"
    );

    // 3. Rename `domain` updates declaration + expression + both string interpolations
    let rename = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "textDocument/rename",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 1, "character": 5 },
            "newName": "root_domain"
        }
    }));
    let edits = rename[0]["result"]["changes"][&uri].as_array().unwrap();
    assert_eq!(
        edits.len(),
        4,
        "expected 4 rename edits (decl + 3 refs including interpolations): {edits:?}"
    );

    // 4. Autocomplete after `let.` in expression and `${let.` inside string
    let edit_src = r#"let domain = "acme.example"

realm "core" {
  let base_url = "https://app.${let.domain}"
  display_name = let.
  client "web" : spa {
    redirect = ["https://web.${let."]
  }
}
"#;
    server.handle_message(&json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": uri,
                "languageId": "realmspec",
                "version": 2,
                "text": edit_src
            }
        }
    }));

    // Expression completion after `display_name = let.` (line 4, col 21)
    let comp_expr = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 4, "character": 21 }
        }
    }));
    let expr_labels: Vec<&str> = comp_expr[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(expr_labels.contains(&"domain"), "{expr_labels:?}");
    assert!(expr_labels.contains(&"base_url"), "{expr_labels:?}");

    // String interpolation completion after `${let.` (line 6, col 35)
    let comp_str = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": 6, "character": 35 }
        }
    }));
    let str_labels: Vec<&str> = comp_str[0]["result"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["label"].as_str())
        .collect();
    assert!(str_labels.contains(&"domain"), "{str_labels:?}");
    assert!(str_labels.contains(&"base_url"), "{str_labels:?}");

    let _ = std::fs::remove_dir_all(&dir);
}
