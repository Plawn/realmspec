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
    let smtp_hover_src = "realm \"r\" {\n  smtp {\n    host = \"mail.example.com\"\n    from = \"a@b.c\"\n    from_display_name = \"Auth\"\n    starttls = true\n  }\n}\n";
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

    // Alias hover (`from_display_name` -> canonical `smtp.from_name`)
    let alias_hover = server.handle_message(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": smtp_uri },
            "position": { "line": 4, "character": 8 }
        }
    }));
    let alias_md = alias_hover[0]["result"]["contents"]["value"]
        .as_str()
        .unwrap();
    assert!(alias_md.contains("smtp.from_name"), "{alias_md}");
    assert!(alias_md.contains("from_display_name"), "{alias_md}");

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
    let types_src = "var keycloak_url: url = \"https://idp.example\"\nvar secrets: map(secret)\nrealm \"r\" {\n  idp \"ext\" : keycloak_oidc {\n    issuer = \"https://idp.example\"\n  }\n}\n";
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
            "position": { "line": 3, "character": 16 }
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
  idp "core" from realm.core {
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
