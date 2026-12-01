use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use realmspec_source::{SourceDb, Span};
use serde_json::{Value, json};
use url::Url;

pub(crate) fn json_response(id: Option<Value>, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result
    })
}

pub(crate) fn span_to_lsp_range(db: &SourceDb, span: Span) -> Value {
    if let Some(file) = db.get(span.file) {
        let (sl, sc) = file.lines.utf16_line_col(span.start, &file.text);
        let (el, ec) = file.lines.utf16_line_col(span.end, &file.text);
        json!({
            "start": { "line": sl, "character": sc },
            "end": { "line": el, "character": ec }
        })
    } else {
        json!({
            "start": { "line": 0, "character": 0 },
            "end": { "line": 0, "character": 0 }
        })
    }
}

pub(crate) fn span_to_location(db: &SourceDb, span: Span) -> Option<Value> {
    if span.is_dummy() {
        return None;
    }
    let file = db.get(span.file)?;
    let uri = path_to_uri(&file.path)?;
    Some(json!({
        "uri": uri,
        "range": span_to_lsp_range(db, span)
    }))
}

pub(crate) fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let url = Url::parse(uri).ok()?;
    let path = url.to_file_path().ok()?;
    Some(normalize_path(&path))
}

pub(crate) fn path_to_uri(path: &Path) -> Option<String> {
    Url::from_file_path(path).ok().map(|u| u.to_string())
}

pub(crate) fn normalize_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub(crate) fn extract_doc_path(params: &Value) -> Option<PathBuf> {
    let uri = params.get("textDocument")?.get("uri")?.as_str()?;
    uri_to_path(uri)
}

pub(crate) fn extract_open_doc(params: &Value) -> Option<(PathBuf, String)> {
    let td = params.get("textDocument")?;
    let path = uri_to_path(td.get("uri")?.as_str()?)?;
    let text = td.get("text")?.as_str()?.to_string();
    Some((path, text))
}

pub(crate) fn extract_change_doc(params: &Value) -> Option<(PathBuf, String)> {
    let path = extract_doc_path(params)?;
    let changes = params.get("contentChanges")?.as_array()?;
    let text = changes.last()?.get("text")?.as_str()?.to_string();
    Some((path, text))
}

pub(crate) fn extract_save_doc(params: &Value) -> Option<(PathBuf, Option<String>)> {
    let path = extract_doc_path(params)?;
    let text = params
        .get("text")
        .and_then(Value::as_str)
        .map(str::to_string);
    Some((path, text))
}

pub(crate) fn collect_realm_files(dir: &Path, out: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('.') || name == "target" || name == "node_modules" {
            continue;
        }
        if path.is_dir() {
            collect_realm_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("realm") {
            out.insert(normalize_path(&path));
        }
    }
}

pub(crate) fn extract_dotted_word(text: &str, offset: usize) -> String {
    let bytes = text.as_bytes();
    let pos = offset.min(bytes.len());
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.';
    let mut start = pos;
    while start > 0 && is_word(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = pos;
    while end < bytes.len() && is_word(bytes[end]) {
        end += 1;
    }
    text[start..end].to_string()
}

pub(crate) fn extract_prefix_before_cursor(text: &str, offset: usize) -> &str {
    let pos = offset.min(text.len());
    let line_start = text[..pos].rfind('\n').map(|i| i + 1).unwrap_or(0);
    &text[line_start..pos]
}

pub(crate) fn is_inside_string(text: &str, offset: usize) -> bool {
    let prefix = extract_prefix_before_cursor(text, offset);
    let mut in_str = false;
    let mut escaped = false;
    for b in prefix.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_str {
            escaped = true;
        } else if b == b'"' {
            in_str = !in_str;
        }
    }
    in_str
}

pub(crate) fn parse_duration_word(word: &str) -> Option<u64> {
    if word.len() < 2 {
        return None;
    }
    let (num_part, unit_part) = word.split_at(word.len() - 1);
    let n: u64 = num_part.parse().ok()?;
    let mult = match unit_part {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    Some(n * mult)
}

pub(crate) fn parse_client_qn(qn: &str) -> Option<(&str, &str)> {
    let rest = qn.strip_prefix("realm.")?;
    rest.split_once(".client.")
}

pub(crate) fn extract_backtick_name(msg: &str) -> Option<&str> {
    let start = msg.find('`')? + 1;
    let end = msg[start..].find('`')? + start;
    Some(&msg[start..end])
}

/// Walk backwards from `offset` to find the keyword that opened the innermost enclosing `{ ... }`.
pub(crate) fn enclosing_block_kind(text: &str, offset: usize) -> Option<String> {
    let prefix = &text[..offset.min(text.len())];
    let bytes = prefix.as_bytes();
    let mut depth = 0isize;
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b'}' => depth += 1,
            b'{' => {
                if depth == 0 {
                    // Extract the first identifier on the line containing this `{`
                    let line_start = prefix[..i].rfind('\n').map(|p| p + 1).unwrap_or(0);
                    let header = prefix[line_start..i].trim();
                    let mut words = header.split_whitespace();
                    let first = words.next()?;
                    if matches!(
                        first,
                        "required" | "alternative" | "conditional" | "disabled"
                    ) {
                        return words.next().map(str::to_string);
                    }
                    return Some(first.to_string());
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::LspServer;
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
    default_scopes  = ["roles", "offline_access"]
    optional_scopes = ["offline_access"]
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

        // 7. Completion after `role.` offers `grafana-admin`
        let updated = format!("{src}\n// role.");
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
                "position": { "line": 16, "character": 8 }
            }
        }));
        let labels: Vec<&str> = comp_res[0]["result"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|i| i["label"].as_str())
            .collect();
        assert!(labels.contains(&"grafana-admin"), "{labels:?}");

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
        // Includes role definition (tokenType 3 = enumMember, modifiers = declaration|definition = 3)
        let tuples: Vec<Vec<u64>> = sem_data
            .chunks(5)
            .map(|c| c.iter().map(|v| v.as_u64().unwrap()).collect())
            .collect();
        assert!(
            tuples.iter().any(|t| t[3] == 3 && (t[4] & 3) == 3),
            "expected enumMember definition token: {tuples:?}"
        );
        // Includes duration `14d` (tokenType 7 = number)
        assert!(
            tuples.iter().any(|t| t[3] == 7),
            "expected duration number token: {tuples:?}"
        );
        // Includes client archetype `spa` (tokenType 1 = type, modifier defaultLibrary = 8)
        assert!(
            tuples.iter().any(|t| t[3] == 1 && (t[4] & 8) == 8),
            "expected archetype type token: {tuples:?}"
        );

        // 13. Hover & semantic tokens on var types (`string`, `map(string)`) and IdP kind (`keycloak_oidc`)
        let types_uri = "file:///tmp/realmspec_lsp_types.realm";
        let types_src = "var \"url\" {\n  type = string\n}\nvar \"secrets\" {\n  type = map(string)\n}\nrealm \"r\" {\n  idp \"ext\" : keycloak_oidc {\n    issuer = \"https://idp.example\"\n  }\n}\n";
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
                "position": { "line": 1, "character": 10 }
            }
        }));
        let vt_md = var_type_hover[0]["result"]["contents"]["value"]
            .as_str()
            .unwrap();
        assert!(
            vt_md.contains("Type") && vt_md.contains("string"),
            "{vt_md}"
        );

        let idp_kind_hover = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": types_uri },
                "position": { "line": 7, "character": 16 }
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
            "expected >= 3 type semantic tokens (`string`, `map(string)`, `keycloak_oidc`), got {type_tokens}"
        );

        // 14. W101 typo diagnostic includes `codeDescription.href` & offers a preferred quick fix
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

        // 15. Ctrl+Click on broker client in `access_gate`, hover on `gate.always`, and Ctrl+Click on `client_scope`
        let gate_uri = "file:///tmp/realmspec_lsp_gate_scope.realm";
        let gate_src = r#"realm "core" {
  client "web" : spa {
    redirect       = ["https://web.example/*"]
    default_scopes = ["roles", "tenant"]
  }
  client_scope "tenant" {
    description = "Tenant scope"
  }
  access_gate {
    gate client.ledger-broker as "ledger" {
      always  = true
      grouped = false
    }
  }
}
realm "ledger" {
  idp "core" from realm.core {
    broker_client = "ledger-broker"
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
        // Go to definition on `"tenant"` (line 3, col 33) -> jumps to `client_scope "tenant"` (line 5)
        let scope_def = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 17,
            "method": "textDocument/definition",
            "params": {
                "textDocument": { "uri": gate_uri },
                "position": { "line": 3, "character": 33 }
            }
        }));
        assert_eq!(scope_def[0]["result"]["range"]["start"]["line"], 5);

        // Go to definition on `client.ledger-broker` (line 9, col 18) -> jumps to `broker_client = "ledger-broker"` (line 17)
        let broker_def = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 18,
            "method": "textDocument/definition",
            "params": {
                "textDocument": { "uri": gate_uri },
                "position": { "line": 9, "character": 18 }
            }
        }));
        assert_eq!(broker_def[0]["result"]["range"]["start"]["line"], 17);

        // Hover on `always` inside `gate ... { always = true }` (line 10, col 8) -> shows `gate.always` doc
        let always_hover = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 19,
            "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": gate_uri },
                "position": { "line": 10, "character": 8 }
            }
        }));
        let always_md = always_hover[0]["result"]["contents"]["value"]
            .as_str()
            .unwrap();
        assert!(always_md.contains("gate.always"), "{always_md}");
    }
}
