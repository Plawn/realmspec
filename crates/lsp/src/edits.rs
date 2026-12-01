use std::collections::BTreeMap;

use realmspec_source::Span;
use realmspec_syntax::format_source;
use serde_json::{Value, json};

use crate::server::LspServer;
use crate::util::*;

impl LspServer {
    pub(crate) fn handle_formatting(&self, params: &Value) -> Value {
        let Some(snap) = self.snapshot.as_ref() else {
            return json!([]);
        };
        let Some(path) = extract_doc_path(params) else {
            return json!([]);
        };
        let Some(&fid) = snap.path_to_file.get(&path) else {
            return json!([]);
        };
        let Some(file) = snap.db.get(fid) else {
            return json!([]);
        };
        let formatted = format_source(&file.text);
        if formatted == file.text {
            return json!([]);
        }
        let (end_line, end_col) = file.lines.utf16_line_col(file.text.len(), &file.text);
        json!([{
            "range": {
                "start": { "line": 0, "character": 0 },
                "end": { "line": end_line, "character": end_col }
            },
            "newText": formatted
        }])
    }

    pub(crate) fn handle_rename(&self, params: &Value) -> Value {
        let Some((fid, offset)) = self.resolve_position(params) else {
            return Value::Null;
        };
        let Some(new_name) = params.get("newName").and_then(Value::as_str) else {
            return Value::Null;
        };
        let Some(snap) = self.snapshot.as_ref() else {
            return Value::Null;
        };
        let Some(sym) = snap.program.symbols.symbol_at(fid, offset) else {
            return Value::Null;
        };

        let mut changes: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let mut all_spans = Vec::with_capacity(1 + sym.references.len());
        if !sym.def_span.is_dummy() {
            all_spans.push(sym.def_span);
        }
        all_spans.extend(sym.references.iter().copied());

        for span in all_spans {
            let Some(file) = snap.db.get(span.file) else {
                continue;
            };
            let Some(uri) = path_to_uri(&file.path) else {
                continue;
            };
            let slice = file.text.get(span.start..span.end).unwrap_or("");
            let edit_span = if slice.starts_with('"') && slice.ends_with('"') && slice.len() >= 2 {
                // Keep surrounding quotes on string definition spans like `"grafana"`
                Span::new(span.file, span.start + 1, span.end - 1)
            } else if let Some(dot_idx) = slice.rfind('.') {
                // Replace only the leaf identifier in `role.grafana-admin` or `realm.core.group.foo`
                Span::new(span.file, span.start + dot_idx + 1, span.end)
            } else {
                span
            };
            changes.entry(uri).or_default().push(json!({
                "range": span_to_lsp_range(&snap.db, edit_span),
                "newText": new_name
            }));
        }

        json!({ "changes": changes })
    }

    pub(crate) fn handle_code_action(&self, params: &Value) -> Value {
        let Some(uri) = params
            .get("textDocument")
            .and_then(|t| t.get("uri"))
            .and_then(Value::as_str)
        else {
            return json!([]);
        };
        let Some(diags) = params
            .get("context")
            .and_then(|c| c.get("diagnostics"))
            .and_then(Value::as_array)
        else {
            return json!([]);
        };

        let mut actions = Vec::new();
        for d in diags {
            let code = d.get("code").and_then(Value::as_str).unwrap_or("");
            let start_line = d
                .get("range")
                .and_then(|r| r.get("start"))
                .and_then(|s| s.get("line"))
                .and_then(Value::as_u64);
            let msg = d.get("message").and_then(Value::as_str).unwrap_or("");

            match (code, start_line) {
                ("W101", Some(_)) => {
                    // Extract suggestion from `help: did you mean `<name>`?`
                    if let Some(after) = msg.split("did you mean `").nth(1) {
                        if let Some(suggestion) = after.split('`').next() {
                            if let Some(range) = d.get("range") {
                                actions.push(json!({
                                    "title": format!("Replace with `{suggestion}`"),
                                    "kind": "quickfix",
                                    "isPreferred": true,
                                    "diagnostics": [d],
                                    "edit": {
                                        "changes": {
                                            uri: [{
                                                "range": range,
                                                "newText": suggestion
                                            }]
                                        }
                                    }
                                }));
                            }
                        }
                    }
                }
                ("I204", Some(line)) => {
                    actions.push(json!({
                        "title": "Explicitly acknowledge with `allow_admin_role_mapping = true`",
                        "kind": "quickfix",
                        "isPreferred": true,
                        "diagnostics": [d],
                        "edit": {
                            "changes": {
                                uri: [{
                                    "range": {
                                        "start": { "line": line + 1, "character": 0 },
                                        "end": { "line": line + 1, "character": 0 }
                                    },
                                    "newText": "    allow_admin_role_mapping = true\n"
                                }]
                            }
                        }
                    }));
                }
                ("W202", Some(line)) => {
                    actions.push(json!({
                        "title": "Make client confidential (`public = false`)",
                        "kind": "quickfix",
                        "diagnostics": [d],
                        "edit": {
                            "changes": {
                                uri: [{
                                    "range": {
                                        "start": { "line": line + 1, "character": 0 },
                                        "end": { "line": line + 1, "character": 0 }
                                    },
                                    "newText": "    public = false\n"
                                }]
                            }
                        }
                    }));
                }
                ("W203", Some(line)) => {
                    actions.push(json!({
                        "title": "Enable `service_accounts = true` on this client",
                        "kind": "quickfix",
                        "isPreferred": true,
                        "diagnostics": [d],
                        "edit": {
                            "changes": {
                                uri: [{
                                    "range": {
                                        "start": { "line": line + 1, "character": 0 },
                                        "end": { "line": line + 1, "character": 0 }
                                    },
                                    "newText": "    service_accounts = true\n"
                                }]
                            }
                        }
                    }));
                }
                ("W205", Some(line)) => {
                    actions.push(json!({
                        "title": "Insert `smtp { ... }` block in this realm",
                        "kind": "quickfix",
                        "isPreferred": true,
                        "diagnostics": [d],
                        "edit": {
                            "changes": {
                                uri: [{
                                    "range": {
                                        "start": { "line": line + 1, "character": 0 },
                                        "end": { "line": line + 1, "character": 0 }
                                    },
                                    "newText": "  smtp {\n    host     = \"smtp.example.com\"\n    port     = 587\n    from     = \"auth@example.com\"\n    starttls = true\n  }\n"
                                }]
                            }
                        }
                    }));
                }
                ("E206", Some(line)) => {
                    if let Some(scope) = extract_backtick_name(msg) {
                        actions.push(json!({
                            "title": format!("Create `client_scope \"{scope}\"` in this realm"),
                            "kind": "quickfix",
                            "isPreferred": true,
                            "diagnostics": [d],
                            "edit": {
                                "changes": {
                                    uri: [{
                                        "range": {
                                            "start": { "line": line, "character": 0 },
                                            "end": { "line": line, "character": 0 }
                                        },
                                        "newText": format!("  client_scope \"{scope}\" {{\n    description = \"Custom scope {scope}\"\n  }}\n\n")
                                    }]
                                }
                            }
                        }));
                    }
                }
                _ => {}
            }
        }
        Value::Array(actions)
    }
}
