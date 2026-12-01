//! Model Context Protocol (MCP) stdio JSON-RPC 2.0 server (`realmspec mcp`).
//!
//! Exposes RealmSpec compiler capabilities (`check`, `build`, `fmt`, `schema`, `inspect`)
//! as structured MCP tools for AI coding agents and IDE assistants.

use std::io::{self, BufRead, Write};
use std::path::Path;

use realmspec_codegen_hcl::emit;
use realmspec_hir::lower;
use realmspec_source::{DiagnosticBag, SourceDb, filter_diagnostics};
use realmspec_syntax::{format_source, parse_file};
use serde_json::{Value, json};

use crate::load_and_compile;
use crate::schema::{build_schema_json, render_schema_markdown};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

pub struct McpServer;

impl McpServer {
    pub fn run_stdio() -> io::Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        Self::run(stdin.lock(), stdout.lock())
    }

    pub fn run<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let msg: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") }
                    });
                    writeln!(writer, "{err}")?;
                    writer.flush()?;
                    continue;
                }
            };
            if let Some(resp) = Self::handle_message(&msg) {
                writeln!(writer, "{resp}")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    pub fn handle_message(msg: &Value) -> Option<Value> {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = msg.get("id").cloned();
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => Some(ok_response(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "realmspec",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )),
            "notifications/initialized" | "notifications/cancelled" => None,
            "ping" => Some(ok_response(id, json!({}))),
            "tools/list" => Some(ok_response(id, json!({ "tools": tool_definitions() }))),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let result = dispatch_tool(name, &args);
                Some(ok_response(id, result))
            }
            _ => id.map(|req_id| {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": format!("method not found: {method}")
                    }
                })
            }),
        }
    }
}

fn ok_response(id: Option<Value>, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "realmspec_check",
            "description": "Parse, resolve, and lint RealmSpec (.realm) source code or a file/directory path. Returns structured diagnostics (E1xx/E2xx/W1xx/W2xx/I204) and symbol counts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to a .realm file or directory containing .realm files" },
                    "source": { "type": "string", "description": "Inline RealmSpec source text (alternative to `path`)" },
                    "deny_warnings": { "type": "boolean", "description": "Treat warnings as check failure (default false)" }
                }
            }
        },
        {
            "name": "realmspec_build",
            "description": "Compile RealmSpec (.realm) source or path into deterministic OpenTofu/Terraform HCL (*.gen.tf files, one per realm). Returns generated files in memory without modifying disk.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to a .realm file or directory" },
                    "source": { "type": "string", "description": "Inline RealmSpec source text (alternative to `path`)" }
                }
            }
        },
        {
            "name": "realmspec_fmt",
            "description": "Format RealmSpec (.realm) source code canonically (preserving comments and balanced `hcl { ... }` blocks).",
            "inputSchema": {
                "type": "object",
                "required": ["source"],
                "properties": {
                    "source": { "type": "string", "description": "RealmSpec source text to format" }
                }
            }
        },
        {
            "name": "realmspec_schema",
            "description": "Return the live RealmSpec DSL schema (typed block attributes + aliases, client archetypes, authenticators, built-in OIDC scopes, and static lints).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "block": { "type": "string", "description": "Optional block keyword filter (e.g. `client`, `smtp`, `idp`, `realm`)" },
                    "format": { "type": "string", "enum": ["markdown", "json"], "description": "Output format (default `markdown`)" }
                }
            }
        },
        {
            "name": "realmspec_inspect",
            "description": "Inspect the resolved symbol table (definitions & reference counts) of a RealmSpec project or inline source.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Path to a .realm file or directory" },
                    "source": { "type": "string", "description": "Inline RealmSpec source text (alternative to `path`)" }
                }
            }
        }
    ])
}

fn dispatch_tool(name: &str, args: &Value) -> Value {
    match name {
        "realmspec_check" => tool_check(args),
        "realmspec_build" => tool_build(args),
        "realmspec_fmt" => tool_fmt(args),
        "realmspec_schema" => tool_schema(args),
        "realmspec_inspect" => tool_inspect(args),
        other => tool_error(format!("unknown tool `{other}`")),
    }
}

fn compile_from_args(
    args: &Value,
) -> Result<(SourceDb, realmspec_hir::Program, DiagnosticBag), String> {
    if let Some(src) = args.get("source").and_then(Value::as_str) {
        let mut db = SourceDb::new();
        let fid = db.add_file("<inline>.realm", src);
        let mut diags = DiagnosticBag::new();
        let mut asts = Vec::new();
        if let Some(parsed) = parse_file(&db, fid) {
            diags.extend(parsed.diagnostics);
            asts.push(parsed.ast);
        }
        let lowered = lower(&asts);
        diags.extend(lowered.diagnostics.items().iter().cloned());
        let diags = filter_diagnostics(&db, diags, &[]);
        return Ok((db, lowered.program, diags));
    }
    if let Some(path) = args.get("path").and_then(Value::as_str) {
        let (db, _asts, prog, diags) = load_and_compile(Path::new(path), &[])?;
        return Ok((db, prog, diags));
    }
    Err("expected either `path` or `source` argument".to_string())
}

fn format_diagnostics_json(db: &SourceDb, diags: &DiagnosticBag) -> Vec<Value> {
    diags
        .items()
        .iter()
        .map(|d| {
            let loc = db.get(d.primary_span.file).map(|f| {
                let start = f.lines.line_col(d.primary_span.start);
                let end = f.lines.line_col(d.primary_span.end);
                (
                    f.path.display().to_string(),
                    start.line + 1,
                    start.col + 1,
                    end.line + 1,
                    end.col + 1,
                )
            });
            json!({
                "code": d.code,
                "severity": d.severity.to_string(),
                "message": d.message,
                "help": d.help,
                "file": loc.as_ref().map(|l| &l.0),
                "line": loc.as_ref().map(|l| l.1),
                "column": loc.as_ref().map(|l| l.2),
                "end_line": loc.as_ref().map(|l| l.3),
                "end_column": loc.as_ref().map(|l| l.4),
            })
        })
        .collect()
}

fn tool_check(args: &Value) -> Value {
    let deny_warnings = args
        .get("deny_warnings")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (db, program, diags) = match compile_from_args(args) {
        Ok(res) => res,
        Err(e) => return tool_error(e),
    };
    let failed = diags.has_errors() || (deny_warnings && diags.warning_count() > 0);
    let payload = json!({
        "ok": !failed,
        "files": db.files().len(),
        "realms": program.realms.len(),
        "symbols": program.symbols.symbols.len(),
        "errors": diags.error_count(),
        "warnings": diags.warning_count(),
        "diagnostics": format_diagnostics_json(&db, &diags),
    });
    tool_ok(serde_json::to_string_pretty(&payload).unwrap(), failed)
}

fn tool_build(args: &Value) -> Value {
    let (db, program, diags) = match compile_from_args(args) {
        Ok(res) => res,
        Err(e) => return tool_error(e),
    };
    if diags.has_errors() {
        let payload = json!({
            "ok": false,
            "errors": diags.error_count(),
            "diagnostics": format_diagnostics_json(&db, &diags),
        });
        return tool_ok(serde_json::to_string_pretty(&payload).unwrap(), true);
    }
    let generated = emit(&program);
    let payload = json!({
        "ok": true,
        "realms": program.realms.len(),
        "warnings": diags.warning_count(),
        "diagnostics": format_diagnostics_json(&db, &diags),
        "files": generated.files,
    });
    tool_ok(serde_json::to_string_pretty(&payload).unwrap(), false)
}

fn tool_fmt(args: &Value) -> Value {
    let Some(source) = args.get("source").and_then(Value::as_str) else {
        return tool_error("missing required `source` string argument".to_string());
    };
    tool_ok(format_source(source), false)
}

fn tool_schema(args: &Value) -> Value {
    let block = args.get("block").and_then(Value::as_str);
    let format = args
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or("markdown");
    let text = match format {
        "json" => serde_json::to_string_pretty(&build_schema_json(block)).unwrap(),
        _ => render_schema_markdown(block),
    };
    tool_ok(text, false)
}

fn tool_inspect(args: &Value) -> Value {
    let (db, program, diags) = match compile_from_args(args) {
        Ok(res) => res,
        Err(e) => return tool_error(e),
    };
    let symbols: Vec<Value> = program
        .symbols
        .symbols
        .iter()
        .map(|s| {
            let loc = db.get(s.def_span.file).map(|f| {
                let lc = f.lines.line_col(s.def_span.start);
                format!("{}:{}:{}", f.path.display(), lc.line + 1, lc.col + 1)
            });
            json!({
                "kind": format!("{:?}", s.kind),
                "qualified_name": s.qualified_name,
                "location": loc,
                "references": s.references.len(),
                "doc": s.doc,
            })
        })
        .collect();
    let payload = json!({
        "ok": !diags.has_errors(),
        "realms": program.realms.keys().map(|r| r.as_str()).collect::<Vec<_>>(),
        "symbols": symbols,
    });
    tool_ok(
        serde_json::to_string_pretty(&payload).unwrap(),
        diags.has_errors(),
    )
}

fn tool_ok(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn tool_error(msg: String) -> Value {
    tool_ok(msg, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_lifecycle_and_tools() {
        let init = McpServer::handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .unwrap();
        assert_eq!(init["result"]["serverInfo"]["name"], "realmspec");

        let list = McpServer::handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }))
        .unwrap();
        let names: Vec<&str> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(names.contains(&"realmspec_check"));
        assert!(names.contains(&"realmspec_build"));
        assert!(names.contains(&"realmspec_fmt"));
        assert!(names.contains(&"realmspec_schema"));
        assert!(names.contains(&"realmspec_inspect"));

        // realmspec_check catches W101 typo with Levenshtein help
        let check = McpServer::handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "realmspec_check",
                "arguments": {
                    "source": "realm \"demo\" {\n  smtp {\n    host = \"mail.example.com\"\n    from = \"a@b.c\"\n    strttls = true\n  }\n}\n",
                    "deny_warnings": true
                }
            }
        }))
        .unwrap();
        assert_eq!(check["result"]["isError"], true);
        let text = check["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("W101"), "{text}");
        assert!(text.contains("starttls"), "{text}");

        // realmspec_build generates demo.gen.tf in memory
        let build = McpServer::handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "realmspec_build",
                "arguments": {
                    "source": "realm \"demo\" {\n  display_name = \"Demo\"\n}\n"
                }
            }
        }))
        .unwrap();
        assert_eq!(build["result"]["isError"], false);
        let btext = build["result"]["content"][0]["text"].as_str().unwrap();
        assert!(btext.contains("demo.gen.tf"), "{btext}");
        assert!(btext.contains("keycloak_realm"), "{btext}");

        // realmspec_schema block filter returns smtp AttrSpecs
        let schema = McpServer::handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "realmspec_schema",
                "arguments": { "block": "smtp", "format": "json" }
            }
        }))
        .unwrap();
        let stext = schema["result"]["content"][0]["text"].as_str().unwrap();
        assert!(stext.contains("\"starttls\""), "{stext}");

        // realmspec_fmt formats inline source
        let fmt = McpServer::handle_message(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "realmspec_fmt",
                "arguments": { "source": "realm \"demo\" {\n  enabled=true\n}\n" }
            }
        }))
        .unwrap();
        assert_eq!(
            fmt["result"]["content"][0]["text"].as_str().unwrap(),
            "realm \"demo\" {\n  enabled = true\n}\n"
        );
    }
}
