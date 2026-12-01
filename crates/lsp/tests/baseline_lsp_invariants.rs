use std::fs;
use std::path::PathBuf;

use realmspec_hir::{DOCUMENTED_BLOCKS, specs_for_block};
use realmspec_lsp::LspServer;
use realmspec_source::{FileId, LineIndex};
use realmspec_syntax::token::{TokenKind, lex};
use serde_json::{Value, json};
use url::Url;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Structural invariant test over the entire real `baseline/config/*.realm` workspace:
/// - EVERY dotted reference (`var.*`, `role.*`, `client.*`, `group.*`, `flow.*`, `realm.*`)
///   must resolve to a non-null `textDocument/definition` AND `textDocument/hover`.
/// - EVERY attribute assignment key (`ident =` / `+=` outside `(...)` call args)
///   must return a non-null `textDocument/hover`.
/// - `textDocument/semanticTokens/full` must return valid non-empty 5-u32 tuples for every file.
#[test]
fn baseline_workspace_lsp_definition_hover_and_semantic_tokens_invariants() {
    let cfg_dir = repo_root().join("baseline").join("config");
    let root_uri = Url::from_directory_path(&cfg_dir).unwrap().to_string();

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

    let mut files: Vec<PathBuf> = fs::read_dir(&cfg_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("realm"))
        .collect();
    files.sort();
    assert_eq!(files.len(), 4);

    let mut req_id = 10u64;
    let mut checked_refs = 0usize;
    let mut checked_attrs = 0usize;

    for path in files {
        let text = fs::read_to_string(&path).unwrap();
        let uri = Url::from_file_path(&path).unwrap().to_string();
        let lines = LineIndex::new(&text);
        let (tokens, lex_diags) = lex(FileId(0), &text);
        assert!(lex_diags.is_empty(), "{path:?}: {lex_diags:?}");

        // 1. Semantic tokens must be valid non-empty 5-u32 tuples
        req_id += 1;
        let sem = server.handle_message(&json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "textDocument/semanticTokens/full",
            "params": { "textDocument": { "uri": uri } }
        }));
        let data = sem[0]["result"]["data"].as_array().unwrap();
        assert!(
            !data.is_empty(),
            "no semantic tokens for {}",
            path.display()
        );
        assert_eq!(data.len() % 5, 0);

        // Track paren depth so we skip named call args like `role = required_role` inside `(...)`
        let mut paren_depth = 0usize;
        let mut i = 0usize;
        while i < tokens.len() {
            match &tokens[i].kind {
                TokenKind::LParen => paren_depth += 1,
                TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
                TokenKind::Ident(ident) => {
                    // Dotted reference: `var.x`, `role.x`, `client.x`, `group.x`, `flow.x`, `realm.x`
                    if matches!(
                        ident.as_str(),
                        "var" | "role" | "client" | "group" | "flow" | "realm"
                    ) && matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Dot))
                    {
                        if let Some(target_tok) = tokens.get(i + 2) {
                            let (line, col) = lines.utf16_line_col(target_tok.span.start, &text);
                            req_id += 1;
                            let def = server.handle_message(&json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": "textDocument/definition",
                                "params": {
                                    "textDocument": { "uri": uri },
                                    "position": { "line": line, "character": col }
                                }
                            }));
                            assert!(
                                !def[0]["result"].is_null(),
                                "Ctrl+Click (definition) returned null for `{ident}.*` at {}:{}:{}",
                                path.display(),
                                line + 1,
                                col + 1
                            );

                            req_id += 1;
                            let hov = server.handle_message(&json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": "textDocument/hover",
                                "params": {
                                    "textDocument": { "uri": uri },
                                    "position": { "line": line, "character": col }
                                }
                            }));
                            assert!(
                                !hov[0]["result"].is_null(),
                                "hover returned null for `{ident}.*` at {}:{}:{}",
                                path.display(),
                                line + 1,
                                col + 1
                            );
                            checked_refs += 1;
                        }
                    }

                    // Attribute assignment key: `ident =` or `ident +=` outside `(...)`
                    if paren_depth == 0
                        && matches!(
                            tokens.get(i + 1).map(|t| &t.kind),
                            Some(TokenKind::Eq | TokenKind::PlusEq)
                        )
                    {
                        let (line, col) = lines.utf16_line_col(tokens[i].span.start, &text);
                        req_id += 1;
                        let hov = server.handle_message(&json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "method": "textDocument/hover",
                            "params": {
                                "textDocument": { "uri": uri },
                                "position": { "line": line, "character": col }
                            }
                        }));
                        assert!(
                            !hov[0]["result"].is_null(),
                            "hover returned null for attribute `{ident}` at {}:{}:{}",
                            path.display(),
                            line + 1,
                            col + 1
                        );
                        checked_attrs += 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    assert!(
        checked_refs >= 20,
        "expected >= 20 checked refs, got {checked_refs}"
    );
    assert!(
        checked_attrs >= 80,
        "expected >= 80 checked attrs, got {checked_attrs}"
    );
}

/// TextMate grammar structural invariants:
/// - Valid JSON & all internal `#include` targets exist in `repository`.
/// - `#namespaces` precedes `#keywords` so `client.foo` isn't eaten by `keywords`.
/// - Zero variable-length lookbehinds (`(?<=...*|+?)`), which Oniguruma rejects silently.
#[test]
fn textmate_grammar_invariants() {
    let grammar_path = repo_root()
        .join("editors")
        .join("vscode")
        .join("syntaxes")
        .join("realmspec.tmLanguage.json");
    let raw = fs::read_to_string(&grammar_path).unwrap();
    let json: Value = serde_json::from_str(&raw).unwrap();

    // 1. `#namespaces` must come before `#keywords` in top-level patterns
    let patterns = json["patterns"].as_array().unwrap();
    let ns_pos = patterns
        .iter()
        .position(|p| p["include"] == "#namespaces")
        .expect("#namespaces must be in patterns");
    let kw_pos = patterns
        .iter()
        .position(|p| p["include"] == "#keywords")
        .expect("#keywords must be in patterns");
    assert!(
        ns_pos < kw_pos,
        "#namespaces (idx {ns_pos}) must precede #keywords (idx {kw_pos})"
    );

    // 2. All internal `#<rule>` includes must exist in `repository`, and no regex may use
    //    variable-length lookbehinds (unsupported by VS Code's Oniguruma engine).
    let repo = json["repository"].as_object().unwrap();
    fn visit(val: &Value, repo: &serde_json::Map<String, Value>) {
        match val {
            Value::Object(map) => {
                if let Some(inc) = map.get("include").and_then(Value::as_str) {
                    if let Some(rule) = inc.strip_prefix('#') {
                        assert!(
                            repo.contains_key(rule),
                            "TextMate include `#{rule}` missing from `repository`"
                        );
                    }
                }
                for key in ["match", "begin", "end"] {
                    if let Some(re) = map.get(key).and_then(Value::as_str) {
                        assert_no_variable_length_lookbehind(re);
                    }
                }
                for v in map.values() {
                    visit(v, repo);
                }
            }
            Value::Array(arr) => {
                for v in arr {
                    visit(v, repo);
                }
            }
            _ => {}
        }
    }
    visit(&json, repo);
}

fn assert_no_variable_length_lookbehind(pattern: &str) {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if &bytes[i..i + 3] == b"(?<" && (bytes[i + 3] == b'=' || bytes[i + 3] == b'!') {
            // Scan to matching `)` of this lookbehind
            let start = i;
            let mut depth = 1usize;
            let mut j = i + 4;
            let mut escaped = false;
            while j < bytes.len() && depth > 0 {
                if escaped {
                    escaped = false;
                } else if bytes[j] == b'\\' {
                    escaped = true;
                } else if bytes[j] == b'(' {
                    depth += 1;
                } else if bytes[j] == b')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if matches!(bytes[j], b'*' | b'+' | b'?') {
                    panic!(
                        "variable-length lookbehind unsupported by Oniguruma in `{}`",
                        &pattern[start..=j.min(pattern.len() - 1)]
                    );
                }
                j += 1;
            }
            i = j;
        }
        i += 1;
    }
}

/// Every documented block in `DOCUMENTED_BLOCKS` must return non-empty `AttrSpec`s.
#[test]
fn all_documented_blocks_have_specs() {
    for &block in DOCUMENTED_BLOCKS {
        let specs = specs_for_block(block).unwrap_or_else(|| {
            panic!("block `{block}` in DOCUMENTED_BLOCKS missing from specs_for_block")
        });
        assert!(!specs.is_empty(), "block `{block}` has empty SPECS");
        for spec in specs {
            assert!(!spec.canonical.is_empty());
            assert!(
                !spec.doc.is_empty(),
                "empty doc for `{block}.{}`",
                spec.canonical
            );
        }
    }
}
