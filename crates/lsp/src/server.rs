//! Language Server Protocol (LSP 3.17) server backed directly by `realmspec-source`,
//! `realmspec-syntax`, and `realmspec-hir`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use realmspec_hir::{Program, lower};
use realmspec_source::{DiagnosticBag, FileId, Severity, SourceDb, filter_diagnostics};
use realmspec_syntax::parse_file;
use serde_json::{Value, json};

use crate::semantic_tokens::{SEMANTIC_TOKEN_MODIFIERS, SEMANTIC_TOKEN_TYPES};
use crate::transport::{read_message, write_message};
use crate::util::*;

pub(crate) struct WorkspaceSnapshot {
    pub(crate) db: SourceDb,
    pub(crate) program: Program,
    pub(crate) path_to_file: BTreeMap<PathBuf, FileId>,
}

pub struct LspServer {
    root_dirs: Vec<PathBuf>,
    open_docs: BTreeMap<PathBuf, String>,
    published_uris: BTreeSet<String>,
    pub(crate) snapshot: Option<WorkspaceSnapshot>,
    shutdown_requested: bool,
}
impl Default for LspServer {
    fn default() -> Self {
        Self::new()
    }
}

impl LspServer {
    pub fn new() -> Self {
        Self {
            root_dirs: Vec::new(),
            open_docs: BTreeMap::new(),
            published_uris: BTreeSet::new(),
            snapshot: None,
            shutdown_requested: false,
        }
    }

    /// Run the LSP event loop over standard input/output.
    pub fn run_stdio(&mut self) -> io::Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        self.run(stdin.lock(), stdout.lock())
    }

    /// Generic event loop (used by stdio and unit tests).
    pub fn run<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> io::Result<()> {
        while let Some(msg) = read_message(&mut reader)? {
            let responses = self.handle_message(&msg);
            for resp in responses {
                write_message(&mut writer, &resp)?;
            }
            if msg.get("method").and_then(Value::as_str) == Some("exit") {
                break;
            }
        }
        Ok(())
    }

    /// Process a single JSON-RPC message and return zero or more outgoing messages
    /// (responses and/or server notifications such as `publishDiagnostics`).
    pub fn handle_message(&mut self, msg: &Value) -> Vec<Value> {
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let id = msg.get("id").cloned();
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => {
                self.init_roots(&params);
                let result = json!({
                    "capabilities": {
                        "textDocumentSync": {
                            "openClose": true,
                            "change": 1,
                            "save": { "includeText": true }
                        },
                        "definitionProvider": true,
                        "referencesProvider": true,
                        "hoverProvider": true,
                        "documentSymbolProvider": true,
                        "documentFormattingProvider": true,
                        "renameProvider": true,
                        "codeActionProvider": true,
                        "semanticTokensProvider": {
                            "legend": {
                                "tokenTypes": SEMANTIC_TOKEN_TYPES,
                                "tokenModifiers": SEMANTIC_TOKEN_MODIFIERS
                            },
                            "full": true
                        },
                        "completionProvider": {
                            "triggerCharacters": [".", ":", "\"", " "]
                        }
                    },
                    "serverInfo": {
                        "name": "realmspec-lsp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                });
                vec![json_response(id, result)]
            }
            "initialized" => self.rebuild_and_publish_diagnostics(),
            "shutdown" => {
                self.shutdown_requested = true;
                vec![json_response(id, Value::Null)]
            }
            "exit" => Vec::new(),

            "textDocument/didOpen" => {
                if let Some((path, text)) = extract_open_doc(&params) {
                    self.open_docs.insert(path, text);
                }
                self.rebuild_and_publish_diagnostics()
            }
            "textDocument/didChange" => {
                if let Some((path, text)) = extract_change_doc(&params) {
                    self.open_docs.insert(path, text);
                }
                self.rebuild_and_publish_diagnostics()
            }
            "textDocument/didSave" => {
                if let Some((path, Some(text))) = extract_save_doc(&params) {
                    self.open_docs.insert(path, text);
                }
                self.rebuild_and_publish_diagnostics()
            }
            "textDocument/didClose" => {
                if let Some(path) = extract_doc_path(&params) {
                    self.open_docs.remove(&path);
                }
                self.rebuild_and_publish_diagnostics()
            }
            "workspace/didChangeWatchedFiles" => self.rebuild_and_publish_diagnostics(),

            "textDocument/definition" => {
                let res = self.handle_definition(&params);
                vec![json_response(id, res)]
            }
            "textDocument/references" => {
                let res = self.handle_references(&params);
                vec![json_response(id, res)]
            }
            "textDocument/hover" => {
                let res = self.handle_hover(&params);
                vec![json_response(id, res)]
            }
            "textDocument/completion" => {
                let res = self.handle_completion(&params);
                vec![json_response(id, res)]
            }
            "textDocument/documentSymbol" => {
                let res = self.handle_document_symbols(&params);
                vec![json_response(id, res)]
            }
            "textDocument/formatting" => {
                let res = self.handle_formatting(&params);
                vec![json_response(id, res)]
            }
            "textDocument/rename" => {
                let res = self.handle_rename(&params);
                vec![json_response(id, res)]
            }
            "textDocument/codeAction" => {
                let res = self.handle_code_action(&params);
                vec![json_response(id, res)]
            }
            "textDocument/semanticTokens/full" => {
                let res = self.handle_semantic_tokens_full(&params);
                vec![json_response(id, res)]
            }
            _ => {
                if id.is_some() {
                    vec![json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": null
                    })]
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn init_roots(&mut self, params: &Value) {
        self.root_dirs.clear();
        if let Some(folders) = params.get("workspaceFolders").and_then(Value::as_array) {
            for f in folders {
                if let Some(uri) = f.get("uri").and_then(Value::as_str) {
                    if let Some(p) = uri_to_path(uri) {
                        self.root_dirs.push(p);
                    }
                }
            }
        }
        if self.root_dirs.is_empty() {
            if let Some(uri) = params.get("rootUri").and_then(Value::as_str) {
                if let Some(p) = uri_to_path(uri) {
                    self.root_dirs.push(p);
                }
            }
        }
    }

    fn rebuild_and_publish_diagnostics(&mut self) -> Vec<Value> {
        let mut all_paths: BTreeSet<PathBuf> = BTreeSet::new();
        for root in &self.root_dirs {
            collect_realm_files(root, &mut all_paths);
        }
        // Also include sibling `.realm` files in directories of open documents (great for single-folder/multi-file edits)
        for open_path in self.open_docs.keys() {
            all_paths.insert(open_path.clone());
            if let Some(parent) = open_path.parent() {
                if let Ok(entries) = fs::read_dir(parent) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("realm") {
                            all_paths.insert(normalize_path(&p));
                        }
                    }
                }
            }
        }

        let mut db = SourceDb::new();
        let mut path_to_file = BTreeMap::new();
        let mut asts = Vec::new();
        let mut diags = DiagnosticBag::new();

        for path in all_paths {
            let text = if let Some(buf) = self.open_docs.get(&path) {
                buf.clone()
            } else if let Ok(disk) = fs::read_to_string(&path) {
                disk
            } else {
                continue;
            };
            let fid = db.add_file(&path, text);
            path_to_file.insert(path, fid);
            if let Some(parsed) = parse_file(&db, fid) {
                diags.extend(parsed.diagnostics);
                asts.push(parsed.ast);
            }
        }

        let lowered = lower(&asts);
        diags.extend(lowered.diagnostics.items().iter().cloned());
        let diags = filter_diagnostics(&db, diags, &[]);

        // Group diagnostics by URI
        let mut per_uri: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for file in db.files() {
            if let Some(uri) = path_to_uri(&file.path) {
                per_uri.entry(uri).or_default();
            }
        }

        for diag in diags.items() {
            if diag.primary_span.is_dummy() {
                continue;
            }
            let Some(file) = db.get(diag.primary_span.file) else {
                continue;
            };
            let Some(uri) = path_to_uri(&file.path) else {
                continue;
            };
            let range = span_to_lsp_range(&db, diag.primary_span);
            let severity = match diag.severity {
                Severity::Error => 1,
                Severity::Warning => 2,
                Severity::Info => 3,
            };
            let mut message = diag.message.clone();
            if let Some(help) = &diag.help {
                message.push_str(&format!("\nhelp: {help}"));
            }
            let related: Vec<Value> = diag
                .labels
                .iter()
                .filter(|l| !l.span.is_dummy() && !l.is_primary)
                .filter_map(|l| {
                    let lf = db.get(l.span.file)?;
                    let luri = path_to_uri(&lf.path)?;
                    Some(json!({
                        "location": {
                            "uri": luri,
                            "range": span_to_lsp_range(&db, l.span)
                        },
                        "message": l.message
                    }))
                })
                .collect();

            let mut item = json!({
                "range": range,
                "severity": severity,
                "code": diag.code,
                "codeDescription": {
                    "href": format!(
                        "https://plawn.github.io/realmspec/diagnostics.html#{}",
                        diag.code.to_ascii_lowercase()
                    )
                },
                "source": "realmspec",
                "message": message
            });
            if !related.is_empty() {
                item["relatedInformation"] = Value::Array(related);
            }
            per_uri.entry(uri).or_default().push(item);
        }

        // Clear diagnostics for previously published URIs no longer present
        let mut notifications = Vec::new();
        for old_uri in self.published_uris.clone() {
            if !per_uri.contains_key(&old_uri) {
                notifications.push(json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": { "uri": old_uri, "diagnostics": [] }
                }));
                self.published_uris.remove(&old_uri);
            }
        }
        for (uri, list) in per_uri {
            self.published_uris.insert(uri.clone());
            notifications.push(json!({
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": { "uri": uri, "diagnostics": list }
            }));
        }

        self.snapshot = Some(WorkspaceSnapshot {
            db,
            program: lowered.program,
            path_to_file,
        });

        notifications
    }

    pub(crate) fn resolve_position(&self, params: &Value) -> Option<(FileId, usize)> {
        let snap = self.snapshot.as_ref()?;
        let path = extract_doc_path(params)?;
        let fid = *snap.path_to_file.get(&path)?;
        let file = snap.db.get(fid)?;
        let pos = params.get("position")?;
        let line = pos.get("line")?.as_u64()? as u32;
        let character = pos.get("character")?.as_u64()? as u32;
        let offset = file.lines.offset_of_utf16(line, character, &file.text);
        Some((fid, offset))
    }
}
