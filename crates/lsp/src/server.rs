//! Language Server Protocol (LSP 3.17) server backed directly by `realmspec-source`,
//! `realmspec-syntax`, and `realmspec-hir`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use realmspec_hir::{Program, lower};
use realmspec_source::{DiagnosticBag, FileId, SourceDb, collect_realm_files, filter_diagnostics};
use realmspec_syntax::ast::FileAst;
use realmspec_syntax::parse_file;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::protocol::*;
use crate::semantic_tokens::{SEMANTIC_TOKEN_MODIFIERS, SEMANTIC_TOKEN_TYPES};
use crate::util::{normalize_path, path_to_uri, span_to_lsp_range, uri_to_path};

pub(crate) struct WorkspaceSnapshot {
    pub(crate) db: SourceDb,
    pub(crate) asts: BTreeMap<FileId, FileAst>,
    pub(crate) program: Program,
    pub(crate) path_to_file: BTreeMap<PathBuf, FileId>,
}

pub struct LspServer {
    root_dirs: Vec<PathBuf>,
    /// Open editor buffers (take precedence over disk contents).
    open_docs: BTreeMap<PathBuf, String>,
    /// Cached `.realm` files discovered on disk (refreshed on open/save/close/watchedFiles, NOT on every keystroke).
    disk_files: BTreeMap<PathBuf, String>,
    published_uris: BTreeSet<Url>,
    pub(crate) snapshot: Option<WorkspaceSnapshot>,
    pub(crate) snippet_support: bool,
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
            disk_files: BTreeMap::new(),
            published_uris: BTreeSet::new(),
            snapshot: None,
            snippet_support: true,
            shutdown_requested: false,
        }
    }

    /// Run the LSP event loop over standard input/output.
    pub fn run_stdio(&mut self) -> io::Result<()> {
        let stdin = io::stdin();
        let stdout = io::stdout();
        self.run(stdin.lock(), stdout.lock())
    }

    /// Generic event loop over LSP Content-Length framing (powered by `lsp-server`).
    pub fn run<R: BufRead, W: Write>(&mut self, mut reader: R, mut writer: W) -> io::Result<()> {
        while let Some(msg) = Message::read(&mut reader)? {
            let is_exit = matches!(&msg, Message::Notification(n) if n.method == "exit");
            let raw = serde_json::to_value(&msg)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            for resp_val in self.handle_message(&raw) {
                let out_msg: Message = serde_json::from_value(resp_val)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                out_msg.write(&mut writer)?;
            }
            if is_exit {
                break;
            }
        }
        Ok(())
    }

    /// Process a single JSON-RPC 2.0 message and return zero or more outgoing messages.
    pub fn handle_message(&mut self, raw: &Value) -> Vec<Value> {
        let (id, method, params) = match serde_json::from_value::<Message>(raw.clone()) {
            Ok(Message::Request(req)) => (Some(req.id), req.method, req.params),
            Ok(Message::Notification(n)) => (None, n.method, n.params),
            Ok(Message::Response(_)) | Err(_) => {
                let id = raw
                    .get("id")
                    .and_then(|v| serde_json::from_value::<RequestId>(v.clone()).ok())
                    .unwrap_or_else(|| RequestId::from(0));
                return vec![err_response(
                    id,
                    ErrorCode::InvalidRequest,
                    "invalid JSON-RPC 2.0 message",
                )];
            }
        };

        if self.shutdown_requested && method != "exit" {
            return id
                .map(|id| {
                    vec![err_response(
                        id,
                        ErrorCode::InvalidRequest,
                        "server is shutting down; only `exit` notification is allowed",
                    )]
                })
                .unwrap_or_default();
        }

        match method.as_str() {
            "initialize" => {
                let mut raw_params = params;
                let has_caps = raw_params.get("capabilities").is_some();
                if let Some(obj) = raw_params.as_object_mut() {
                    obj.entry("capabilities")
                        .or_insert_with(|| serde_json::json!({}));
                }
                let params: InitializeParams =
                    serde_json::from_value(raw_params).unwrap_or_default();
                self.init_roots(params, has_caps);
                let result = InitializeResult {
                    capabilities: ServerCapabilities {
                        text_document_sync: Some(TextDocumentSyncCapability::Options(
                            TextDocumentSyncOptions {
                                open_close: Some(true),
                                change: Some(TextDocumentSyncKind::FULL),
                                save: Some(TextDocumentSyncSaveOptions::SaveOptions(SaveOptions {
                                    include_text: Some(true),
                                })),
                                ..Default::default()
                            },
                        )),
                        definition_provider: Some(OneOf::Left(true)),
                        references_provider: Some(OneOf::Left(true)),
                        hover_provider: Some(HoverProviderCapability::Simple(true)),
                        document_symbol_provider: Some(OneOf::Left(true)),
                        document_formatting_provider: Some(OneOf::Left(true)),
                        rename_provider: Some(OneOf::Left(true)),
                        code_action_provider: Some(CodeActionProviderCapability::Simple(true)),
                        semantic_tokens_provider: Some(
                            SemanticTokensServerCapabilities::SemanticTokensOptions(
                                SemanticTokensOptions {
                                    legend: SemanticTokensLegend {
                                        token_types: SEMANTIC_TOKEN_TYPES
                                            .iter()
                                            .map(|&s| SemanticTokenType::new(s))
                                            .collect(),
                                        token_modifiers: SEMANTIC_TOKEN_MODIFIERS
                                            .iter()
                                            .map(|&s| SemanticTokenModifier::new(s))
                                            .collect(),
                                    },
                                    full: Some(SemanticTokensFullOptions::Bool(true)),
                                    ..Default::default()
                                },
                            ),
                        ),
                        completion_provider: Some(CompletionOptions {
                            trigger_characters: Some(
                                [".", ":", "\"", " ", "[", "("]
                                    .iter()
                                    .map(|s| (*s).to_string())
                                    .collect(),
                            ),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    server_info: Some(ServerInfo {
                        name: "realmspec-lsp".to_string(),
                        version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    }),
                };
                vec![ok_response(id, result)]
            }
            "initialized" => {
                self.refresh_disk_files();
                self.rebuild_and_publish_diagnostics()
            }
            "shutdown" => {
                self.shutdown_requested = true;
                vec![ok_response(id, Value::Null)]
            }
            "exit" => Vec::new(),

            "textDocument/didOpen" => {
                if let Ok(p) = serde_json::from_value::<DidOpenTextDocumentParams>(params) {
                    if let Some(path) = uri_to_path(&p.text_document.uri) {
                        self.open_docs.insert(path.clone(), p.text_document.text);
                        self.scan_sibling_dir(&path);
                    }
                }
                self.rebuild_and_publish_diagnostics()
            }
            "textDocument/didChange" => {
                if let Ok(p) = serde_json::from_value::<DidChangeTextDocumentParams>(params) {
                    if let (Some(path), Some(last)) = (
                        uri_to_path(&p.text_document.uri),
                        p.content_changes.into_iter().last(),
                    ) {
                        self.open_docs.insert(path, last.text);
                    }
                }
                self.rebuild_and_publish_diagnostics()
            }
            "textDocument/didSave" => {
                if let Ok(p) = serde_json::from_value::<DidSaveTextDocumentParams>(params) {
                    if let Some(path) = uri_to_path(&p.text_document.uri) {
                        if let Some(text) = p.text {
                            self.open_docs.insert(path.clone(), text.clone());
                            self.disk_files.insert(path, text);
                        } else if let Ok(disk) = fs::read_to_string(&path) {
                            self.disk_files.insert(path, disk);
                        }
                    }
                }
                self.rebuild_and_publish_diagnostics()
            }
            "textDocument/didClose" => {
                if let Ok(p) = serde_json::from_value::<DidCloseTextDocumentParams>(params) {
                    if let Some(path) = uri_to_path(&p.text_document.uri) {
                        self.open_docs.remove(&path);
                        match fs::read_to_string(&path) {
                            Ok(disk) => {
                                self.disk_files.insert(path, disk);
                            }
                            Err(_) => {
                                self.disk_files.remove(&path);
                            }
                        }
                    }
                }
                self.rebuild_and_publish_diagnostics()
            }
            "workspace/didChangeWatchedFiles" => {
                self.refresh_disk_files();
                self.rebuild_and_publish_diagnostics()
            }

            "textDocument/definition" => {
                dispatch_request(id, params, |p| self.handle_definition(&p))
            }
            "textDocument/references" => {
                dispatch_request(id, params, |p| self.handle_references(&p))
            }
            "textDocument/hover" => dispatch_request(id, params, |p| self.handle_hover(&p)),
            "textDocument/completion" => {
                dispatch_request(id, params, |p| self.handle_completion(&p))
            }
            "textDocument/documentSymbol" => {
                dispatch_request(id, params, |p| self.handle_document_symbols(&p))
            }
            "textDocument/formatting" => {
                dispatch_request(id, params, |p| self.handle_formatting(&p))
            }
            "textDocument/rename" => dispatch_request(id, params, |p| self.handle_rename(&p)),
            "textDocument/codeAction" => {
                let mut params = params;
                if let Some(obj) = params.as_object_mut() {
                    obj.entry("range")
                        .or_insert_with(|| serde_json::to_value(Range::default()).unwrap());
                }
                dispatch_request(id, params, |p| self.handle_code_action(&p))
            }
            "textDocument/semanticTokens/full" => {
                dispatch_request(id, params, |p| self.handle_semantic_tokens_full(&p))
            }
            other => id
                .map(|id| {
                    vec![err_response(
                        id,
                        ErrorCode::MethodNotFound,
                        format!("method not found: {other}"),
                    )]
                })
                .unwrap_or_default(),
        }
    }

    #[allow(deprecated)]
    fn init_roots(&mut self, params: InitializeParams, has_caps: bool) {
        self.snippet_support = if !has_caps {
            true
        } else {
            params
                .capabilities
                .text_document
                .and_then(|td| td.completion)
                .and_then(|c| c.completion_item)
                .and_then(|ci| ci.snippet_support)
                .unwrap_or(false)
        };
        self.root_dirs.clear();
        if let Some(folders) = params.workspace_folders {
            for f in folders {
                if let Some(p) = uri_to_path(&f.uri) {
                    self.root_dirs.push(p);
                }
            }
        }
        if self.root_dirs.is_empty() {
            if let Some(uri) = params.root_uri {
                if let Some(p) = uri_to_path(&uri) {
                    self.root_dirs.push(p);
                }
            }
        }
    }

    fn refresh_disk_files(&mut self) {
        self.disk_files.clear();
        for root in &self.root_dirs {
            if let Ok(paths) = collect_realm_files(root) {
                for raw_path in paths {
                    let norm = normalize_path(&raw_path);
                    if let Ok(text) = fs::read_to_string(&norm) {
                        self.disk_files.insert(norm, text);
                    }
                }
            }
        }
        let open_paths: Vec<PathBuf> = self.open_docs.keys().cloned().collect();
        for open_path in open_paths {
            self.scan_sibling_dir(&open_path);
        }
    }

    fn scan_sibling_dir(&mut self, open_path: &std::path::Path) {
        if let Some(parent) = open_path.parent() {
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("realm") {
                        let norm = normalize_path(&p);
                        if let std::collections::btree_map::Entry::Vacant(e) =
                            self.disk_files.entry(norm)
                        {
                            if let Ok(text) = fs::read_to_string(e.key()) {
                                e.insert(text);
                            }
                        }
                    }
                }
            }
        }
    }

    fn rebuild_and_publish_diagnostics(&mut self) -> Vec<Value> {
        let mut all_paths: BTreeSet<PathBuf> = self.disk_files.keys().cloned().collect();
        all_paths.extend(self.open_docs.keys().cloned());

        let mut db = SourceDb::new();
        let mut path_to_file = BTreeMap::new();
        let mut asts = Vec::new();
        let mut ast_by_file = BTreeMap::new();
        let mut diags = DiagnosticBag::new();

        for path in all_paths {
            let Some(text) = self
                .open_docs
                .get(&path)
                .or_else(|| self.disk_files.get(&path))
                .cloned()
            else {
                continue;
            };
            let fid = db.add_file(&path, text);
            path_to_file.insert(path, fid);
            if let Some(parsed) = parse_file(&db, fid) {
                diags.extend(parsed.diagnostics);
                ast_by_file.insert(fid, parsed.ast.clone());
                asts.push(parsed.ast);
            }
        }

        let lowered = lower(&asts);
        diags.extend(lowered.diagnostics.items().iter().cloned());
        let diags = filter_diagnostics(&db, diags, &[]);

        // Group diagnostics by URI
        let mut per_uri: BTreeMap<Url, Vec<LspDiagnostic>> = BTreeMap::new();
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
            let mut message = diag.message.clone();
            if let Some(help) = &diag.help {
                message.push_str(&format!("\nhelp: {help}"));
            }
            let related_information: Vec<DiagnosticRelatedInformation> = diag
                .labels
                .iter()
                .filter(|l| !l.span.is_dummy() && !l.is_primary)
                .filter_map(|l| {
                    let lf = db.get(l.span.file)?;
                    let luri = path_to_uri(&lf.path)?;
                    Some(DiagnosticRelatedInformation {
                        location: Location {
                            uri: luri,
                            range: span_to_lsp_range(&db, l.span),
                        },
                        message: l.message.clone(),
                    })
                })
                .collect();

            per_uri.entry(uri).or_default().push(LspDiagnostic {
                range,
                severity: Some(diag_severity(diag.severity)),
                code: Some(NumberOrString::String(diag.code.to_string())),
                code_description: Url::parse(&format!(
                    "https://plawn.github.io/realmspec/diagnostics.html#{}",
                    diag.code.to_ascii_lowercase()
                ))
                .ok()
                .map(|href| CodeDescription { href }),
                source: Some("realmspec".to_string()),
                message,
                related_information: (!related_information.is_empty())
                    .then_some(related_information),
                tags: None,
                data: diag
                    .fix
                    .as_ref()
                    .and_then(|f| serde_json::to_value(DiagnosticFixData::from(f)).ok()),
            });
        }

        // Clear diagnostics for previously published URIs no longer present
        let mut notifications = Vec::new();
        let stale: Vec<Url> = self
            .published_uris
            .iter()
            .filter(|uri| !per_uri.contains_key(*uri))
            .cloned()
            .collect();
        for old_uri in stale {
            self.published_uris.remove(&old_uri);
            notifications.push(notification(
                "textDocument/publishDiagnostics",
                PublishDiagnosticsParams {
                    uri: old_uri,
                    diagnostics: Vec::new(),
                    version: None,
                },
            ));
        }
        for (uri, diagnostics) in per_uri {
            self.published_uris.insert(uri.clone());
            notifications.push(notification(
                "textDocument/publishDiagnostics",
                PublishDiagnosticsParams {
                    uri,
                    diagnostics,
                    version: None,
                },
            ));
        }

        self.snapshot = Some(WorkspaceSnapshot {
            db,
            asts: ast_by_file,
            program: lowered.program,
            path_to_file,
        });

        notifications
    }

    pub(crate) fn resolve_position(&self, uri: &Url, pos: Position) -> Option<(FileId, usize)> {
        let snap = self.snapshot.as_ref()?;
        let path = uri_to_path(uri)?;
        let fid = *snap.path_to_file.get(&path)?;
        let file = snap.db.get(fid)?;
        let offset = file
            .lines
            .offset_of_utf16(pos.line, pos.character, &file.text);
        Some((fid, offset))
    }
}

fn dispatch_request<P, R, F>(id: Option<RequestId>, params: Value, handler: F) -> Vec<Value>
where
    P: DeserializeOwned,
    R: serde::Serialize,
    F: FnOnce(P) -> R,
{
    match serde_json::from_value::<P>(params) {
        Ok(parsed) => vec![ok_response(id, handler(parsed))],
        Err(e) => id
            .map(|req_id| {
                vec![err_response(
                    req_id,
                    ErrorCode::InvalidParams,
                    format!("invalid params: {e}"),
                )]
            })
            .unwrap_or_default(),
    }
}
