//! LSP 3.17 & JSON-RPC 2.0 re-exports (`lsp-types` + `lsp-server`) and RealmSpec quick-fix payload.

use realmspec_source::{DiagnosticFix, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use lsp_server::{ErrorCode, Message, Notification, RequestId, Response};
pub use lsp_types::{
    CodeAction, CodeActionKind, CodeActionParams, CodeActionProviderCapability, CodeDescription,
    CompletionItem, CompletionItemKind, CompletionOptions, Diagnostic as LspDiagnostic,
    DiagnosticRelatedInformation, DiagnosticSeverity, DidChangeTextDocumentParams,
    DidCloseTextDocumentParams, DidOpenTextDocumentParams, DidSaveTextDocumentParams,
    DocumentSymbol, DocumentSymbolParams, Documentation, Hover, HoverContents,
    HoverProviderCapability, InitializeParams, InitializeResult, InsertTextFormat, Location,
    MarkupContent, MarkupKind, NumberOrString, OneOf, Position, PublishDiagnosticsParams, Range,
    ReferenceParams, RenameParams, SaveOptions, SemanticToken, SemanticTokenModifier,
    SemanticTokenType, SemanticTokens, SemanticTokensFullOptions, SemanticTokensLegend,
    SemanticTokensOptions, SemanticTokensParams, SemanticTokensServerCapabilities,
    ServerCapabilities, ServerInfo, SymbolKind as LspSymbolKind, TextDocumentPositionParams,
    TextDocumentSyncCapability, TextDocumentSyncKind, TextDocumentSyncOptions,
    TextDocumentSyncSaveOptions, TextEdit, Url, WorkspaceEdit,
};

fn to_rpc_value(msg: Message) -> Value {
    let mut v = serde_json::to_value(msg).unwrap_or(Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("jsonrpc".into(), Value::String("2.0".into()));
    }
    v
}

pub fn ok_response<T: Serialize>(id: Option<RequestId>, result: T) -> Value {
    let resp = Response::new_ok(id.unwrap_or_else(|| RequestId::from(0)), result);
    to_rpc_value(Message::Response(resp))
}

pub fn err_response(id: RequestId, code: ErrorCode, message: impl Into<String>) -> Value {
    let resp = Response::new_err(id, code as i32, message.into());
    to_rpc_value(Message::Response(resp))
}

pub fn notification<T: Serialize>(method: &'static str, params: T) -> Value {
    let notif = Notification::new(method.to_string(), params);
    to_rpc_value(Message::Notification(notif))
}

pub fn hover_markdown(value: String) -> Hover {
    Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value,
        }),
        range: None,
    }
}

pub fn diag_severity(s: Severity) -> DiagnosticSeverity {
    match s {
        Severity::Error => DiagnosticSeverity::ERROR,
        Severity::Warning => DiagnosticSeverity::WARNING,
        Severity::Info => DiagnosticSeverity::INFORMATION,
    }
}

/// Machine-readable quick-fix payload carried in `lsp_types::Diagnostic.data`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DiagnosticFixData {
    ReplacePrimary {
        title: String,
        replacement: String,
    },
    InsertAfterLine {
        title: String,
        text: String,
        preferred: bool,
    },
    InsertBeforeLine {
        title: String,
        text: String,
        preferred: bool,
    },
}

impl From<&DiagnosticFix> for DiagnosticFixData {
    fn from(fix: &DiagnosticFix) -> Self {
        match fix {
            DiagnosticFix::ReplacePrimary { title, replacement } => Self::ReplacePrimary {
                title: title.clone(),
                replacement: replacement.clone(),
            },
            DiagnosticFix::InsertAfterLine {
                title,
                text,
                preferred,
            } => Self::InsertAfterLine {
                title: title.clone(),
                text: text.clone(),
                preferred: *preferred,
            },
            DiagnosticFix::InsertBeforeLine {
                title,
                text,
                preferred,
            } => Self::InsertBeforeLine {
                title: title.clone(),
                text: text.clone(),
                preferred: *preferred,
            },
        }
    }
}
