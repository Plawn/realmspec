//! JSON-RPC 2.0 framing helpers, RealmSpec quick-fix payload, and `lsp-types` re-exports.

use realmspec_source::{DiagnosticFix, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use lsp_types::{
    CodeAction, CodeActionKind, CodeActionParams, CodeActionProviderCapability, CodeDescription,
    CompletionItem, CompletionItemKind, CompletionOptions, Diagnostic as LspDiagnostic,
    DiagnosticRelatedInformation, DiagnosticSeverity, DidChangeTextDocumentParams,
    DidCloseTextDocumentParams, DidOpenTextDocumentParams, DidSaveTextDocumentParams,
    DocumentFormattingParams, DocumentSymbol, DocumentSymbolParams, Documentation, Hover,
    HoverContents, HoverProviderCapability, InitializeParams, InitializeResult, InsertTextFormat,
    Location, MarkupContent, MarkupKind, NumberOrString, OneOf, Position, PublishDiagnosticsParams,
    Range, ReferenceParams, RenameParams, SaveOptions, SemanticToken, SemanticTokenModifier,
    SemanticTokenType, SemanticTokens, SemanticTokensFullOptions, SemanticTokensLegend,
    SemanticTokensOptions, SemanticTokensParams, SemanticTokensServerCapabilities,
    ServerCapabilities, ServerInfo, SymbolKind as LspSymbolKind, TextDocumentPositionParams,
    TextDocumentSyncCapability, TextDocumentSyncKind, TextDocumentSyncOptions,
    TextDocumentSyncSaveOptions, TextEdit, Url, WorkspaceEdit,
};

// ── JSON-RPC 2.0 Envelope ───────────────────────────────────────────────────

pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;

#[derive(Debug, Clone, Deserialize)]
pub struct RpcMessage {
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize)]
struct RpcResponse<T: Serialize> {
    jsonrpc: &'static str,
    id: Value,
    result: T,
}

#[derive(Debug, Clone, Serialize)]
struct RpcErrorResponse {
    jsonrpc: &'static str,
    id: Value,
    error: RpcError,
}

#[derive(Debug, Clone, Serialize)]
struct RpcError {
    code: i32,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct RpcNotification<T: Serialize> {
    jsonrpc: &'static str,
    method: &'static str,
    params: T,
}

pub fn ok_response<T: Serialize>(id: Option<Value>, result: T) -> Value {
    serde_json::to_value(RpcResponse {
        jsonrpc: "2.0",
        id: id.unwrap_or(Value::Null),
        result,
    })
    .unwrap_or(Value::Null)
}

pub fn err_response(id: Value, code: i32, message: impl Into<String>) -> Value {
    serde_json::to_value(RpcErrorResponse {
        jsonrpc: "2.0",
        id,
        error: RpcError {
            code,
            message: message.into(),
        },
    })
    .unwrap_or(Value::Null)
}

pub fn notification<T: Serialize>(method: &'static str, params: T) -> Value {
    serde_json::to_value(RpcNotification {
        jsonrpc: "2.0",
        method,
        params,
    })
    .unwrap_or(Value::Null)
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
