//! Strongly-typed Intermediate Representation (HIR) for resolved RealmSpec programs.

mod client;
mod flow;
mod idp;
mod realm;

use std::collections::BTreeMap;

use realmspec_source::{FileId, Span};
use realmspec_syntax::ast::BinaryOp;

use crate::ids::{ClientId, RealmName, VarName};

pub use client::*;
pub use flow::*;
pub use idp::*;
pub use realm::*;

/// Fully resolved, validated Intermediate Representation ready for HCL codegen and LSP queries.
#[derive(Debug, Clone, Default)]
pub struct Program {
    pub provider: Option<ProviderConfig>,
    pub variables: BTreeMap<VarName, TfVar>,
    pub realms: BTreeMap<RealmName, Realm>,
    /// Verbatim top-level `hcl { ... }` blocks emitted into `raw.gen.tf`.
    pub hcl_blocks: Vec<String>,
    /// Top-level `moved {}` blocks emitted into `migrations.gen.tf`.
    pub moved_blocks: Vec<MovedBlock>,
    /// Top-level `import {}` blocks emitted into `migrations.gen.tf`.
    pub import_blocks: Vec<ImportBlock>,
    pub symbols: SymbolTable,
}

#[derive(Debug, Clone)]
pub struct MovedBlock {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone)]
pub struct ImportBlock {
    pub to: String,
    pub id: HclExpr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Var,
    RealmTemplate,
    ClientMixin,
    FlowTemplate,
    Realm,
    RealmRole,
    ClientRole,
    Group,
    Client,
    ClientScope,
    Flow,
    Idp,
}

#[derive(Debug, Clone)]
pub struct Symbol {
    pub kind: SymbolKind,
    pub qualified_name: String,
    pub def_span: Span,
    pub doc: Option<String>,
    pub references: Vec<Span>,
}

impl Symbol {
    /// Extract `(realm, client_id)` when this symbol is a `Client`.
    pub fn client_key(&self) -> Option<(&str, &str)> {
        if self.kind != SymbolKind::Client {
            return None;
        }
        self.qualified_name
            .strip_prefix("realm.")?
            .split_once(".client.")
    }
}

/// LSP-ready symbol table recording definitions and references with exact spans.
#[derive(Debug, Clone, Default)]
pub struct SymbolTable {
    pub symbols: Vec<Symbol>,
    by_name: BTreeMap<String, usize>,
    pending_refs: BTreeMap<String, Vec<Span>>,
}

impl SymbolTable {
    pub fn define(&mut self, kind: SymbolKind, qualified_name: impl Into<String>, def_span: Span) {
        self.define_with_doc(kind, qualified_name, def_span, None);
    }

    pub fn define_with_doc(
        &mut self,
        kind: SymbolKind,
        qualified_name: impl Into<String>,
        def_span: Span,
        doc: Option<String>,
    ) {
        let qn = qualified_name.into();
        let references = self.pending_refs.remove(&qn).unwrap_or_default();
        let idx = self.symbols.len();
        self.by_name.insert(qn.clone(), idx);
        self.symbols.push(Symbol {
            kind,
            qualified_name: qn,
            def_span,
            doc,
            references,
        });
    }

    pub fn set_doc(&mut self, qualified_name: &str, doc: impl Into<String>) {
        if let Some(&idx) = self.by_name.get(qualified_name) {
            self.symbols[idx].doc = Some(doc.into());
        }
    }

    pub fn record_ref(&mut self, qualified_name: &str, span: Span) {
        if let Some(&idx) = self.by_name.get(qualified_name) {
            self.symbols[idx].references.push(span);
        } else {
            self.pending_refs
                .entry(qualified_name.to_string())
                .or_default()
                .push(span);
        }
    }

    pub fn lookup(&self, qualified_name: &str) -> Option<&Symbol> {
        self.by_name.get(qualified_name).map(|&i| &self.symbols[i])
    }

    /// Any references recorded via `record_ref` that were never matched by a `define` call.
    /// On a valid program with zero errors, this should always be empty.
    pub fn unresolved_refs(&self) -> &BTreeMap<String, Vec<Span>> {
        &self.pending_refs
    }

    /// Find the symbol whose definition or reference span covers `(file, offset)`.
    pub fn symbol_at(&self, file: FileId, offset: usize) -> Option<&Symbol> {
        self.symbols.iter().find(|s| {
            s.def_span.contains(file, offset)
                || s.references.iter().any(|r| r.contains(file, offset))
        })
    }

    /// All symbols defined in a specific source file (for LSP `documentSymbol`).
    pub fn symbols_in_file(&self, file: FileId) -> Vec<&Symbol> {
        self.symbols
            .iter()
            .filter(|s| !s.def_span.is_dummy() && s.def_span.file == file)
            .collect()
    }
}

/// Expressions preserved for HCL codegen (e.g., runtime OpenTofu `var.*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HclExpr {
    String(String),
    Int(i64),
    Bool(bool),
    Null,
    List(Vec<HclExpr>),
    Map(BTreeMap<String, HclExpr>),
    VarRef(VarName),
    VarIndex {
        var: VarName,
        index: Box<HclExpr>,
    },
    UnaryNot(Box<HclExpr>),
    Binary {
        op: BinaryOp,
        lhs: Box<HclExpr>,
        rhs: Box<HclExpr>,
    },
    /// Raw HCL expression emitted verbatim (e.g. resource references).
    Raw(String),
}

#[derive(Debug, Clone)]
pub struct ProviderConfig {
    pub required_version: Option<String>,
    pub provider_version: Option<String>,
    pub backend_local: Option<String>,
    pub url: HclExpr,
    pub realm: RealmName,
    pub client_id: ClientId,
    pub username: HclExpr,
    pub password: HclExpr,
    pub password_span: Span,
}

#[derive(Debug, Clone)]
pub struct TfVar {
    pub name: VarName,
    pub var_type: String,
    pub description: Option<String>,
    pub default: Option<HclExpr>,
    pub sensitive: bool,
    pub span: Span,
}
