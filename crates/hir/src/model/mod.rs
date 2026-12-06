//! Strongly-typed Intermediate Representation (HIR) for resolved RealmSpec programs.

mod client;
mod flow;
mod idp;
mod realm;

use std::collections::{BTreeMap, BTreeSet};

use realmspec_source::{FileId, Span, Spanned};
use realmspec_syntax::ast::{BinaryOp, Expr};

use crate::ids::{ClientId, GroupPath, RealmName, ScopeName, VarName};

pub use client::*;
pub use flow::*;
pub use idp::*;
pub use realm::*;

/// Single typed value declared inside an `extern claim` enum block.
#[derive(Debug, Clone)]
pub struct ExternClaimVariant {
    pub name: String,
    pub wire_value: String,
    pub doc: Option<String>,
    pub span: Span,
}

/// External scope or claim symbol declared via `extern scope` / `extern claim`.
#[derive(Debug, Clone)]
pub struct ExternSymbol {
    pub name: String,
    pub wire_name: String,
    pub values: BTreeMap<String, ExternClaimVariant>,
    pub doc: Option<String>,
    pub span: Span,
}

/// External Identity Provider contract (`extern idp <name> : <kind> { ... }`).
#[derive(Debug, Clone)]
pub struct ExternIdp {
    pub name: String,
    pub kind: IdpKind,
    pub scopes: BTreeMap<ScopeName, ExternSymbol>,
    pub claims: BTreeMap<String, ExternSymbol>,
    pub groups: BTreeMap<GroupPath, Span>,
    pub doc: Option<String>,
    pub span: Span,
}

/// Compile-time local constant declared via `let <name> = <expr>`.
#[derive(Debug, Clone)]
pub struct LetBinding {
    pub name: String,
    /// Human-readable preview of the resolved compile-time value (for LSP hover & completion).
    pub value_preview: String,
    pub doc: Option<String>,
    pub span: Span,
}

/// Fully resolved, validated Intermediate Representation ready for HCL codegen and LSP queries.
#[derive(Debug, Clone, Default)]
pub struct Program {
    pub provider: Option<ProviderConfig>,
    pub variables: BTreeMap<VarName, TfVar>,
    /// Top-level compile-time `let <name> = <expr>` bindings.
    pub lets: BTreeMap<String, LetBinding>,
    /// Global `extern scope <alias> [= "<wire>"]` declarations.
    pub extern_scopes: BTreeMap<ScopeName, ExternSymbol>,
    /// Global `extern claim <alias> [= "<wire>"]` declarations.
    pub extern_claims: BTreeMap<String, ExternSymbol>,
    /// Global `extern idp <name> : <kind> { ... }` contracts.
    pub extern_idps: BTreeMap<String, ExternIdp>,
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
    Let,
    ExternScope,
    ExternClaim,
    ExternClaimValue,
    ExternIdp,
    RealmTemplate,
    ClientTemplate,
    FlowTemplate,
    Realm,
    RealmRole,
    ClientRole,
    Group,
    Client,
    ClientScope,
    AuthzScope,
    AuthzResource,
    AuthzPolicy,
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
            let refs = &mut self.symbols[idx].references;
            if !refs.contains(&span) {
                refs.push(span);
            }
        } else {
            let refs = self
                .pending_refs
                .entry(qualified_name.to_string())
                .or_default();
            if !refs.contains(&span) {
                refs.push(span);
            }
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

/// Strongly-typed variable type in RealmSpec, compiling to HCL type + `sensitive` + `validation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarType {
    String,
    Bool,
    Number,
    Any,
    /// Sensitive string secret (`type = string`, `sensitive = true`).
    Secret,
    /// HTTP(S) URL string (`type = string` + OpenTofu regex validation).
    Url,
    /// Email address string (`type = string` + OpenTofu regex validation).
    Email,
    /// Keycloak duration string (`type = string`).
    Duration,
    List(Box<VarType>),
    Set(Box<VarType>),
    Map(Box<VarType>),
    /// Complex structural HCL type (`object({...})`, `tuple([...])`).
    RawHcl {
        dsl: String,
        hcl: String,
        sensitive: bool,
    },
}

impl VarType {
    pub fn from_expr(expr: &Spanned<Expr>) -> Option<Self> {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 1 => match p.segments[0].value.as_str() {
                "string" => Some(VarType::String),
                "bool" => Some(VarType::Bool),
                "number" => Some(VarType::Number),
                "any" => Some(VarType::Any),
                "secret" => Some(VarType::Secret),
                "url" => Some(VarType::Url),
                "email" => Some(VarType::Email),
                "duration" => Some(VarType::Duration),
                _ => None,
            },
            Expr::Call { callee, args } if callee.segments.len() == 1 => {
                match callee.segments[0].value.as_str() {
                    "list" if args.len() == 1 => {
                        Some(VarType::List(Box::new(Self::from_expr(&args[0])?)))
                    }
                    "set" if args.len() == 1 => {
                        Some(VarType::Set(Box::new(Self::from_expr(&args[0])?)))
                    }
                    "map" if args.len() == 1 => {
                        Some(VarType::Map(Box::new(Self::from_expr(&args[0])?)))
                    }
                    "object" if args.len() == 1 => {
                        if let Expr::Map(entries) = &args[0].value {
                            let mut dsl_parts = Vec::with_capacity(entries.len());
                            let mut hcl_parts = Vec::with_capacity(entries.len());
                            let mut sensitive = false;
                            for (k, v) in entries {
                                let inner = Self::from_expr(v)?;
                                sensitive |= inner.is_sensitive();
                                dsl_parts.push(format!("{} = {}", k.value, inner.display_dsl()));
                                hcl_parts.push(format!("{} = {}", k.value, inner.hcl_type()));
                            }
                            Some(VarType::RawHcl {
                                dsl: format!("object({{ {} }})", dsl_parts.join(", ")),
                                hcl: format!("object({{ {} }})", hcl_parts.join(", ")),
                                sensitive,
                            })
                        } else {
                            None
                        }
                    }
                    "tuple" if args.len() == 1 => {
                        if let Expr::List(items) = &args[0].value {
                            let mut dsl_parts = Vec::with_capacity(items.len());
                            let mut hcl_parts = Vec::with_capacity(items.len());
                            let mut sensitive = false;
                            for it in items {
                                let inner = Self::from_expr(it)?;
                                sensitive |= inner.is_sensitive();
                                dsl_parts.push(inner.display_dsl());
                                hcl_parts.push(inner.hcl_type());
                            }
                            Some(VarType::RawHcl {
                                dsl: format!("tuple([{}])", dsl_parts.join(", ")),
                                hcl: format!("tuple([{}])", hcl_parts.join(", ")),
                                sensitive,
                            })
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    pub fn display_dsl(&self) -> String {
        match self {
            VarType::String => "string".to_string(),
            VarType::Bool => "bool".to_string(),
            VarType::Number => "number".to_string(),
            VarType::Any => "any".to_string(),
            VarType::Secret => "secret".to_string(),
            VarType::Url => "url".to_string(),
            VarType::Email => "email".to_string(),
            VarType::Duration => "duration".to_string(),
            VarType::List(t) => format!("list({})", t.display_dsl()),
            VarType::Set(t) => format!("set({})", t.display_dsl()),
            VarType::Map(t) => format!("map({})", t.display_dsl()),
            VarType::RawHcl { dsl, .. } => dsl.clone(),
        }
    }

    pub fn hcl_type(&self) -> String {
        match self {
            VarType::String
            | VarType::Secret
            | VarType::Url
            | VarType::Email
            | VarType::Duration => "string".to_string(),
            VarType::Bool => "bool".to_string(),
            VarType::Number => "number".to_string(),
            VarType::Any => "any".to_string(),
            VarType::List(t) => format!("list({})", t.hcl_type()),
            VarType::Set(t) => format!("set({})", t.hcl_type()),
            VarType::Map(t) => format!("map({})", t.hcl_type()),
            VarType::RawHcl { hcl, .. } => hcl.clone(),
        }
    }

    pub fn is_sensitive(&self) -> bool {
        match self {
            VarType::Secret => true,
            VarType::List(t) | VarType::Set(t) | VarType::Map(t) => t.is_sensitive(),
            VarType::RawHcl { sensitive, .. } => *sensitive,
            _ => false,
        }
    }

    pub fn is_secret(&self) -> bool {
        matches!(self, VarType::Secret)
    }

    pub fn is_map(&self) -> bool {
        matches!(self, VarType::Map(_))
    }

    pub fn map_value_type(&self) -> Option<&VarType> {
        match self {
            VarType::Map(v) => Some(v),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TfVar {
    pub name: VarName,
    pub var_type: VarType,
    pub description: Option<String>,
    pub default: Option<HclExpr>,
    pub sensitive: bool,
    /// Statically known map keys referenced via `var.<name>.<key>`, `var.<name>["<key>"]`,
    /// or `client_secrets = var.<name>`. Emitted as an OpenTofu `validation` block.
    pub required_keys: BTreeSet<String>,
    pub span: Span,
}
