use realmspec_hir::catalogue::{
    BUILTIN_OIDC_SCOPES, CLIENT_ARCHETYPES, format_keycloak_duration, lookup_authenticator,
    lookup_claim_value_type, lookup_idp_kind, lookup_var_type,
};
use realmspec_hir::{Symbol, SymbolKind, lookup_attr_doc};
use realmspec_source::SourceDb;
use serde_json::{Value, json};

use crate::server::LspServer;
use crate::util::*;

impl LspServer {
    pub(crate) fn handle_definition(&self, params: &Value) -> Value {
        let Some((fid, offset)) = self.resolve_position(params) else {
            return Value::Null;
        };
        let Some(snap) = self.snapshot.as_ref() else {
            return Value::Null;
        };
        let Some(sym) = snap.program.symbols.symbol_at(fid, offset) else {
            return Value::Null;
        };
        span_to_location(&snap.db, sym.def_span).unwrap_or(Value::Null)
    }

    pub(crate) fn handle_references(&self, params: &Value) -> Value {
        let Some((fid, offset)) = self.resolve_position(params) else {
            return json!([]);
        };
        let Some(snap) = self.snapshot.as_ref() else {
            return json!([]);
        };
        let Some(sym) = snap.program.symbols.symbol_at(fid, offset) else {
            return json!([]);
        };
        let include_decl = params
            .get("context")
            .and_then(|c| c.get("includeDeclaration"))
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let mut locs = Vec::new();
        if include_decl {
            if let Some(loc) = span_to_location(&snap.db, sym.def_span) {
                locs.push(loc);
            }
        }
        for &rspan in &sym.references {
            if let Some(loc) = span_to_location(&snap.db, rspan) {
                locs.push(loc);
            }
        }
        Value::Array(locs)
    }

    pub(crate) fn handle_hover(&self, params: &Value) -> Value {
        let Some((fid, offset)) = self.resolve_position(params) else {
            return Value::Null;
        };
        let Some(snap) = self.snapshot.as_ref() else {
            return Value::Null;
        };
        let Some(file) = snap.db.get(fid) else {
            return Value::Null;
        };

        // 1. Symbol hover (definitions & references)
        if let Some(sym) = snap.program.symbols.symbol_at(fid, offset) {
            let mut md = format!("```realmspec\n({:?}) {}\n```", sym.kind, sym.qualified_name);
            if let Some(doc) = &sym.doc {
                md.push_str(&format!("\n\n{doc}"));
            }
            // Extra richness for clients: show derived web_origins & scopes
            if sym.kind == SymbolKind::Client {
                if let Some((rname, cid)) = parse_client_qn(&sym.qualified_name) {
                    if let Some(client) = snap
                        .program
                        .realms
                        .get(rname)
                        .and_then(|r| r.clients.get(cid))
                    {
                        if !client.web_origins.is_empty() {
                            md.push_str(&format!(
                                "\n\n**web_origins**: `{}`",
                                client.web_origins.join("`, `")
                            ));
                        }
                    }
                }
            }
            md.push_str(&format!("\n\n*{} reference(s)*", sym.references.len()));
            return json!({
                "contents": { "kind": "markdown", "value": md }
            });
        }

        // 2. Token-based hover (authenticators, durations, archetypes, built-in scopes)
        let word = extract_dotted_word(&file.text, offset);
        if let Some(spec) = lookup_authenticator(&word) {
            let mut md = format!(
                "**Authenticator** `{}` → Keycloak `{}`\n\n{}",
                spec.dsl_path, spec.keycloak_id, spec.doc
            );
            if !spec.params.is_empty() {
                md.push_str("\n\n**Parameters:**\n");
                for p in spec.params {
                    md.push_str(&format!(
                        "- `{}` (Keycloak `{}`): {}\n",
                        p.dsl_name, p.keycloak_key, p.doc
                    ));
                }
            }
            return json!({ "contents": { "kind": "markdown", "value": md } });
        }

        if let Some(dur_secs) = parse_duration_word(&word) {
            let formatted = format_keycloak_duration(dur_secs);
            return json!({
                "contents": {
                    "kind": "markdown",
                    "value": format!("Duration `{word}` → Keycloak `\"{formatted}\"` ({dur_secs}s)")
                }
            });
        }

        let line_prefix = extract_prefix_before_cursor(&file.text, offset);
        let is_idp_line = line_prefix.trim_start().starts_with("idp ");

        if is_idp_line {
            if let Some(doc) = lookup_idp_kind(&word) {
                return json!({
                    "contents": {
                        "kind": "markdown",
                        "value": format!("**Identity Provider kind** `{word}`\n\n{doc}")
                    }
                });
            }
        }

        if let Some((_, doc)) = CLIENT_ARCHETYPES.iter().find(|(a, _)| *a == word) {
            return json!({
                "contents": {
                    "kind": "markdown",
                    "value": format!("**Client archetype** `{word}`\n\n{doc}")
                }
            });
        }

        if let Some(doc) = lookup_idp_kind(&word) {
            return json!({
                "contents": {
                    "kind": "markdown",
                    "value": format!("**Identity Provider kind** `{word}`\n\n{doc}")
                }
            });
        }

        if let Some(doc) = lookup_var_type(&word) {
            return json!({
                "contents": {
                    "kind": "markdown",
                    "value": format!("**Type** `{word}`\n\n{doc}")
                }
            });
        }

        if let Some(doc) = lookup_claim_value_type(&word) {
            return json!({
                "contents": {
                    "kind": "markdown",
                    "value": format!("**Claim value type** `{word}`\n\n{doc}")
                }
            });
        }

        if let Some((_, doc)) = BUILTIN_OIDC_SCOPES.iter().find(|(s, _)| *s == word) {
            return json!({
                "contents": {
                    "kind": "markdown",
                    "value": format!("**Built-in OIDC scope** `\"{word}\"`\n\n{doc}")
                }
            });
        }

        // 3. Attribute hover powered by `realmspec_hir::attrs`
        if let Some(block) = enclosing_block_kind(&file.text, offset) {
            if let Some(spec) = lookup_attr_doc(&block, &word) {
                let mut md = format!("**`{block}.{}`**\n\n{}", spec.canonical, spec.doc);
                if !spec.aliases.is_empty() {
                    md.push_str(&format!("\n\n*Aliases:* `{}`", spec.aliases.join("`, `")));
                }
                return json!({
                    "contents": { "kind": "markdown", "value": md }
                });
            }
        }

        Value::Null
    }

    pub(crate) fn handle_document_symbols(&self, params: &Value) -> Value {
        let Some(snap) = self.snapshot.as_ref() else {
            return json!([]);
        };
        let Some(path) = extract_doc_path(params) else {
            return json!([]);
        };
        let Some(&fid) = snap.path_to_file.get(&path) else {
            return json!([]);
        };

        let syms: Vec<Value> = snap
            .program
            .symbols
            .symbols_in_file(fid)
            .into_iter()
            .map(|s| symbol_to_document_symbol(&snap.db, s))
            .collect();
        Value::Array(syms)
    }
}

fn symbol_to_document_symbol(db: &SourceDb, sym: &Symbol) -> Value {
    let kind = match sym.kind {
        SymbolKind::Realm => 2, // Module
        SymbolKind::Var => 13,  // Variable
        SymbolKind::RealmTemplate | SymbolKind::ClientMixin | SymbolKind::FlowTemplate => 11, // Interface
        SymbolKind::Client => 5,                              // Class
        SymbolKind::ClientScope => 23,                        // Struct
        SymbolKind::Group => 3,                               // Namespace
        SymbolKind::RealmRole | SymbolKind::ClientRole => 22, // EnumMember
        SymbolKind::Flow => 12,                               // Function
        SymbolKind::Idp => 8,                                 // Field
    };
    let range = span_to_lsp_range(db, sym.def_span);
    json!({
        "name": sym.qualified_name,
        "detail": sym.doc.clone().unwrap_or_default(),
        "kind": kind,
        "range": range,
        "selectionRange": range
    })
}
