//! Compile-time `let <name> = <expr>` evaluation, scoping, and AST expansion.
//!
//! `let` bindings are evaluated purely at compile time — they never emit OpenTofu
//! `variable` or `locals` blocks. Instead, `let.<name>` references (including map/list
//! indexing `let.<map>.<key>`, `let.<map>["key"]`, `let.<list>[0]` and string
//! interpolations `"https://app.${let.domain}/callback"`) are expanded before HIR
//! lowering so automatic `web_origins` derivation, security lints (`W301`, `W302`,
//! `W308`), and LSP navigation/hover/rename work seamlessly.

mod eval;
mod expand;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, Span, Spanned};
use realmspec_syntax::ast::*;

use crate::lower::LowerCtx;
use crate::model::{LetBinding, SymbolKind};

#[derive(Debug, Clone)]
pub(super) struct RawLet {
    pub(super) decl: LetDecl,
    pub(super) sym_name: String,
    pub(super) from_template: bool,
}

#[derive(Debug, Clone)]
pub(super) struct ResolvedLet {
    pub(super) value: Spanned<Expr>,
    pub(super) sym_name: String,
    pub(super) preview: String,
    pub(super) doc: Option<String>,
    pub(super) span: Span,
}

#[derive(Debug, Clone, Default)]
pub(super) struct LetScope {
    pub(super) bindings: BTreeMap<String, ResolvedLet>,
}

pub(super) struct EvalEnv<'a> {
    pub(super) raw: &'a BTreeMap<String, RawLet>,
    pub(super) parent: Option<&'a LetScope>,
    pub(super) resolved: &'a mut BTreeMap<String, ResolvedLet>,
    pub(super) visiting: &'a mut Vec<String>,
}

impl EvalEnv<'_> {
    pub(super) fn has_binding(&self, name: &str) -> bool {
        self.raw.contains_key(name)
            || self.resolved.contains_key(name)
            || self.parent.is_some_and(|p| p.bindings.contains_key(name))
    }

    pub(super) fn all_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.raw.keys().map(String::as_str).collect();
        if let Some(p) = self.parent {
            for k in p.bindings.keys() {
                if !self.raw.contains_key(k) {
                    names.push(k.as_str());
                }
            }
        }
        names
    }
}

impl LowerCtx {
    /// Collect, evaluate, and expand all top-level and realm-scoped `let` bindings,
    /// returning expanded `FileAst`s ready for HIR lowering.
    pub(super) fn expand_files_with_lets(&mut self, files: &[FileAst]) -> Vec<FileAst> {
        // 1. Collect global `let` declarations and realm template ASTs.
        let mut raw_globals: BTreeMap<String, RawLet> = BTreeMap::new();
        let mut raw_realm_templates: HashMap<String, RealmTemplateDecl> = HashMap::new();

        for file in files {
            for item in &file.items {
                match &item.value {
                    TopItem::Let(decl) => {
                        let name = decl.name.value.clone();
                        if raw_globals.contains_key(&name) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("duplicate `let` binding `{name}`"),
                                decl.name.span,
                            ));
                            continue;
                        }
                        let sym_name = format!("let.{name}");
                        self.program.symbols.define_with_doc(
                            SymbolKind::Let,
                            sym_name.clone(),
                            decl.name.span,
                            decl.doc.clone(),
                        );
                        raw_globals.insert(
                            name,
                            RawLet {
                                decl: decl.clone(),
                                sym_name,
                                from_template: false,
                            },
                        );
                    }
                    TopItem::RealmTemplate(tpl)
                        if !raw_realm_templates.contains_key(&tpl.name.value) =>
                    {
                        let mut seen = BTreeMap::new();
                        for ritem in &tpl.items {
                            if let RealmItem::Let(decl) = ritem {
                                let lname = decl.name.value.clone();
                                if seen.contains_key(&lname) {
                                    self.diags.push(Diagnostic::error(
                                        "E102",
                                        format!(
                                            "duplicate `let` binding `{lname}` in `template realm {}`",
                                            tpl.name.value
                                        ),
                                        decl.name.span,
                                    ));
                                    continue;
                                }
                                seen.insert(lname.clone(), ());
                                self.program.symbols.define_with_doc(
                                    SymbolKind::Let,
                                    format!("template.realm.{}.let.{lname}", tpl.name.value),
                                    decl.name.span,
                                    decl.doc.clone(),
                                );
                            }
                        }
                        raw_realm_templates.insert(tpl.name.value.clone(), tpl.clone());
                    }
                    _ => {}
                }
            }
        }

        // 2. Evaluate global `let` bindings.
        let global_scope = self.eval_let_scope(&raw_globals, None);
        for (name, res) in &global_scope.bindings {
            self.program.lets.insert(
                name.clone(),
                LetBinding {
                    name: name.clone(),
                    value_preview: res.preview.clone(),
                    doc: res.doc.clone(),
                    span: res.span,
                },
            );
        }
        self.global_lets = global_scope;

        // 3. Collect and evaluate realm-scoped `let` bindings.
        let mut realm_raw_lets: BTreeMap<String, BTreeMap<String, RawLet>> = BTreeMap::new();
        for file in files {
            for item in &file.items {
                if let TopItem::Realm(r) = &item.value {
                    let rname = r.name.value.clone();
                    let entry = realm_raw_lets.entry(rname.clone()).or_default();

                    for tpl_ref in &r.templates {
                        let mut visited = Vec::new();
                        collect_template_lets(
                            &tpl_ref.value,
                            &raw_realm_templates,
                            entry,
                            &mut visited,
                        );
                    }

                    for ritem in &r.items {
                        if let RealmItem::Let(decl) = ritem {
                            let lname = decl.name.value.clone();
                            if let Some(prev) = entry.get(&lname) {
                                if !prev.from_template {
                                    self.diags.push(Diagnostic::error(
                                        "E102",
                                        format!(
                                            "duplicate `let` binding `{lname}` in realm `{rname}`"
                                        ),
                                        decl.name.span,
                                    ));
                                    continue;
                                }
                                self.program
                                    .symbols
                                    .record_ref(&prev.sym_name, Span::dummy());
                            }
                            let sym_name = format!("realm.{rname}.let.{lname}");
                            self.program.symbols.define_with_doc(
                                SymbolKind::Let,
                                sym_name.clone(),
                                decl.name.span,
                                decl.doc.clone(),
                            );
                            entry.insert(
                                lname,
                                RawLet {
                                    decl: decl.clone(),
                                    sym_name,
                                    from_template: false,
                                },
                            );
                        }
                    }
                }
            }
        }

        let parent_global = self.global_lets.clone();
        for (rname, raw_map) in &realm_raw_lets {
            let scope = self.eval_let_scope(raw_map, Some(&parent_global));
            let mut local_bindings = BTreeMap::new();
            for (lname, raw_entry) in raw_map {
                if !raw_entry.from_template
                    && let Some(res) = scope.bindings.get(lname)
                {
                    local_bindings.insert(
                        lname.clone(),
                        LetBinding {
                            name: lname.clone(),
                            value_preview: res.preview.clone(),
                            doc: res.doc.clone(),
                            span: res.span,
                        },
                    );
                }
            }
            self.realm_local_lets.insert(rname.clone(), local_bindings);
            self.realm_lets.insert(rname.clone(), scope);
        }

        // 4. Clone once and expand all AST items in place.
        let global_scope = self.global_lets.clone();
        let mut expanded = files.to_vec();
        for file in &mut expanded {
            for item in &mut file.items {
                self.expand_top_item_in_place(&mut item.value, &global_scope);
            }
        }
        expanded
    }

    pub(super) fn scope_for_realm(&self, realm_name: &str) -> LetScope {
        self.realm_lets
            .get(realm_name)
            .cloned()
            .unwrap_or_else(|| self.global_lets.clone())
    }

    pub(super) fn expand_realm_items_for_realm(
        &mut self,
        realm_name: &str,
        items: &[RealmItem],
    ) -> Vec<RealmItem> {
        let scope = self.scope_for_realm(realm_name);
        let mut out = items.to_vec();
        self.expand_realm_items_mut(&mut out, &scope);
        out
    }

    pub(super) fn expand_client_items_for_realm(
        &mut self,
        realm_name: &str,
        items: &[ClientItem],
    ) -> Vec<ClientItem> {
        let scope = self.scope_for_realm(realm_name);
        let mut out = items.to_vec();
        self.expand_client_items_mut(&mut out, &scope);
        out
    }

    pub(super) fn expand_flow_steps_for_realm(
        &mut self,
        realm_name: &str,
        steps: &[FlowStep],
        flow_params: &[String],
    ) -> Vec<FlowStep> {
        let scope = self.scope_for_realm(realm_name);
        let mut out = steps.to_vec();
        self.expand_flow_steps_mut(&mut out, &scope, flow_params);
        out
    }

    fn eval_let_scope(
        &mut self,
        raw: &BTreeMap<String, RawLet>,
        parent: Option<&LetScope>,
    ) -> LetScope {
        let mut resolved: BTreeMap<String, ResolvedLet> = BTreeMap::new();
        let mut visiting: Vec<String> = Vec::new();

        for name in raw.keys() {
            if !resolved.contains_key(name) {
                let mut env = EvalEnv {
                    raw,
                    parent,
                    resolved: &mut resolved,
                    visiting: &mut visiting,
                };
                self.resolve_raw_let(name, &mut env);
            }
        }

        let mut merged = parent.map(|p| p.bindings.clone()).unwrap_or_default();
        merged.extend(resolved);
        LetScope { bindings: merged }
    }
}

fn collect_template_lets(
    tpl_name: &str,
    templates: &HashMap<String, RealmTemplateDecl>,
    out: &mut BTreeMap<String, RawLet>,
    visited: &mut Vec<String>,
) {
    if visited.iter().any(|v| v == tpl_name) {
        return;
    }
    let Some(tpl) = templates.get(tpl_name) else {
        return;
    };
    visited.push(tpl_name.to_string());
    for base in &tpl.bases {
        collect_template_lets(&base.value, templates, out, visited);
    }
    for item in &tpl.items {
        if let RealmItem::Let(decl) = item {
            out.insert(
                decl.name.value.clone(),
                RawLet {
                    decl: decl.clone(),
                    sym_name: format!("template.realm.{tpl_name}.let.{}", decl.name.value),
                    from_template: true,
                },
            );
        }
    }
    visited.pop();
}
