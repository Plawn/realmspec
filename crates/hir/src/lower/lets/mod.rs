//! Compile-time `let <name> = <expr>` evaluation, scoping, and AST expansion.
//!
//! `let` bindings are evaluated purely at compile time — they never emit OpenTofu
//! `variable` or `locals` blocks. Instead, `let.<name>` references (including map/list
//! indexing `let.<map>.<key>`, `let.<map>["key"]`, `let.<list>[0]` and string
//! interpolations `"https://app.${let.domain}/callback"`) are expanded before HIR
//! lowering so automatic `web_origins` derivation, security lints (`W301`, `W302`,
//! `W308`), and LSP navigation/hover/rename work seamlessly.

mod expand;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, Span, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::suggest_closest_str;
use crate::lower::LowerCtx;
use crate::model::{LetBinding, SymbolKind};

#[derive(Debug, Clone)]
struct RawLet {
    decl: LetDecl,
    sym_name: String,
    from_template: bool,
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

struct EvalEnv<'a> {
    raw: &'a BTreeMap<String, RawLet>,
    parent: Option<&'a LetScope>,
    resolved: &'a mut BTreeMap<String, ResolvedLet>,
    visiting: &'a mut Vec<String>,
}

impl EvalEnv<'_> {
    fn has_binding(&self, name: &str) -> bool {
        self.raw.contains_key(name)
            || self.resolved.contains_key(name)
            || self.parent.is_some_and(|p| p.bindings.contains_key(name))
    }

    fn all_names(&self) -> Vec<&str> {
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
        // 1. Collect global `let` declarations and realm template ASTs (to inherit template `let`s).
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

        // 3. Collect and evaluate realm-scoped `let` bindings (merging split realm blocks
        //    and inherited `template realm` `let` declarations).
        let mut realm_raw_lets: BTreeMap<String, BTreeMap<String, RawLet>> = BTreeMap::new();
        for file in files {
            for item in &file.items {
                if let TopItem::Realm(r) = &item.value {
                    let rname = r.name.value.clone();
                    let entry = realm_raw_lets.entry(rname.clone()).or_default();

                    // Inherit `let` bindings from realm templates first (realm overrides template).
                    for tpl_ref in &r.templates {
                        let mut visited = Vec::new();
                        collect_template_lets(
                            &tpl_ref.value,
                            &raw_realm_templates,
                            entry,
                            &mut visited,
                        );
                    }

                    // Overlay direct realm `let` declarations.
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
                                // Mark overridden template `let` as used so it doesn't emit W402.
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

        // 4. Rewrite AST files with expanded expressions and interpolated strings.
        let global_scope = self.global_lets.clone();
        files
            .iter()
            .map(|file| FileAst {
                items: file
                    .items
                    .iter()
                    .map(|item| {
                        let expanded = match &item.value {
                            TopItem::Let(l) => TopItem::Let(l.clone()),
                            TopItem::Var(v) => TopItem::Var(VarDecl {
                                name: v.name.clone(),
                                var_type: v.var_type.clone(),
                                default: v
                                    .default
                                    .as_ref()
                                    .map(|d| self.expand_expr_in_scope(d, &global_scope, &[])),
                                doc: v.doc.clone(),
                                span: v.span,
                            }),
                            TopItem::Provider(p) => TopItem::Provider(ProviderDecl {
                                name: p.name.clone(),
                                attrs: self.expand_attrs_in_scope(&p.attrs, &global_scope, &[]),
                                span: p.span,
                            }),
                            TopItem::ExternScope(e) => {
                                TopItem::ExternScope(self.expand_extern_decl(e, &global_scope))
                            }
                            TopItem::ExternClaim(e) => {
                                TopItem::ExternClaim(self.expand_extern_decl(e, &global_scope))
                            }
                            TopItem::ExternIdp(e) => {
                                TopItem::ExternIdp(self.expand_extern_idp(e, &global_scope))
                            }
                            // Templates are expanded per-realm at instantiation time so they
                            // can reference both global and realm-local `let` bindings.
                            TopItem::RealmTemplate(t) => TopItem::RealmTemplate(t.clone()),
                            TopItem::ClientTemplate(t) => TopItem::ClientTemplate(t.clone()),
                            TopItem::FlowTemplate(t) => TopItem::FlowTemplate(t.clone()),
                            TopItem::Realm(r) => {
                                let scope = self
                                    .realm_lets
                                    .get(&r.name.value)
                                    .cloned()
                                    .unwrap_or_else(|| global_scope.clone());
                                TopItem::Realm(RealmDecl {
                                    name: r.name.clone(),
                                    templates: r.templates.clone(),
                                    items: self.expand_realm_items_in_scope(&r.items, &scope),
                                    span: r.span,
                                })
                            }
                            TopItem::Hcl(h) => TopItem::Hcl(h.clone()),
                            TopItem::Moved(m) => {
                                TopItem::Moved(self.expand_migration(m, &global_scope))
                            }
                            TopItem::Import(m) => {
                                TopItem::Import(self.expand_migration(m, &global_scope))
                            }
                        };
                        Spanned::new(expanded, item.span)
                    })
                    .collect(),
            })
            .collect()
    }

    pub(super) fn expand_realm_items_for_realm(
        &mut self,
        realm_name: &str,
        items: &[RealmItem],
    ) -> Vec<RealmItem> {
        let scope = self
            .realm_lets
            .get(realm_name)
            .cloned()
            .unwrap_or_else(|| self.global_lets.clone());
        self.expand_realm_items_in_scope(items, &scope)
    }

    pub(super) fn expand_client_items_for_realm(
        &mut self,
        realm_name: &str,
        items: &[ClientItem],
    ) -> Vec<ClientItem> {
        let scope = self
            .realm_lets
            .get(realm_name)
            .cloned()
            .unwrap_or_else(|| self.global_lets.clone());
        self.expand_client_items_in_scope(items, &scope)
    }

    pub(super) fn expand_flow_steps_for_realm(
        &mut self,
        realm_name: &str,
        steps: &[FlowStep],
        flow_params: &[String],
    ) -> Vec<FlowStep> {
        let scope = self
            .realm_lets
            .get(realm_name)
            .cloned()
            .unwrap_or_else(|| self.global_lets.clone());
        self.expand_flow_steps_in_scope(steps, &scope, flow_params)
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

    fn resolve_raw_let(&mut self, name: &str, env: &mut EvalEnv<'_>) -> Option<ResolvedLet> {
        if let Some(res) = env.resolved.get(name) {
            return Some(res.clone());
        }
        let raw_entry = env.raw.get(name)?;

        env.visiting.push(name.to_string());
        let val = self.eval_expr(&raw_entry.decl.value, env, &[]);
        env.visiting.pop();

        let preview = format_expr_preview(&val.value);
        let full_doc = match &raw_entry.decl.doc {
            Some(d) => format!("`= {preview}`\n\n{d}"),
            None => format!("`= {preview}`"),
        };
        self.program.symbols.set_doc(&raw_entry.sym_name, full_doc);

        let res = ResolvedLet {
            value: val,
            sym_name: raw_entry.sym_name.clone(),
            preview,
            doc: raw_entry.decl.doc.clone(),
            span: raw_entry.decl.span,
        };
        env.resolved.insert(name.to_string(), res.clone());
        Some(res)
    }

    fn lookup_let_in_env(
        &mut self,
        name: &str,
        ref_span: Span,
        env: &mut EvalEnv<'_>,
    ) -> Option<ResolvedLet> {
        if let Some(pos) = env.visiting.iter().position(|n| n == name) {
            let mut chain: Vec<&str> = env.visiting[pos..].iter().map(String::as_str).collect();
            chain.push(name);
            self.diags.push(Diagnostic::error(
                "E112",
                format!("cyclic `let` binding: {}", chain.join(" -> ")),
                ref_span,
            ));
            return None;
        }
        if let Some(res) = env.resolved.get(name).cloned() {
            self.program.symbols.record_ref(&res.sym_name, ref_span);
            return Some(res);
        }
        if env.raw.contains_key(name) {
            let res = self.resolve_raw_let(name, env)?;
            self.program.symbols.record_ref(&res.sym_name, ref_span);
            return Some(res);
        }
        if let Some(res) = env.parent.and_then(|p| p.bindings.get(name)).cloned() {
            self.program.symbols.record_ref(&res.sym_name, ref_span);
            return Some(res);
        }

        let candidates = env.all_names();
        let mut diag = Diagnostic::error(
            "E103",
            format!("undeclared `let` binding `let.{name}`"),
            ref_span,
        );
        if let Some(suggestion) = suggest_closest_str(name, candidates) {
            diag = diag.with_help(format!("did you mean `let.{suggestion}`?"));
        } else {
            diag = diag.with_help(format!(
                "declare `let {name} = ...` at top level or inside the enclosing `realm`"
            ));
        }
        self.diags.push(diag);
        None
    }

    pub(super) fn expand_expr_in_scope(
        &mut self,
        expr: &Spanned<Expr>,
        scope: &LetScope,
        flow_params: &[String],
    ) -> Spanned<Expr> {
        let empty_raw = BTreeMap::new();
        let mut empty_resolved = BTreeMap::new();
        let mut visiting = Vec::new();
        let mut env = EvalEnv {
            raw: &empty_raw,
            parent: Some(scope),
            resolved: &mut empty_resolved,
            visiting: &mut visiting,
        };
        self.eval_expr(expr, &mut env, flow_params)
    }

    pub(super) fn expand_string_in_scope(
        &mut self,
        s: &Spanned<String>,
        scope: &LetScope,
        flow_params: &[String],
    ) -> Spanned<String> {
        let empty_raw = BTreeMap::new();
        let mut empty_resolved = BTreeMap::new();
        let mut visiting = Vec::new();
        let mut env = EvalEnv {
            raw: &empty_raw,
            parent: Some(scope),
            resolved: &mut empty_resolved,
            visiting: &mut visiting,
        };
        let expanded = self.eval_string(&s.value, s.span, &mut env, flow_params);
        Spanned::new(expanded, s.span)
    }

    fn eval_expr(
        &mut self,
        expr: &Spanned<Expr>,
        env: &mut EvalEnv<'_>,
        flow_params: &[String],
    ) -> Spanned<Expr> {
        match &expr.value {
            Expr::String(s) => {
                let expanded = self.eval_string(s, expr.span, env, flow_params);
                Spanned::new(Expr::String(expanded), expr.span)
            }
            Expr::Path(p) if p.first() == Some("let") && p.segments.len() >= 2 => {
                let name = &p.segments[1].value;
                let ref_span = p.segments[0].span.merge(p.segments[1].span);
                let Some(res) = self.lookup_let_in_env(name, ref_span, env) else {
                    return Spanned::new(Expr::None, expr.span);
                };
                let mut cur = res.value;
                for seg in &p.segments[2..] {
                    cur = self.resolve_map_field(&cur, &seg.value, seg.span, &p.as_dotted());
                }
                Spanned::new(cur.value, expr.span)
            }
            Expr::Index { target, index } => {
                let is_let_rooted = expr_is_let_rooted(&target.value);
                let exp_target = self.eval_expr(target, env, flow_params);
                let exp_index = self.eval_expr(index, env, flow_params);
                if is_let_rooted {
                    match &exp_target.value {
                        Expr::Map(entries) => match &exp_index.value {
                            Expr::String(k) => {
                                return self.lookup_map_entry(entries, k, expr.span, "let map");
                            }
                            _ => {
                                self.diags.push(Diagnostic::error(
                                    "E105",
                                    "index into a `let` map must be a string",
                                    exp_index.span,
                                ));
                                return Spanned::new(Expr::None, expr.span);
                            }
                        },
                        Expr::List(items) => match &exp_index.value {
                            Expr::Int(i) => {
                                if *i >= 0 && (*i as usize) < items.len() {
                                    return Spanned::new(
                                        items[*i as usize].value.clone(),
                                        expr.span,
                                    );
                                }
                                self.diags.push(Diagnostic::error(
                                    "E105",
                                    format!(
                                        "index `{i}` out of bounds for `let` list of length {}",
                                        items.len()
                                    ),
                                    exp_index.span,
                                ));
                                return Spanned::new(Expr::None, expr.span);
                            }
                            _ => {
                                self.diags.push(Diagnostic::error(
                                    "E105",
                                    "index into a `let` list must be a non-negative integer",
                                    exp_index.span,
                                ));
                                return Spanned::new(Expr::None, expr.span);
                            }
                        },
                        Expr::None => return Spanned::new(Expr::None, expr.span),
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                "cannot index this `let` value (expected a map or list)",
                                expr.span,
                            ));
                            return Spanned::new(Expr::None, expr.span);
                        }
                    }
                }
                Spanned::new(
                    Expr::Index {
                        target: Box::new(exp_target),
                        index: Box::new(exp_index),
                    },
                    expr.span,
                )
            }
            Expr::List(items) => Spanned::new(
                Expr::List(
                    items
                        .iter()
                        .map(|it| self.eval_expr(it, env, flow_params))
                        .collect(),
                ),
                expr.span,
            ),
            Expr::Map(entries) => Spanned::new(
                Expr::Map(
                    entries
                        .iter()
                        .map(|(k, v)| (k.clone(), self.eval_expr(v, env, flow_params)))
                        .collect(),
                ),
                expr.span,
            ),
            Expr::Call { callee, args } => Spanned::new(
                Expr::Call {
                    callee: callee.clone(),
                    args: args
                        .iter()
                        .map(|a| self.eval_expr(a, env, flow_params))
                        .collect(),
                },
                expr.span,
            ),
            Expr::Unary { op, expr: inner } => {
                let inner_val = self.eval_expr(inner, env, flow_params);
                match (op, &inner_val.value) {
                    (UnaryOp::Not, Expr::Bool(b)) => Spanned::new(Expr::Bool(!b), expr.span),
                    _ => Spanned::new(
                        Expr::Unary {
                            op: *op,
                            expr: Box::new(inner_val),
                        },
                        expr.span,
                    ),
                }
            }
            Expr::Binary { op, lhs, rhs } => {
                let l = self.eval_expr(lhs, env, flow_params);
                let r = self.eval_expr(rhs, env, flow_params);
                if let Some(folded) = fold_binary(*op, &l.value, &r.value) {
                    return Spanned::new(folded, expr.span);
                }
                Spanned::new(
                    Expr::Binary {
                        op: *op,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                    },
                    expr.span,
                )
            }
            _ => expr.clone(),
        }
    }

    fn resolve_map_field(
        &mut self,
        target: &Spanned<Expr>,
        field: &str,
        field_span: Span,
        full_path: &str,
    ) -> Spanned<Expr> {
        match &target.value {
            Expr::Map(entries) => self.lookup_map_entry(entries, field, field_span, full_path),
            Expr::None => Spanned::new(Expr::None, field_span),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!("cannot access field `.{field}` on `{full_path}` (value is not a map)"),
                    field_span,
                ));
                Spanned::new(Expr::None, field_span)
            }
        }
    }

    fn lookup_map_entry(
        &mut self,
        entries: &[(Spanned<String>, Spanned<Expr>)],
        key: &str,
        span: Span,
        label: &str,
    ) -> Spanned<Expr> {
        if let Some((_, val)) = entries.iter().find(|(k, _)| k.value == key) {
            return Spanned::new(val.value.clone(), span);
        }
        let mut diag =
            Diagnostic::error("E103", format!("key `{key}` not found in `{label}`"), span);
        if let Some(suggestion) =
            suggest_closest_str(key, entries.iter().map(|(k, _)| k.value.as_str()))
        {
            diag = diag.with_help(format!("did you mean `{suggestion}`?"));
        }
        self.diags.push(diag);
        Spanned::new(Expr::None, span)
    }

    fn eval_string(
        &mut self,
        s: &str,
        span: Span,
        env: &mut EvalEnv<'_>,
        flow_params: &[String],
    ) -> String {
        if !s.contains("${") {
            return s.to_string();
        }
        let exact_spans = !span.is_dummy() && span.end.saturating_sub(span.start) == s.len() + 2;
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'{') {
                // Find matching closing `}`
                let mut depth = 1usize;
                let mut j = i + 2;
                while j < bytes.len() && depth > 0 {
                    match bytes[j] {
                        b'{' => depth += 1,
                        b'}' => depth -= 1,
                        _ => {}
                    }
                    if depth > 0 {
                        j += 1;
                    }
                }
                if depth != 0 {
                    out.push_str(&s[i..]);
                    break;
                }

                let inner = &s[i + 2..j];
                let trimmed = inner.trim();
                let lead_ws = inner.len() - inner.trim_start().len();

                if let Some(rest) = trimmed.strip_prefix("let.") {
                    let name_end = rest.find(['.', '[']).unwrap_or(rest.len());
                    let name = &rest[..name_end];
                    let suffix = &rest[name_end..];
                    let ref_span = if exact_spans && !name.is_empty() {
                        let ref_start = span.start + 1 + i + 2 + lead_ws;
                        let ref_end = ref_start + "let.".len() + name.len();
                        Span::new(span.file, ref_start, ref_end)
                    } else if exact_spans {
                        let ref_start = span.start + 1 + i + 2 + lead_ws;
                        let ref_end = ref_start + trimmed.len();
                        Span::new(span.file, ref_start, ref_end)
                    } else {
                        Span::dummy()
                    };
                    let full_interp_span = if exact_spans {
                        let start = span.start + 1 + i + 2 + lead_ws;
                        Span::new(span.file, start, start + trimmed.len())
                    } else {
                        span
                    };

                    if name.is_empty() {
                        self.diags.push(Diagnostic::error(
                            "E103",
                            "empty `let.` interpolation in string",
                            full_interp_span,
                        ));
                    } else if let Some(res) = self.lookup_let_in_env(name, ref_span, env) {
                        let mut cur = res.value;
                        if !suffix.is_empty() {
                            cur =
                                self.resolve_interp_suffix(cur, suffix, full_interp_span, trimmed);
                        }
                        match expr_to_interpolated_string(&cur.value) {
                            Some(rendered) => out.push_str(&rendered),
                            None => {
                                self.diags.push(
                                    Diagnostic::error(
                                        "E105",
                                        format!(
                                            "cannot interpolate non-scalar `{trimmed}` inside a string"
                                        ),
                                        full_interp_span,
                                    )
                                    .with_help(
                                        "only string, integer, boolean, duration, or `var.*` bindings can be interpolated inside strings",
                                    ),
                                );
                            }
                        }
                    }
                } else if !trimmed.is_empty()
                    && trimmed
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && !flow_params.iter().any(|p| p == trimmed)
                    && env.has_binding(trimmed)
                {
                    let err_span = if exact_spans {
                        let start = span.start + 1 + i + 2 + lead_ws;
                        Span::new(span.file, start, start + trimmed.len())
                    } else {
                        span
                    };
                    self.diags.push(
                        Diagnostic::error(
                            "E103",
                            format!(
                                "interpolation `${{{trimmed}}}` must use the `let.` prefix to reference `let {trimmed}`"
                            ),
                            err_span,
                        )
                        .with_help(format!("use `${{let.{trimmed}}}` instead")),
                    );
                    out.push_str(&s[i..=j]);
                } else {
                    // Preserve HCL runtime interpolations (`${var.x}`, `${keycloak_realm.x.id}`)
                    // and flow template parameters (`${label}`).
                    out.push_str(&s[i..=j]);
                }

                i = j + 1;
            } else {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }

        out
    }

    fn resolve_interp_suffix(
        &mut self,
        mut cur: Spanned<Expr>,
        mut suffix: &str,
        span: Span,
        full_expr: &str,
    ) -> Spanned<Expr> {
        while !suffix.is_empty() {
            if let Some(rest) = suffix.strip_prefix('.') {
                let end = rest.find(['.', '[']).unwrap_or(rest.len());
                let field = &rest[..end];
                cur = self.resolve_map_field(&cur, field, span, full_expr);
                suffix = &rest[end..];
            } else if let Some(rest) = suffix.strip_prefix('[') {
                let Some(close) = rest.find(']') else {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!("unclosed `[` in interpolation `{full_expr}`"),
                        span,
                    ));
                    return Spanned::new(Expr::None, span);
                };
                let idx_raw = rest[..close].trim();
                suffix = &rest[close + 1..];
                if let Some(key) = idx_raw
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| {
                        idx_raw
                            .strip_prefix('\'')
                            .and_then(|s| s.strip_suffix('\''))
                    })
                {
                    cur = self.resolve_map_field(&cur, key, span, full_expr);
                } else if let Ok(idx) = idx_raw.parse::<usize>() {
                    match &cur.value {
                        Expr::List(items) if idx < items.len() => {
                            cur = Spanned::new(items[idx].value.clone(), span);
                        }
                        Expr::List(items) => {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                format!(
                                    "index `{idx}` out of bounds for `{full_expr}` (length {})",
                                    items.len()
                                ),
                                span,
                            ));
                            return Spanned::new(Expr::None, span);
                        }
                        Expr::None => return Spanned::new(Expr::None, span),
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                format!("cannot index `{full_expr}` with `[{idx}]` (not a list)"),
                                span,
                            ));
                            return Spanned::new(Expr::None, span);
                        }
                    }
                } else {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!("invalid index `[{idx_raw}]` in interpolation `{full_expr}`"),
                        span,
                    ));
                    return Spanned::new(Expr::None, span);
                }
            } else {
                break;
            }
        }
        cur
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

fn expr_is_let_rooted(expr: &Expr) -> bool {
    match expr {
        Expr::Path(p) => p.first() == Some("let") && p.segments.len() >= 2,
        Expr::Index { target, .. } => expr_is_let_rooted(&target.value),
        _ => false,
    }
}

fn expr_to_interpolated_string(expr: &Expr) -> Option<String> {
    match expr {
        Expr::String(s) => Some(s.clone()),
        Expr::Int(i) => Some(i.to_string()),
        Expr::Bool(b) => Some(b.to_string()),
        Expr::Duration { raw, .. } => Some(raw.clone()),
        Expr::Path(p) if p.first() == Some("var") => Some(format!("${{{}}}", p.as_dotted())),
        _ => None,
    }
}

fn fold_binary(op: BinaryOp, lhs: &Expr, rhs: &Expr) -> Option<Expr> {
    match (op, lhs, rhs) {
        (BinaryOp::And, Expr::Bool(a), Expr::Bool(b)) => Some(Expr::Bool(*a && *b)),
        (BinaryOp::Or, Expr::Bool(a), Expr::Bool(b)) => Some(Expr::Bool(*a || *b)),
        (BinaryOp::Eq, Expr::Bool(a), Expr::Bool(b)) => Some(Expr::Bool(a == b)),
        (BinaryOp::Neq, Expr::Bool(a), Expr::Bool(b)) => Some(Expr::Bool(a != b)),
        (BinaryOp::Eq, Expr::Int(a), Expr::Int(b)) => Some(Expr::Bool(a == b)),
        (BinaryOp::Neq, Expr::Int(a), Expr::Int(b)) => Some(Expr::Bool(a != b)),
        (BinaryOp::Eq, Expr::String(a), Expr::String(b)) => Some(Expr::Bool(a == b)),
        (BinaryOp::Neq, Expr::String(a), Expr::String(b)) => Some(Expr::Bool(a != b)),
        _ => None,
    }
}

pub(super) fn format_expr_preview(expr: &Expr) -> String {
    let raw = match expr {
        Expr::String(s) => format!("{s:?}"),
        Expr::Int(i) => i.to_string(),
        Expr::Bool(b) => b.to_string(),
        Expr::Duration { raw, .. } => raw.clone(),
        Expr::None => "none".to_string(),
        Expr::SelfRef => "self".to_string(),
        Expr::Path(p) => p.as_dotted(),
        Expr::List(items) => {
            let parts: Vec<String> = items
                .iter()
                .map(|i| format_expr_preview(&i.value))
                .collect();
            format!("[{}]", parts.join(", "))
        }
        Expr::Map(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{} = {}", k.value, format_expr_preview(&v.value)))
                .collect();
            format!("{{ {} }}", parts.join(", "))
        }
        Expr::Call { callee, args } => {
            let parts: Vec<String> = args.iter().map(|a| format_expr_preview(&a.value)).collect();
            format!("{}({})", callee.as_dotted(), parts.join(", "))
        }
        Expr::Index { target, index } => format!(
            "{}[{}]",
            format_expr_preview(&target.value),
            format_expr_preview(&index.value)
        ),
        Expr::Unary { op, expr } => {
            let sym = match op {
                UnaryOp::Not => "!",
            };
            format!("{sym}{}", format_expr_preview(&expr.value))
        }
        Expr::Binary { op, lhs, rhs } => {
            let sym = match op {
                BinaryOp::Eq => "==",
                BinaryOp::Neq => "!=",
                BinaryOp::And => "&&",
                BinaryOp::Or => "||",
            };
            format!(
                "{} {sym} {}",
                format_expr_preview(&lhs.value),
                format_expr_preview(&rhs.value)
            )
        }
    };
    if raw.len() > 80 {
        let mut end = 77;
        while !raw.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &raw[..end])
    } else {
        raw
    }
}
