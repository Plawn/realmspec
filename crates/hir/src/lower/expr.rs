//! Expression lowering, typed value coercion, var type-checking, and scope/claim resolution.

use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, Span, Spanned};
use realmspec_syntax::ast::*;

use crate::catalogue::{format_keycloak_duration, is_builtin_scope};
use crate::ids::{ScopeName, VarName};
use crate::lower::LowerCtx;
use crate::model::{ExternSymbol, HclExpr, VarType};

fn format_allowed(allowed: &[&str]) -> String {
    allowed
        .iter()
        .map(|v| format!("`{v}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

impl LowerCtx {
    pub(super) fn push_e105(&mut self, msg: impl Into<String>, span: Span) {
        self.diags.push(Diagnostic::error("E105", msg, span));
    }

    pub(super) fn lower_hcl_expr(
        &mut self,
        expr: &Spanned<Expr>,
        env: &HashMap<String, String>,
    ) -> HclExpr {
        match &expr.value {
            Expr::String(s) => HclExpr::String(interpolate(s, env)),
            Expr::Int(i) => HclExpr::Int(*i),
            Expr::Bool(b) => HclExpr::Bool(*b),
            Expr::Duration { seconds, .. } => HclExpr::String(format_keycloak_duration(*seconds)),
            Expr::None | Expr::Missing => HclExpr::Null,
            Expr::SelfRef => HclExpr::String("self".to_string()),
            Expr::Path(p) => {
                if p.segments.len() == 2 && p.first() == Some("var") {
                    let vname = &p.segments[1].value;
                    if !self.program.variables.contains_key(vname.as_str()) {
                        self.diags.push(Diagnostic::error(
                            "E103",
                            format!("undeclared variable `var.{vname}`"),
                            p.span,
                        ));
                    } else {
                        self.program
                            .symbols
                            .record_ref(&format!("var.{vname}"), p.span);
                    }
                    HclExpr::VarRef(VarName::from(vname.clone()))
                } else if p.segments.len() == 3 && p.first() == Some("var") {
                    let vname = &p.segments[1].value;
                    let key = &p.segments[2].value;
                    let var_span = p.segments[0].span.merge(p.segments[1].span);
                    if let Some(tf_var) = self.program.variables.get_mut(vname.as_str()) {
                        self.program
                            .symbols
                            .record_ref(&format!("var.{vname}"), var_span);
                        if tf_var.var_type.is_map() {
                            tf_var.required_keys.insert(key.clone());
                            HclExpr::VarIndex {
                                var: VarName::from(vname.clone()),
                                index: Box::new(HclExpr::String(key.clone())),
                            }
                        } else if matches!(tf_var.var_type, VarType::RawHcl { .. } | VarType::Any) {
                            HclExpr::Raw(p.as_dotted())
                        } else {
                            let ty_name = tf_var.var_type.display_dsl();
                            self.push_e105(
                                format!(
                                    "cannot access key `.{key}` on `var.{vname}` of type `{ty_name}` (expected `map(...)` or `object(...)`)"
                                ),
                                p.span,
                            );
                            HclExpr::Null
                        }
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E103",
                            format!("undeclared variable `var.{vname}`"),
                            var_span,
                        ));
                        HclExpr::VarIndex {
                            var: VarName::from(vname.clone()),
                            index: Box::new(HclExpr::String(key.clone())),
                        }
                    }
                } else {
                    HclExpr::String(p.as_dotted())
                }
            }
            Expr::Call { callee, args } => {
                let rendered_args: Vec<String> =
                    args.iter().filter_map(format_hcl_type_expr).collect();
                HclExpr::Raw(format!(
                    "{}({})",
                    callee.as_dotted(),
                    rendered_args.join(", ")
                ))
            }
            Expr::Index { target, index } => {
                if let Expr::Path(p) = &target.value
                    && p.segments.len() == 2
                    && p.first() == Some("var")
                {
                    let vname = &p.segments[1].value;
                    let idx = self.lower_hcl_expr(index, env);
                    if let Some(tf_var) = self.program.variables.get_mut(vname.as_str()) {
                        self.program
                            .symbols
                            .record_ref(&format!("var.{vname}"), p.span);
                        if !tf_var.var_type.is_map()
                            && !matches!(
                                tf_var.var_type,
                                VarType::List(_) | VarType::Any | VarType::RawHcl { .. }
                            )
                        {
                            let ty_name = tf_var.var_type.display_dsl();
                            self.push_e105(
                                format!(
                                    "cannot index `var.{vname}` of type `{ty_name}` (expected `map(...)` or `list(...)`)"
                                ),
                                expr.span,
                            );
                        } else if tf_var.var_type.is_map()
                            && let HclExpr::String(ref key) = idx
                        {
                            tf_var.required_keys.insert(key.clone());
                        }
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E103",
                            format!("undeclared variable `var.{vname}`"),
                            p.span,
                        ));
                    }
                    return HclExpr::VarIndex {
                        var: VarName::from(vname.clone()),
                        index: Box::new(idx),
                    };
                }
                self.push_e105(
                    "indexing is only supported on `var.<map>[<key>]` (prefer dot-access `var.<map>.<key>`)",
                    expr.span,
                );
                HclExpr::Null
            }
            Expr::List(items) => HclExpr::List(
                items
                    .iter()
                    .map(|it| self.lower_hcl_expr(it, env))
                    .collect(),
            ),
            Expr::Map(entries) => HclExpr::Map(
                entries
                    .iter()
                    .map(|(k, v)| (k.value.clone(), self.lower_hcl_expr(v, env)))
                    .collect(),
            ),
            Expr::Unary {
                op: UnaryOp::Not,
                expr: inner,
            } => HclExpr::UnaryNot(Box::new(self.lower_hcl_expr(inner, env))),
            Expr::Binary { op, lhs, rhs } => HclExpr::Binary {
                op: *op,
                lhs: Box::new(self.lower_hcl_expr(lhs, env)),
                rhs: Box::new(self.lower_hcl_expr(rhs, env)),
            },
        }
    }

    pub(super) fn eval_template_arg_str(
        &mut self,
        expr: &Spanned<Expr>,
        env: &HashMap<String, String>,
    ) -> Option<String> {
        match &expr.value {
            Expr::String(s) => Some(interpolate(s, env)),
            Expr::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
            Expr::Int(i) => Some(i.to_string()),
            Expr::Path(p) => {
                let dotted = p.as_dotted();
                Some(env.get(&dotted).cloned().unwrap_or(dotted))
            }
            _ => {
                self.push_e105(
                    "expected string, bool, int, or parameter reference",
                    expr.span,
                );
                None
            }
        }
    }

    pub(super) fn expect_string_val(&mut self, expr: &Spanned<Expr>) -> Option<String> {
        match &expr.value {
            Expr::String(s) => Some(s.clone()),
            _ => {
                self.push_e105("expected string literal", expr.span);
                None
            }
        }
    }

    pub(super) fn expect_ident_val(&mut self, expr: &Spanned<Expr>, what: &str) -> Option<String> {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 1 => Some(p.segments[0].value.clone()),
            Expr::String(s) => {
                self.diags.push(
                    Diagnostic::error(
                        "E105",
                        format!(
                            "expected bare identifier for {what}, not string literal `\"{s}\"`"
                        ),
                        expr.span,
                    )
                    .with_help(format!("write `{s}` without quotes")),
                );
                None
            }
            _ => {
                self.push_e105(format!("expected bare identifier for {what}"), expr.span);
                None
            }
        }
    }

    pub(super) fn expect_enum_val(
        &mut self,
        expr: &Spanned<Expr>,
        attr_name: &str,
        allowed: &[&str],
    ) -> Option<String> {
        let raw = match &expr.value {
            Expr::None => "none".to_string(),
            Expr::Path(p) if p.segments.len() == 1 => p.segments[0].value.clone(),
            Expr::String(s) => {
                self.diags.push(
                    Diagnostic::error(
                        "E105",
                        format!(
                            "`{attr_name}` expects a bare enum symbol ({}), not string literal `\"{s}\"`",
                            format_allowed(allowed)
                        ),
                        expr.span,
                    )
                    .with_help(format!("write `{s}` without quotes")),
                );
                return None;
            }
            _ => {
                self.push_e105(
                    format!(
                        "`{attr_name}` expects a bare enum symbol ({})",
                        format_allowed(allowed)
                    ),
                    expr.span,
                );
                return None;
            }
        };
        if allowed.contains(&raw.as_str()) {
            Some(raw)
        } else {
            self.diags.push(Diagnostic::error(
                "E107",
                format!(
                    "invalid `{attr_name}` value `{raw}`; expected {}",
                    format_allowed(allowed)
                ),
                expr.span,
            ));
            None
        }
    }

    pub(super) fn set_enum(
        &mut self,
        target: &mut String,
        expr: &Spanned<Expr>,
        attr_name: &str,
        allowed: &[&str],
    ) {
        if let Some(v) = self.expect_enum_val(expr, attr_name, allowed) {
            *target = v;
        }
    }

    fn expect_list_with<T>(
        &mut self,
        expr: &Spanned<Expr>,
        err_msg: impl Into<String>,
        mut f: impl FnMut(&mut Self, &Spanned<Expr>) -> Option<T>,
    ) -> Option<Vec<T>> {
        match &expr.value {
            Expr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    if let Some(v) = f(self, it) {
                        out.push(v);
                    }
                }
                Some(out)
            }
            _ => {
                self.push_e105(err_msg, expr.span);
                None
            }
        }
    }

    pub(super) fn expect_ident_list(
        &mut self,
        expr: &Spanned<Expr>,
        what: &str,
    ) -> Option<Vec<String>> {
        self.expect_list_with(
            expr,
            format!("expected list of bare identifiers for {what}"),
            |ctx, it| ctx.expect_ident_val(it, what),
        )
    }

    pub(super) fn expect_ident_or_string_val(&mut self, expr: &Spanned<Expr>) -> Option<String> {
        match &expr.value {
            Expr::String(s) => Some(s.clone()),
            Expr::Path(p) => Some(p.as_dotted()),
            _ => {
                self.push_e105("expected identifier or string literal", expr.span);
                None
            }
        }
    }

    pub(super) fn expect_bool_val(&mut self, expr: &Spanned<Expr>) -> Option<bool> {
        match &expr.value {
            Expr::Bool(b) => Some(*b),
            _ => {
                self.push_e105("expected boolean (`true` or `false`)", expr.span);
                None
            }
        }
    }

    pub(super) fn expect_duration_str(&mut self, expr: &Spanned<Expr>) -> Option<String> {
        match &expr.value {
            Expr::Duration { seconds, .. } => Some(format_keycloak_duration(*seconds)),
            _ => {
                self.push_e105(
                    "expected duration literal (e.g. `5m`, `14d`, `60d`)",
                    expr.span,
                );
                None
            }
        }
    }

    pub(super) fn expect_int_val(&mut self, expr: &Spanned<Expr>) -> Option<i64> {
        match expr.value {
            Expr::Int(i) => Some(i),
            _ => {
                self.push_e105("expected integer literal", expr.span);
                None
            }
        }
    }

    pub(super) fn expect_duration_secs(&mut self, expr: &Spanned<Expr>) -> Option<i64> {
        match expr.value {
            Expr::Duration { seconds, .. } => i64::try_from(seconds).ok().or_else(|| {
                self.push_e105("duration exceeds signed 64-bit seconds", expr.span);
                None
            }),
            _ => {
                self.push_e105(
                    "expected duration literal (e.g. `30s`, `15m`, `12h`)",
                    expr.span,
                );
                None
            }
        }
    }

    pub(super) fn expect_string_map(
        &mut self,
        expr: &Spanned<Expr>,
    ) -> Option<BTreeMap<String, String>> {
        match &expr.value {
            Expr::Map(entries) => {
                let mut map = BTreeMap::new();
                for (k, v) in entries {
                    if let Some(vs) = self.expect_string_val(v) {
                        map.insert(k.value.clone(), vs);
                    }
                }
                Some(map)
            }
            _ => {
                self.push_e105(
                    "expected map of string values (`{ key = \"value\" }`)",
                    expr.span,
                );
                None
            }
        }
    }

    pub(super) fn expect_string_list(&mut self, expr: &Spanned<Expr>) -> Option<Vec<String>> {
        self.expect_list_with(expr, "expected list of strings", Self::expect_string_val)
    }

    pub(super) fn set_bool(&mut self, target: &mut bool, expr: &Spanned<Expr>) {
        if let Some(b) = self.expect_bool_val(expr) {
            *target = b;
        }
    }

    pub(super) fn set_str(&mut self, target: &mut String, expr: &Spanned<Expr>) {
        if let Some(s) = self.expect_string_val(expr) {
            *target = s;
        }
    }

    pub(super) fn set_int(&mut self, target: &mut i64, expr: &Spanned<Expr>) {
        if let Some(i) = self.expect_int_val(expr) {
            *target = i;
        }
    }

    pub(super) fn set_duration_secs(&mut self, target: &mut i64, expr: &Spanned<Expr>) {
        if let Some(s) = self.expect_duration_secs(expr) {
            *target = s;
        }
    }

    pub(super) fn set_str_list(&mut self, target: &mut Vec<String>, expr: &Spanned<Expr>) {
        if let Some(list) = self.expect_string_list(expr) {
            *target = list;
        }
    }

    fn check_var_type(
        &mut self,
        vname: &str,
        span: Span,
        context: &str,
        expected_desc: &str,
        suggested_type: &str,
        ok: impl FnOnce(&VarType) -> bool,
    ) {
        if let Some(tf_var) = self.program.variables.get(vname)
            && !ok(&tf_var.var_type)
        {
            self.diags.push(
                Diagnostic::error(
                    "E105",
                    format!(
                        "`var.{vname}` has type `{}` — expected {expected_desc} for {context}",
                        tf_var.var_type.display_dsl()
                    ),
                    span,
                )
                .with_help(format!("declare `var {vname}: {suggested_type}`")),
            );
        }
    }

    pub(super) fn check_secret_var_expr(&mut self, expr: &Spanned<Expr>, context: &str) {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("var") => {
                self.check_var_type(
                    &p.segments[1].value,
                    expr.span,
                    context,
                    "`secret`",
                    "secret",
                    |ty| matches!(ty, VarType::Secret | VarType::Any),
                );
            }
            Expr::Path(p) if p.segments.len() == 3 && p.first() == Some("var") => {
                self.check_var_type(
                    &p.segments[1].value,
                    expr.span,
                    context,
                    "`map(secret)`",
                    "map(secret)",
                    |ty| {
                        matches!(
                            ty,
                            VarType::Map(inner) if matches!(inner.as_ref(), VarType::Secret | VarType::Any)
                        ) || matches!(
                            ty,
                            VarType::Any | VarType::RawHcl { sensitive: true, .. }
                        )
                    },
                );
            }
            Expr::Index { target, .. } => {
                if let Expr::Path(p) = &target.value
                    && p.segments.len() == 2
                    && p.first() == Some("var")
                {
                    self.check_var_type(
                        &p.segments[1].value,
                        expr.span,
                        context,
                        "`map(secret)`",
                        "map(secret)",
                        |ty| {
                            matches!(
                                ty,
                                VarType::Map(inner) if matches!(inner.as_ref(), VarType::Secret | VarType::Any)
                            ) || matches!(ty, VarType::Any)
                        },
                    );
                }
            }
            _ => {}
        }
    }

    pub(super) fn check_url_var_expr(&mut self, expr: &Spanned<Expr>, context: &str) {
        if let Expr::Path(p) = &expr.value
            && p.segments.len() == 2
            && p.first() == Some("var")
        {
            self.check_var_type(
                &p.segments[1].value,
                expr.span,
                context,
                "`url` (or `string`)",
                "url",
                |ty| matches!(ty, VarType::Url | VarType::String | VarType::Any),
            );
        }
    }

    pub(super) fn check_bool_var_expr(&mut self, expr: &Spanned<Expr>, context: &str) {
        if let Expr::Path(p) = &expr.value
            && p.segments.len() == 2
            && p.first() == Some("var")
        {
            self.check_var_type(
                &p.segments[1].value,
                expr.span,
                context,
                "`bool`",
                "bool",
                |ty| matches!(ty, VarType::Bool | VarType::Any),
            );
        }
    }

    /// Resolve a bare scope symbol (optional `extern idp` scope, global `extern scope`,
    /// built-in OIDC scope, or realm `client_scope`) into its wire scope name.
    pub(super) fn resolve_scope_symbol_in(
        &mut self,
        realm_name: &str,
        extern_idp: Option<&str>,
        expr: &Spanned<Expr>,
    ) -> Option<ScopeName> {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 1 => {
                let sym = &p.segments[0].value;
                if let Some(idp_name) = extern_idp
                    && let Some(ext) = self
                        .program
                        .extern_idps
                        .get(idp_name)
                        .and_then(|e| e.scopes.get(sym.as_str()))
                {
                    let wire = ext.wire_name.clone();
                    self.program
                        .symbols
                        .record_ref(&format!("extern.idp.{idp_name}.scope.{sym}"), expr.span);
                    return Some(ScopeName::from(wire));
                }
                if let Some(ext) = self.program.extern_scopes.get(sym.as_str()) {
                    let wire = ext.wire_name.clone();
                    self.program
                        .symbols
                        .record_ref(&format!("extern.scope.{sym}"), expr.span);
                    return Some(ScopeName::from(wire));
                }
                if is_builtin_scope(sym) {
                    return Some(ScopeName::from(sym.clone()));
                }
                self.program
                    .symbols
                    .record_ref(&format!("realm.{realm_name}.client_scope.{sym}"), expr.span);
                Some(ScopeName::from(sym.clone()))
            }
            Expr::String(s) => {
                self.diags.push(
                    Diagnostic::error(
                        "E105",
                        format!("scope `{s}` must be a symbol, not a string literal"),
                        expr.span,
                    )
                    .with_help(format!(
                        "write `{s}` without quotes, or declare `extern scope <alias> = \"{s}\"` for external scopes"
                    )),
                );
                None
            }
            _ => {
                self.push_e105(
                    "expected OIDC scope symbol (e.g. `profile`, `email`, or a declared `client_scope` / `extern scope`)",
                    expr.span,
                );
                None
            }
        }
    }

    pub(super) fn resolve_scope_list(
        &mut self,
        realm_name: &str,
        expr: &Spanned<Expr>,
    ) -> Option<Vec<ScopeName>> {
        self.resolve_scope_list_in(realm_name, None, expr)
    }

    pub(super) fn resolve_scope_list_in(
        &mut self,
        realm_name: &str,
        extern_idp: Option<&str>,
        expr: &Spanned<Expr>,
    ) -> Option<Vec<ScopeName>> {
        self.expect_list_with(
            expr,
            "expected list of OIDC scope symbols (e.g. `[profile, email, roles]`)",
            |ctx, it| ctx.resolve_scope_symbol_in(realm_name, extern_idp, it),
        )
    }

    /// Look up an `extern claim` by alias: enclosing `extern idp` first, then global.
    pub(super) fn lookup_extern_claim(
        &self,
        _realm_name: &str,
        extern_idp: Option<&str>,
        claim_alias: &str,
    ) -> Option<(String, &ExternSymbol)> {
        if let Some(idp_name) = extern_idp
            && let Some(ext) = self
                .program
                .extern_idps
                .get(idp_name)
                .and_then(|e| e.claims.get(claim_alias))
        {
            return Some((format!("extern.idp.{idp_name}.claim.{claim_alias}"), ext));
        }
        self.program
            .extern_claims
            .get(claim_alias)
            .map(|ext| (format!("extern.claim.{claim_alias}"), ext))
    }

    /// Resolve a claim symbol against `extern idp` / global `extern claim` declarations.
    pub(super) fn resolve_claim_symbol(
        &mut self,
        realm_name: &str,
        claim: &Spanned<String>,
    ) -> String {
        self.resolve_claim_symbol_in(realm_name, None, claim)
    }

    pub(super) fn resolve_claim_symbol_in(
        &mut self,
        realm_name: &str,
        extern_idp: Option<&str>,
        claim: &Spanned<String>,
    ) -> String {
        let sym = &claim.value;
        if let Some((qn, ext)) = self.lookup_extern_claim(realm_name, extern_idp, sym) {
            let wire = ext.wire_name.clone();
            self.program.symbols.record_ref(&qn, claim.span);
            return wire;
        }
        sym.clone()
    }
}

pub(super) fn interpolate(input: &str, env: &HashMap<String, String>) -> String {
    let mut out = input.to_string();
    for (k, v) in env {
        out = out.replace(&format!("${{{k}}}"), v);
    }
    out
}

fn format_hcl_type_expr(expr: &Spanned<Expr>) -> Option<String> {
    match &expr.value {
        Expr::String(s) => Some(s.clone()),
        Expr::Path(p) => Some(p.as_dotted()),
        Expr::Call { callee, args } => {
            let rendered: Option<Vec<_>> = args.iter().map(format_hcl_type_expr).collect();
            Some(format!("{}({})", callee.as_dotted(), rendered?.join(", ")))
        }
        Expr::List(items) => {
            let rendered: Option<Vec<_>> = items.iter().map(format_hcl_type_expr).collect();
            Some(format!("[{}]", rendered?.join(", ")))
        }
        Expr::Map(entries) => {
            let rendered: Option<Vec<_>> = entries
                .iter()
                .map(|(k, v)| Some(format!("{} = {}", k.value, format_hcl_type_expr(v)?)))
                .collect();
            Some(format!("{{ {} }}", rendered?.join(", ")))
        }
        _ => None,
    }
}

pub(super) fn extract_group_path_from_ref(path: &Path, expected_realm: &str) -> String {
    let segs: Vec<&str> = path.segments.iter().map(|s| s.value.as_str()).collect();
    if segs.len() >= 4 && segs[0] == "realm" && segs[1] == expected_realm && segs[2] == "group" {
        segs[3..].join("/")
    } else if segs.len() >= 2 && segs[0] == "group" {
        segs[1..].join("/")
    } else {
        path.as_dotted()
    }
}
