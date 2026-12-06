use std::collections::BTreeMap;

use realmspec_source::{Diagnostic, Span, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::suggest_closest_str;
use crate::lower::LowerCtx;

use super::{EvalEnv, LetScope, ResolvedLet};

impl LowerCtx {
    pub(super) fn resolve_raw_let(
        &mut self,
        name: &str,
        env: &mut EvalEnv<'_>,
    ) -> Option<ResolvedLet> {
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
        let found = env
            .resolved
            .get(name)
            .cloned()
            .or_else(|| {
                env.raw
                    .contains_key(name)
                    .then(|| self.resolve_raw_let(name, env))
                    .flatten()
            })
            .or_else(|| env.parent.and_then(|p| p.bindings.get(name)).cloned());

        if let Some(res) = found {
            self.program.symbols.record_ref(&res.sym_name, ref_span);
            return Some(res);
        }

        let help = match suggest_closest_str(name, env.all_names()) {
            Some(s) => format!("did you mean `let.{s}`?"),
            None => {
                format!("declare `let {name} = ...` at top level or inside the enclosing `realm`")
            }
        };
        self.diags.push(
            Diagnostic::error(
                "E103",
                format!("undeclared `let` binding `let.{name}`"),
                ref_span,
            )
            .with_help(help),
        );
        None
    }

    pub(super) fn expand_expr_mut(
        &mut self,
        expr: &mut Spanned<Expr>,
        scope: &LetScope,
        flow_params: &[String],
    ) {
        let empty_raw = BTreeMap::new();
        let mut empty_resolved = BTreeMap::new();
        let mut visiting = Vec::new();
        let mut env = EvalEnv {
            raw: &empty_raw,
            parent: Some(scope),
            resolved: &mut empty_resolved,
            visiting: &mut visiting,
        };
        *expr = self.eval_expr(expr, &mut env, flow_params);
    }

    pub(super) fn expand_string_mut(
        &mut self,
        s: &mut Spanned<String>,
        scope: &LetScope,
        flow_params: &[String],
    ) {
        if !s.value.contains("${") {
            return;
        }
        let empty_raw = BTreeMap::new();
        let mut empty_resolved = BTreeMap::new();
        let mut visiting = Vec::new();
        let mut env = EvalEnv {
            raw: &empty_raw,
            parent: Some(scope),
            resolved: &mut empty_resolved,
            visiting: &mut visiting,
        };
        s.value = self.eval_string(&s.value, s.span, &mut env, flow_params);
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
                    return self.eval_let_index(&exp_target, &exp_index, expr.span);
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

    fn eval_let_index(
        &mut self,
        target: &Spanned<Expr>,
        index: &Spanned<Expr>,
        span: Span,
    ) -> Spanned<Expr> {
        match &target.value {
            Expr::Map(entries) => match &index.value {
                Expr::String(k) => self.lookup_map_entry(entries, k, span, "let map"),
                _ => {
                    self.push_e105("index into a `let` map must be a string", index.span);
                    Spanned::new(Expr::None, span)
                }
            },
            Expr::List(items) => match &index.value {
                Expr::Int(i) if *i >= 0 && (*i as usize) < items.len() => {
                    Spanned::new(items[*i as usize].value.clone(), span)
                }
                Expr::Int(i) => {
                    self.push_e105(
                        format!(
                            "index `{i}` out of bounds for `let` list of length {}",
                            items.len()
                        ),
                        index.span,
                    );
                    Spanned::new(Expr::None, span)
                }
                _ => {
                    self.push_e105(
                        "index into a `let` list must be a non-negative integer",
                        index.span,
                    );
                    Spanned::new(Expr::None, span)
                }
            },
            Expr::None => Spanned::new(Expr::None, span),
            _ => {
                self.push_e105(
                    "cannot index this `let` value (expected a map or list)",
                    span,
                );
                Spanned::new(Expr::None, span)
            }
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
                self.push_e105(
                    format!("cannot access field `.{field}` on `{full_path}` (value is not a map)"),
                    field_span,
                );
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
                let interp_start = span.start + 1 + i + 2 + lead_ws;
                let full_interp_span = if exact_spans {
                    Span::new(span.file, interp_start, interp_start + trimmed.len())
                } else {
                    span
                };

                if let Some(rest) = trimmed.strip_prefix("let.") {
                    let name_end = rest.find(['.', '[']).unwrap_or(rest.len());
                    let (name, suffix) = (&rest[..name_end], &rest[name_end..]);
                    let ref_span = if exact_spans {
                        let len = if name.is_empty() {
                            trimmed.len()
                        } else {
                            4 + name.len()
                        };
                        Span::new(span.file, interp_start, interp_start + len)
                    } else {
                        Span::dummy()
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
                            None => self.diags.push(
                                Diagnostic::error(
                                    "E105",
                                    format!("cannot interpolate non-scalar `{trimmed}` inside a string"),
                                    full_interp_span,
                                )
                                .with_help(
                                    "only string, integer, boolean, duration, or `var.*` bindings can be interpolated inside strings",
                                ),
                            ),
                        }
                    }
                } else if !trimmed.is_empty()
                    && trimmed
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && !flow_params.iter().any(|p| p == trimmed)
                    && env.has_binding(trimmed)
                {
                    self.diags.push(
                        Diagnostic::error(
                            "E103",
                            format!(
                                "interpolation `${{{trimmed}}}` must use the `let.` prefix to reference `let {trimmed}`"
                            ),
                            full_interp_span,
                        )
                        .with_help(format!("use `${{let.{trimmed}}}` instead")),
                    );
                    out.push_str(&s[i..=j]);
                } else {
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
                cur = self.resolve_map_field(&cur, &rest[..end], span, full_expr);
                suffix = &rest[end..];
            } else if let Some(rest) = suffix.strip_prefix('[') {
                let Some(close) = rest.find(']') else {
                    self.push_e105(format!("unclosed `[` in interpolation `{full_expr}`"), span);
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
                            self.push_e105(
                                format!(
                                    "index `{idx}` out of bounds for `{full_expr}` (length {})",
                                    items.len()
                                ),
                                span,
                            );
                            return Spanned::new(Expr::None, span);
                        }
                        Expr::None => return Spanned::new(Expr::None, span),
                        _ => {
                            self.push_e105(
                                format!("cannot index `{full_expr}` with `[{idx}]` (not a list)"),
                                span,
                            );
                            return Spanned::new(Expr::None, span);
                        }
                    }
                } else {
                    self.push_e105(
                        format!("invalid index `[{idx_raw}]` in interpolation `{full_expr}`"),
                        span,
                    );
                    return Spanned::new(Expr::None, span);
                }
            } else {
                break;
            }
        }
        cur
    }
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
        Expr::List(items) => format!(
            "[{}]",
            items
                .iter()
                .map(|i| format_expr_preview(&i.value))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Expr::Map(entries) => format!(
            "{{ {} }}",
            entries
                .iter()
                .map(|(k, v)| format!("{} = {}", k.value, format_expr_preview(&v.value)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Expr::Call { callee, args } => format!(
            "{}({})",
            callee.as_dotted(),
            args.iter()
                .map(|a| format_expr_preview(&a.value))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Expr::Index { target, index } => format!(
            "{}[{}]",
            format_expr_preview(&target.value),
            format_expr_preview(&index.value)
        ),
        Expr::Unary {
            op: UnaryOp::Not,
            expr,
        } => format!("!{}", format_expr_preview(&expr.value)),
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
