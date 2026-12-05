//! HCL pretty-printer, expression formatter, and deterministic OpenTofu address NewType (`TfAddr`).

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Deref;

use realmspec_hir::*;
use realmspec_syntax::ast::BinaryOp;

/// Strongly-typed OpenTofu / Terraform resource address label (e.g. `core__client__grafana`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TfAddr(String);

impl TfAddr {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TfAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Deref for TfAddr {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Build a deterministic, sanitized OpenTofu resource label from path parts.
/// Prefixes `_` when the label would otherwise start with an ASCII digit (invalid HCL identifier).
pub fn tf_ident(parts: &[&str]) -> TfAddr {
    let mut raw = parts
        .iter()
        .map(|p| {
            p.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("__");
    if raw.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        raw.insert(0, '_');
    }
    TfAddr(raw)
}

pub(crate) fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub(crate) fn realm_role_addr(realm: &str, role: &str) -> TfAddr {
    tf_ident(&[realm, "role", role])
}

pub(crate) fn client_addr(realm: &str, client_id: &str) -> TfAddr {
    tf_ident(&[realm, "client", client_id])
}

pub(crate) fn client_scope_addr(realm: &str, scope_name: &str) -> TfAddr {
    tf_ident(&[realm, "scope", scope_name])
}

pub(crate) fn client_role_addr(realm: &str, client_id: &str, role: &str) -> TfAddr {
    tf_ident(&[realm, "client", client_id, "role", role])
}

pub(crate) fn group_addr(realm: &str, path: &str) -> TfAddr {
    tf_ident(&[realm, "group", path])
}

pub(crate) fn flow_addr(realm: &str, alias: &str) -> TfAddr {
    tf_ident(&[realm, "flow", alias])
}

pub(crate) fn role_ref_to_hcl(r: &RoleRef) -> String {
    match r {
        RoleRef::RealmRole { realm, name } => {
            format!("keycloak_role.{}.id", realm_role_addr(realm, name))
        }
        RoleRef::ClientRole {
            realm,
            client_id,
            name,
        } => format!(
            "keycloak_role.{}.id",
            client_role_addr(realm, client_id, name)
        ),
        RoleRef::BuiltinClientRole {
            realm,
            client_id,
            name,
        } => {
            let addr = tf_ident(&[realm, "builtin", client_id, name]);
            format!("data.keycloak_role.{addr}.id")
        }
    }
}

pub(crate) fn format_hcl_expr(expr: &HclExpr) -> String {
    match expr {
        HclExpr::String(s) => format!("\"{}\"", escape_hcl(s)),
        HclExpr::Int(i) => i.to_string(),
        HclExpr::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        HclExpr::Null => "null".to_string(),
        HclExpr::List(items) => {
            let inner: Vec<String> = items.iter().map(format_hcl_expr).collect();
            format!("[{}]", inner.join(", "))
        }
        HclExpr::Map(map) => {
            let entries: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{} = {}", format_key(k), format_hcl_expr(v)))
                .collect();
            format!("{{ {} }}", entries.join(", "))
        }
        HclExpr::VarRef(v) => format!("var.{v}"),
        HclExpr::VarIndex { var, index } => format!("var.{var}[{}]", format_hcl_expr(index)),
        HclExpr::UnaryNot(inner) => format!("!({})", format_hcl_expr(inner)),
        HclExpr::Binary { op, lhs, rhs } => {
            let op_s = match op {
                BinaryOp::Eq => "==",
                BinaryOp::Neq => "!=",
                BinaryOp::And => "&&",
                BinaryOp::Or => "||",
            };
            format!("{} {op_s} {}", format_hcl_expr(lhs), format_hcl_expr(rhs))
        }
        HclExpr::Raw(r) => r.clone(),
    }
}

pub(crate) fn format_key(key: &str) -> String {
    let valid_ident = !key.is_empty()
        && key.chars().enumerate().all(|(i, c)| {
            if i == 0 {
                c.is_ascii_alphabetic() || c == '_'
            } else {
                c.is_ascii_alphanumeric() || c == '_' || c == '-'
            }
        });
    if valid_ident {
        key.to_string()
    } else {
        format!("\"{}\"", escape_hcl(key))
    }
}

/// Escape a literal string for HCL double-quoted syntax, including `${` -> `$${`
/// and `%{` -> `%%{` so user-provided literals are never interpreted as HCL
/// template interpolations or directives.
pub(crate) fn escape_hcl(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' if chars.peek() == Some(&'{') => {
                out.push_str("$${");
                chars.next();
            }
            '%' if chars.peek() == Some(&'{') => {
                out.push_str("%%{");
                chars.next();
            }
            c => out.push(c),
        }
    }
    out
}

/// Escape an HCL double-quoted template string while preserving `${...}`
/// interpolations verbatim (e.g. `${var.keycloak_url}`, `${var.urls["kc"]}`,
/// `${keycloak_realm.core.id}`). Literal `%{` directives outside `${...}` are
/// still escaped to `%%{`.
pub(crate) fn escape_hcl_template(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    let mut interp_depth = 0usize;
    let mut in_interp_str = false;

    while let Some(ch) = chars.next() {
        if interp_depth > 0 {
            out.push(ch);
            if in_interp_str {
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        out.push(esc);
                    }
                } else if ch == '"' {
                    in_interp_str = false;
                }
            } else {
                match ch {
                    '"' => in_interp_str = true,
                    '{' => interp_depth += 1,
                    '}' => interp_depth -= 1,
                    _ => {}
                }
            }
            continue;
        }

        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' if chars.peek() == Some(&'{') => {
                out.push_str("${");
                chars.next();
                interp_depth = 1;
            }
            '%' if chars.peek() == Some(&'{') => {
                out.push_str("%%{");
                chars.next();
            }
            c => out.push(c),
        }
    }
    out
}

pub(crate) struct HclWriter {
    buf: String,
    indent: usize,
}

impl HclWriter {
    pub(crate) fn new() -> Self {
        Self {
            buf: String::new(),
            indent: 0,
        }
    }

    pub(crate) fn raw(&mut self, s: &str) {
        self.buf.push_str(s);
    }

    pub(crate) fn indent(&mut self) {
        self.indent += 1;
    }

    pub(crate) fn dedent(&mut self) {
        self.indent = self.indent.saturating_sub(1);
    }

    fn pad(&mut self) {
        for _ in 0..self.indent {
            self.buf.push_str("  ");
        }
    }

    pub(crate) fn line(&mut self, s: &str) {
        self.pad();
        self.buf.push_str(s);
        self.buf.push('\n');
    }

    pub(crate) fn indented_snippet(&mut self, snippet: &str) {
        for line in snippet.trim_matches('\n').lines() {
            if line.trim().is_empty() {
                self.buf.push('\n');
            } else {
                self.pad();
                self.buf.push_str(line);
                self.buf.push('\n');
            }
        }
    }

    pub(crate) fn blank(&mut self) {
        if !self.buf.ends_with("\n\n") {
            self.buf.push('\n');
        }
    }

    pub(crate) fn section(&mut self, title: &str) {
        self.line(&format!(
            "# ── {title} ─────────────────────────────────────────────"
        ));
        self.blank();
    }

    /// Emit a `# ── title ──` section and run `body` for each item when `items` is non-empty.
    pub(crate) fn section_for<T>(
        &mut self,
        title: &str,
        items: impl IntoIterator<Item = T>,
        mut body: impl FnMut(&mut Self, T),
    ) {
        let mut iter = items.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        self.blank();
        self.section(title);
        for item in iter {
            body(self, item);
        }
    }

    /// Emit an indented HCL block (`{header} {\n  ...\n}`).
    pub(crate) fn block(&mut self, header: &str, body: impl FnOnce(&mut Self)) {
        self.line(&format!("{header} {{"));
        self.indent();
        body(self);
        self.dedent();
        self.line("}");
    }

    /// Emit a blank line followed by an indented HCL block when `opt` is `Some`.
    pub(crate) fn opt_block<T>(
        &mut self,
        header: &str,
        opt: Option<&T>,
        body: impl FnOnce(&mut Self, &T),
    ) {
        if let Some(val) = opt {
            self.blank();
            self.block(header, |w| body(w, val));
        }
    }

    /// Emit a top-level `resource "<tf_type>" "<addr>" { ... }` followed by a blank line.
    pub(crate) fn resource(&mut self, tf_type: &str, addr: &str, body: impl FnOnce(&mut Self)) {
        self.block(&format!("resource \"{tf_type}\" \"{addr}\""), body);
        self.blank();
    }

    /// Emit a top-level `data "<tf_type>" "<addr>" { ... }` followed by a blank line.
    pub(crate) fn data(&mut self, tf_type: &str, addr: &str, body: impl FnOnce(&mut Self)) {
        self.block(&format!("data \"{tf_type}\" \"{addr}\""), body);
        self.blank();
    }

    pub(crate) fn attr_raw(&mut self, key: &str, raw_val: &str) {
        self.line(&format!("{} = {}", format_key(key), raw_val));
    }

    pub(crate) fn attr_str(&mut self, key: &str, val: &str) {
        self.line(&format!("{} = \"{}\"", format_key(key), escape_hcl(val)));
    }

    pub(crate) fn attr_template_str(&mut self, key: &str, val: &str) {
        self.line(&format!(
            "{} = \"{}\"",
            format_key(key),
            escape_hcl_template(val)
        ));
    }

    pub(crate) fn opt_str(&mut self, key: &str, val: Option<&str>) {
        if let Some(v) = val {
            self.attr_str(key, v);
        }
    }

    pub(crate) fn attr_bool(&mut self, key: &str, val: bool) {
        self.line(&format!(
            "{} = {}",
            format_key(key),
            if val { "true" } else { "false" }
        ));
    }

    pub(crate) fn attr_int(&mut self, key: &str, val: i64) {
        self.line(&format!("{} = {}", format_key(key), val));
    }

    pub(crate) fn opt_int(&mut self, key: &str, val: Option<i64>) {
        if let Some(v) = val {
            self.attr_int(key, v);
        }
    }

    pub(crate) fn attr_expr(&mut self, key: &str, expr: &HclExpr) {
        self.line(&format!("{} = {}", format_key(key), format_hcl_expr(expr)));
    }

    pub(crate) fn opt_expr(&mut self, key: &str, expr: Option<&HclExpr>) {
        if let Some(e) = expr {
            self.attr_expr(key, e);
        }
    }

    pub(crate) fn non_empty_str_list<S: AsRef<str>>(&mut self, key: &str, items: &[S]) {
        if !items.is_empty() {
            self.attr_str_list(key, items);
        }
    }

    pub(crate) fn non_empty_template_str_list<S: AsRef<str>>(&mut self, key: &str, items: &[S]) {
        if !items.is_empty() {
            self.attr_str_list_with(key, items, escape_hcl_template);
        }
    }

    pub(crate) fn non_empty_raw_list(&mut self, key: &str, items: &[String]) {
        if !items.is_empty() {
            self.attr_raw_list(key, items);
        }
    }

    pub(crate) fn map_attr(&mut self, key: &str, entries: &BTreeMap<String, String>) {
        if entries.is_empty() {
            return;
        }
        self.block(&format!("{} =", format_key(key)), |w| {
            for (k, v) in entries {
                w.attr_str(k, v);
            }
        });
    }

    pub(crate) fn hcl_snippets(&mut self, snippets: &[String]) {
        for snippet in snippets {
            self.blank();
            self.indented_snippet(snippet);
        }
    }

    pub(crate) fn attr_str_list<S: AsRef<str>>(&mut self, key: &str, items: &[S]) {
        self.attr_str_list_with(key, items, escape_hcl);
    }

    fn attr_str_list_with<S: AsRef<str>>(
        &mut self,
        key: &str,
        items: &[S],
        escape: fn(&str) -> String,
    ) {
        let total_len: usize = items.iter().map(|s| s.as_ref().len()).sum();
        if items.len() <= 3 && total_len < 60 {
            let joined = items
                .iter()
                .map(|s| format!("\"{}\"", escape(s.as_ref())))
                .collect::<Vec<_>>()
                .join(", ");
            self.line(&format!("{} = [{joined}]", format_key(key)));
        } else {
            self.line(&format!("{} = [", format_key(key)));
            self.indent();
            for item in items {
                self.line(&format!("\"{}\",", escape(item.as_ref())));
            }
            self.dedent();
            self.line("]");
        }
    }

    pub(crate) fn attr_raw_list(&mut self, key: &str, items: &[String]) {
        if items.len() <= 1 {
            let joined = items.join(", ");
            self.line(&format!("{} = [{joined}]", format_key(key)));
        } else {
            self.line(&format!("{} = [", format_key(key)));
            self.indent();
            for item in items {
                self.line(&format!("{item},"));
            }
            self.dedent();
            self.line("]");
        }
    }

    pub(crate) fn finish(mut self) -> String {
        while self.buf.ends_with("\n\n") {
            self.buf.pop();
        }
        self.buf
    }
}
