mod client;
mod directory;
mod flow;
mod idp;
mod lints;
mod mappers;
mod policies;
mod realm;

use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, DiagnosticBag, DiagnosticFix, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::{
    AttrSpec, FlowBindingAttr, ImportAttr, MovedAttr, ProviderAttr, VarAttr, path_display,
    suggest_closest,
};
use crate::catalogue::format_keycloak_duration;
use crate::ids::*;
use crate::model::*;
pub struct LowerResult {
    pub program: Program,
    pub diagnostics: DiagnosticBag,
}

pub fn lower(files: &[FileAst]) -> LowerResult {
    let mut ctx = LowerCtx::default();
    ctx.collect_globals(files);
    ctx.lower_realms(files);
    ctx.lower_cross_realm_idps(files);
    ctx.lower_access_gates(files);
    ctx.lower_top_raw_hcl(files);
    ctx.validate_program();
    LowerResult {
        program: ctx.program,
        diagnostics: ctx.diags,
    }
}

#[derive(Default)]
pub(super) struct LowerCtx {
    pub(super) program: Program,
    pub(super) diags: DiagnosticBag,
    pub(super) realm_templates: HashMap<String, RealmTemplateDecl>,
    pub(super) client_mixins: HashMap<String, ClientMixinDecl>,
    pub(super) flow_templates: HashMap<String, FlowTemplateDecl>,
    /// Deferred group role assignments resolved after all roles/clients/groups exist.
    pub(super) pending_group_roles: Vec<(RealmName, GroupPath, Spanned<Expr>)>,
    /// Deferred composite role children: `(realm, Option<client_id>, role_name, child_expr)`.
    pub(super) pending_composite_roles: Vec<(RealmName, Option<ClientId>, RoleName, Spanned<Expr>)>,
    /// Deferred realm `default_roles`.
    pub(super) pending_default_roles: Vec<(RealmName, Spanned<Expr>)>,
    /// Deferred realm `default_groups`.
    pub(super) pending_default_groups: Vec<(RealmName, Spanned<Expr>)>,
    /// Deferred client `service_account_roles`.
    pub(super) pending_sa_roles: Vec<(RealmName, ClientId, Spanned<Expr>)>,
    /// Deferred client `scope_mappings`.
    pub(super) pending_scope_mappings: Vec<(RealmName, ClientId, Spanned<Expr>)>,
    /// Deferred browser_flow assignments resolved after flows exist.
    pub(super) pending_client_flows: Vec<(RealmName, ClientId, Path)>,
    /// Deferred realm `flow_bindings` resolved after flows exist.
    pub(super) pending_realm_flow_bindings: Vec<(RealmName, FlowBindingAttr, Spanned<Expr>)>,
    /// Deferred user roles & groups: `(realm, username, expr)`.
    pub(super) pending_user_roles: Vec<(RealmName, String, Spanned<Expr>)>,
    pub(super) pending_user_groups: Vec<(RealmName, String, Spanned<Expr>)>,
    /// Deferred authz role policy roles: `(realm, client_id, policy_idx, role_expr)`.
    pub(super) pending_authz_policy_roles: Vec<(RealmName, ClientId, usize, Spanned<Expr>)>,
}

impl LowerCtx {
    fn collect_globals(&mut self, files: &[FileAst]) {
        // Pass 1: collect all `var` declarations first so `provider` and other blocks
        // can reference variables regardless of declaration or file order.
        for file in files {
            for item in &file.items {
                if let TopItem::Var(v) = &item.value {
                    self.lower_var(v);
                }
            }
        }
        // Pass 2: collect provider, templates, mixins, and flow templates.
        for file in files {
            for item in &file.items {
                match &item.value {
                    TopItem::Var(_)
                    | TopItem::Realm(_)
                    | TopItem::Hcl(_)
                    | TopItem::Moved(_)
                    | TopItem::Import(_) => {}
                    TopItem::Provider(p) => self.lower_provider(p),
                    TopItem::RealmTemplate(t) => {
                        if self.realm_templates.contains_key(&t.name.value) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("duplicate realm template `{}`", t.name.value),
                                t.name.span,
                            ));
                        } else {
                            self.program.symbols.define(
                                SymbolKind::RealmTemplate,
                                format!("template.realm.{}", t.name.value),
                                t.name.span,
                            );
                            self.realm_templates.insert(t.name.value.clone(), t.clone());
                        }
                    }
                    TopItem::ClientMixin(m) => {
                        if self.client_mixins.contains_key(&m.name.value) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("duplicate client mixin `{}`", m.name.value),
                                m.name.span,
                            ));
                        } else {
                            self.program.symbols.define(
                                SymbolKind::ClientMixin,
                                format!("mixin.client.{}", m.name.value),
                                m.name.span,
                            );
                            self.client_mixins.insert(m.name.value.clone(), m.clone());
                        }
                    }
                    TopItem::FlowTemplate(f) => {
                        if self.flow_templates.contains_key(&f.name.value) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("duplicate flow template `{}`", f.name.value),
                                f.name.span,
                            ));
                        } else {
                            self.program.symbols.define(
                                SymbolKind::FlowTemplate,
                                format!("flow.template.{}", f.name.value),
                                f.name.span,
                            );
                            self.flow_templates.insert(f.name.value.clone(), f.clone());
                        }
                    }
                }
            }
        }
    }

    fn lower_var(&mut self, decl: &VarDecl) {
        if self
            .program
            .variables
            .contains_key(decl.name.value.as_str())
        {
            self.diags.push(Diagnostic::error(
                "E102",
                format!("duplicate variable `{}`", decl.name.value),
                decl.name.span,
            ));
            return;
        }
        let mut var_type = "string".to_string();
        let mut description = None;
        let mut default = None;
        let mut sensitive = false;

        for attr in &decl.attrs {
            match VarAttr::from_path(&attr.path) {
                Some(VarAttr::Type) => {
                    var_type = match format_hcl_type_expr(&attr.value) {
                        Some(ty) => ty,
                        None => {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                "variable `type` must be an HCL type expression (e.g. `string`, `bool`, `map(string)`, `list(string)`)",
                                attr.value.span,
                            ));
                            "string".to_string()
                        }
                    };
                }
                Some(VarAttr::Description) => description = self.expect_string_val(&attr.value),
                Some(VarAttr::Sensitive) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        sensitive = b;
                    }
                }
                Some(VarAttr::Default) => {
                    default = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()));
                }
                None => self.warn_unknown_attr(&attr.path, "var", VarAttr::SPECS),
            }
        }

        let var_doc = match &description {
            Some(d) => format!("`var.{}`: `{var_type}` — {d}", decl.name.value),
            None => format!("`var.{}`: `{var_type}`", decl.name.value),
        };
        self.program.symbols.define_with_doc(
            SymbolKind::Var,
            format!("var.{}", decl.name.value),
            decl.name.span,
            Some(var_doc),
        );
        self.program.variables.insert(
            VarName::from(decl.name.value.clone()),
            TfVar {
                name: VarName::from(decl.name.value.clone()),
                var_type,
                description,
                default,
                sensitive,
                span: decl.span,
            },
        );
    }

    fn lower_provider(&mut self, decl: &ProviderDecl) {
        if decl.name.value != "keycloak" {
            self.diags.push(Diagnostic::error(
                "E106",
                format!(
                    "unsupported provider `{}`; only `provider keycloak` is supported",
                    decl.name.value
                ),
                decl.name.span,
            ));
            return;
        }
        let mut cfg = ProviderConfig {
            required_version: Some(">= 1.11".to_string()),
            provider_version: Some("~> 5.10".to_string()),
            backend_local: None,
            url: HclExpr::VarRef(VarName::from("keycloak_url")),
            realm: RealmName::from("master"),
            client_id: ClientId::from("admin-cli"),
            username: HclExpr::VarRef(VarName::from("admin_username")),
            password: HclExpr::VarRef(VarName::from("admin_password")),
            password_span: decl.span,
        };

        for attr in &decl.attrs {
            match ProviderAttr::from_path(&attr.path) {
                Some(ProviderAttr::RequiredVersion) => {
                    cfg.required_version = self.expect_string_val(&attr.value)
                }
                Some(ProviderAttr::Version) => {
                    cfg.provider_version = self.expect_string_val(&attr.value)
                }
                Some(ProviderAttr::BackendLocal) => {
                    cfg.backend_local = self.expect_string_val(&attr.value)
                }
                Some(ProviderAttr::Url) => {
                    cfg.url = self.lower_hcl_expr(&attr.value, &HashMap::new())
                }
                Some(ProviderAttr::Realm) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        cfg.realm = RealmName::from(s);
                    }
                }
                Some(ProviderAttr::ClientId) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        cfg.client_id = ClientId::from(s);
                    }
                }
                Some(ProviderAttr::Username) => {
                    cfg.username = self.lower_hcl_expr(&attr.value, &HashMap::new())
                }
                Some(ProviderAttr::Password) => {
                    cfg.password = self.lower_hcl_expr(&attr.value, &HashMap::new());
                    cfg.password_span = attr.value.span;
                }
                None => {
                    self.warn_unknown_attr(&attr.path, "provider keycloak", ProviderAttr::SPECS)
                }
            }
        }
        self.program.provider = Some(cfg);
    }

    fn lower_top_raw_hcl(&mut self, files: &[FileAst]) {
        for file in files {
            for item in &file.items {
                match &item.value {
                    TopItem::Hcl(raw) => {
                        if let Some(target_path) = &raw.target_realm {
                            let realm_name = if target_path.segments.len() == 2
                                && target_path.first() == Some("realm")
                            {
                                target_path.segments[1].value.clone()
                            } else {
                                target_path.as_dotted()
                            };
                            if let Some(realm) = self.program.realms.get_mut(realm_name.as_str()) {
                                self.program
                                    .symbols
                                    .record_ref(&format!("realm.{realm_name}"), target_path.span);
                                realm.hcl_resources.push(raw.body.value.clone());
                            } else {
                                self.diags.push(Diagnostic::error(
                                    "E103",
                                    format!("`hcl in` references unknown realm `{realm_name}`"),
                                    target_path.span,
                                ));
                            }
                        } else {
                            self.program.hcl_blocks.push(raw.body.value.clone());
                        }
                    }
                    TopItem::Moved(m) => {
                        if let Some(mb) = self.lower_moved_block(m) {
                            self.program.moved_blocks.push(mb);
                        }
                    }
                    TopItem::Import(m) => {
                        if let Some(ib) = self.lower_import_block(m) {
                            self.program.import_blocks.push(ib);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    pub(super) fn lower_moved_block(&mut self, m: &MigrationBlock) -> Option<MovedBlock> {
        let mut from = None;
        let mut to = None;
        for attr in &m.attrs {
            match MovedAttr::from_path(&attr.path) {
                Some(MovedAttr::From) => from = self.expect_ident_or_string_val(&attr.value),
                Some(MovedAttr::To) => to = self.expect_ident_or_string_val(&attr.value),
                None => self.warn_unknown_attr(&attr.path, "moved", MovedAttr::SPECS),
            }
        }
        match (from, to) {
            (Some(from), Some(to)) => Some(MovedBlock { from, to }),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E111",
                    "`moved` block requires both `from` and `to` attributes",
                    m.span,
                ));
                None
            }
        }
    }

    pub(super) fn lower_import_block(&mut self, m: &MigrationBlock) -> Option<ImportBlock> {
        let mut to = None;
        let mut id = None;
        for attr in &m.attrs {
            match ImportAttr::from_path(&attr.path) {
                Some(ImportAttr::To) => to = self.expect_ident_or_string_val(&attr.value),
                Some(ImportAttr::Id) => {
                    id = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                None => self.warn_unknown_attr(&attr.path, "import", ImportAttr::SPECS),
            }
        }
        match (to, id) {
            (Some(to), Some(id)) => Some(ImportBlock { to, id }),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E111",
                    "`import` block requires both `to` and `id` attributes",
                    m.span,
                ));
                None
            }
        }
    }

    pub(super) fn warn_unknown_attr(&mut self, path: &Path, block: &str, specs: &[AttrSpec]) {
        let name = path_display(path);
        let mut diag = Diagnostic::warning(
            "W101",
            format!("unknown attribute `{name}` in `{block}` block"),
            path.span,
        );
        if let Some(suggestion) = suggest_closest(&name, specs) {
            diag = diag
                .with_help(format!("did you mean `{suggestion}`?"))
                .with_fix(DiagnosticFix::ReplacePrimary {
                    title: format!("Replace with `{suggestion}`"),
                    replacement: suggestion.to_string(),
                });
        }
        self.diags.push(diag);
    }

    /// Derive the base Keycloak URL template for intra-instance cross-realm brokers
    /// from `provider keycloak { url = ... }` (falling back to `${var.keycloak_url}`
    /// when no provider block is present).
    pub(super) fn provider_base_url_template(&self) -> String {
        let Some(provider) = &self.program.provider else {
            return "${var.keycloak_url}".to_string();
        };
        match &provider.url {
            HclExpr::String(s) => s.trim_end_matches('/').to_string(),
            HclExpr::VarRef(v) => format!("${{var.{v}}}"),
            HclExpr::VarIndex { var, index } => match index.as_ref() {
                HclExpr::String(k) => format!("${{var.{var}[\"{k}\"]}}"),
                _ => "${var.keycloak_url}".to_string(),
            },
            _ => "${var.keycloak_url}".to_string(),
        }
    }

    pub(super) fn register_builtin_if_needed(&mut self, role_ref: &RoleRef) {
        if let RoleRef::BuiltinClientRole {
            realm,
            client_id,
            name,
        } = role_ref
        {
            if let Some(r) = self.program.realms.get_mut(realm) {
                r.builtin_roles.insert((client_id.clone(), name.clone()));
            }
        }
    }

    /// Static Keycloak validation pass (E2xx / W2xx).
    pub(super) fn resolve_role_ref(
        &mut self,
        current_realm: &str,
        expr: &Spanned<Expr>,
    ) -> Option<RoleRef> {
        let Expr::Path(path) = &expr.value else {
            self.diags.push(Diagnostic::error(
                "E105",
                "expected role reference (`role.<name>`, `client.<id>.<role>`, or `builtin.<client>.<role>`)",
                expr.span,
            ));
            return None;
        };

        let segs: Vec<&str> = path.segments.iter().map(|s| s.value.as_str()).collect();
        match segs.as_slice() {
            ["role", rname] => {
                let exists = self
                    .program
                    .realms
                    .get(current_realm)
                    .is_some_and(|r| r.roles.contains_key(*rname));
                if !exists {
                    self.diags.push(Diagnostic::error(
                        "E103",
                        format!("unknown realm role `{rname}` in realm `{current_realm}`"),
                        path.span,
                    ));
                    return None;
                }
                self.program
                    .symbols
                    .record_ref(&format!("realm.{current_realm}.role.{rname}"), path.span);
                Some(RoleRef::RealmRole {
                    realm: RealmName::from(current_realm),
                    name: RoleName::from(*rname),
                })
            }
            ["client", cid, rname] => {
                let exists = self.program.realms.get(current_realm).is_some_and(|r| {
                    r.clients
                        .get(*cid)
                        .is_some_and(|c| c.roles.contains_key(*rname))
                });
                if !exists {
                    self.diags.push(Diagnostic::error(
                        "E103",
                        format!("unknown client role `{cid}.{rname}` in realm `{current_realm}`"),
                        path.span,
                    ));
                    return None;
                }
                self.program.symbols.record_ref(
                    &format!("realm.{current_realm}.client.{cid}.role.{rname}"),
                    path.span,
                );
                Some(RoleRef::ClientRole {
                    realm: RealmName::from(current_realm),
                    client_id: ClientId::from(*cid),
                    name: RoleName::from(*rname),
                })
            }
            ["builtin", cid, rname] => Some(RoleRef::BuiltinClientRole {
                realm: RealmName::from(current_realm),
                client_id: ClientId::from(*cid),
                name: RoleName::from(*rname),
            }),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E103",
                    format!(
                        "invalid role reference `{}`; expected `role.<name>`, `client.<id>.<role>`, or `builtin.<client>.<role>`",
                        path.as_dotted()
                    ),
                    path.span,
                ));
                None
            }
        }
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
            Expr::None => HclExpr::Null,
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
                if let Expr::Path(p) = &target.value {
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
                        let idx = self.lower_hcl_expr(index, env);
                        return HclExpr::VarIndex {
                            var: VarName::from(vname.clone()),
                            index: Box::new(idx),
                        };
                    }
                }
                self.diags.push(Diagnostic::error(
                    "E105",
                    "indexing is only supported on `var.<map>[<key>]`",
                    expr.span,
                ));
                HclExpr::Null
            }
            Expr::List(items) => HclExpr::List(
                items
                    .iter()
                    .map(|it| self.lower_hcl_expr(it, env))
                    .collect(),
            ),
            Expr::Map(entries) => {
                let mut map = BTreeMap::new();
                for (k, v) in entries {
                    map.insert(k.value.clone(), self.lower_hcl_expr(v, env));
                }
                HclExpr::Map(map)
            }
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
                if let Some(val) = env.get(&dotted) {
                    Some(val.clone())
                } else {
                    Some(dotted)
                }
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected string, bool, int, or parameter reference",
                    expr.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_string_val(&mut self, expr: &Spanned<Expr>) -> Option<String> {
        match &expr.value {
            Expr::String(s) => Some(s.clone()),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected string literal",
                    expr.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_ident_or_string_val(&mut self, expr: &Spanned<Expr>) -> Option<String> {
        match &expr.value {
            Expr::String(s) => Some(s.clone()),
            Expr::Path(p) => Some(p.as_dotted()),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected identifier or string literal",
                    expr.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_bool_val(&mut self, expr: &Spanned<Expr>) -> Option<bool> {
        match &expr.value {
            Expr::Bool(b) => Some(*b),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected boolean (`true` or `false`)",
                    expr.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_duration_str(&mut self, expr: &Spanned<Expr>) -> Option<String> {
        match &expr.value {
            Expr::Duration { seconds, .. } => Some(format_keycloak_duration(*seconds)),
            Expr::String(s) => Some(s.clone()),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected duration (e.g. `5m`, `14d`, `60d`) or duration string",
                    expr.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_int_val(&mut self, expr: &Spanned<Expr>) -> Option<i64> {
        match expr.value {
            Expr::Int(i) => Some(i),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected integer literal",
                    expr.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_duration_secs(&mut self, expr: &Spanned<Expr>) -> Option<i64> {
        match expr.value {
            Expr::Duration { seconds, .. } => i64::try_from(seconds).ok().or_else(|| {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "duration exceeds signed 64-bit seconds",
                    expr.span,
                ));
                None
            }),
            Expr::Int(n) => Some(n),
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected duration (e.g. `30s`, `15m`) or integer seconds",
                    expr.span,
                ));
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
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected map of string values (`{ key = \"value\" }`)",
                    expr.span,
                ));
                None
            }
        }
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

    pub(super) fn set_ident_or_str(&mut self, target: &mut String, expr: &Spanned<Expr>) {
        if let Some(s) = self.expect_ident_or_string_val(expr) {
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

    pub(super) fn expect_string_list(&mut self, expr: &Spanned<Expr>) -> Option<Vec<String>> {
        match &expr.value {
            Expr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    if let Some(s) = self.expect_string_val(it) {
                        out.push(s);
                    }
                }
                Some(out)
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected list of strings",
                    expr.span,
                ));
                None
            }
        }
    }
}

pub(super) fn interpolate(input: &str, env: &HashMap<String, String>) -> String {
    let mut out = input.to_string();
    for (k, v) in env {
        let pat = format!("${{{k}}}");
        out = out.replace(&pat, v);
    }
    out
}

fn format_hcl_type_expr(expr: &Spanned<Expr>) -> Option<String> {
    match &expr.value {
        Expr::String(s) => Some(s.clone()),
        Expr::Path(p) => Some(p.as_dotted()),
        Expr::Call { callee, args } => {
            let mut rendered = Vec::with_capacity(args.len());
            for a in args {
                rendered.push(format_hcl_type_expr(a)?);
            }
            Some(format!("{}({})", callee.as_dotted(), rendered.join(", ")))
        }
        Expr::List(items) => {
            let mut rendered = Vec::with_capacity(items.len());
            for it in items {
                rendered.push(format_hcl_type_expr(it)?);
            }
            Some(format!("[{}]", rendered.join(", ")))
        }
        Expr::Map(entries) => {
            let mut rendered = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                rendered.push(format!("{} = {}", k.value, format_hcl_type_expr(v)?));
            }
            Some(format!("{{ {} }}", rendered.join(", ")))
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

#[cfg(test)]
mod tests {
    use realmspec_source::FileId;
    use realmspec_syntax::parse_source;

    use super::*;

    #[test]
    fn detects_conflicting_default_and_optional_scopes() {
        let src = r#"
realm "core" {
  client "boards" : spa {
    default_scopes  = ["roles", "offline_access", "email"]
    optional_scopes = ["offline_access"]
  }
}
"#;
        let parsed = parse_source(FileId(0), src);
        assert!(parsed.diagnostics.is_empty());
        let res = lower(&[parsed.ast]);
        assert!(
            res.diagnostics.items().iter().any(|d| d.code == "E201"),
            "{:?}",
            res.diagnostics.items()
        );
    }

    #[test]
    fn auto_enables_allow_admin_role_mapping_for_realm_admin() {
        let src = r#"
realm "core" {
  group "ledger-admin" {}
}

realm "ledger" {
  roles { admin "Admin" }
  group "ledger-admins" {
    roles = [role.admin, builtin.realm-management.realm-admin]
  }
  idp "core" from realm.core {
    allow_from_source_groups = [realm.core.group.ledger-admin]
    map claim "groups" == realm.core.group.ledger-admin -> group.ledger-admins (sync = force)
  }
}
"#;
        let parsed = parse_source(FileId(0), src);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        assert!(
            !res.diagnostics.has_errors(),
            "{:?}",
            res.diagnostics.items()
        );
        let ledger = res.program.realms.get("ledger").unwrap();
        assert!(ledger.idps["core"].allow_admin_role_mapping);
        assert!(ledger.builtin_roles.contains(&(
            ClientId::from("realm-management"),
            RoleName::from("realm-admin")
        )));
        let core = res.program.realms.get("core").unwrap();
        assert!(core.clients.contains_key("ledger-broker"));
        assert!(
            core.clients["ledger-broker"]
                .group_mappers
                .iter()
                .any(|m| m.claim_name == "groups")
        );
    }
}
