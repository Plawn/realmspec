mod client;
mod directory;
mod flow;
mod idp;
mod lints;
mod mappers;
mod policies;
mod realm;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use realmspec_source::{Diagnostic, DiagnosticBag, DiagnosticFix, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::{
    AttrSpec, FlowBindingAttr, ImportAttr, MovedAttr, ProviderAttr, path_display, suggest_closest,
};
use crate::catalogue::{format_keycloak_duration, is_builtin_scope};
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
    pub(super) client_templates: HashMap<String, ClientTemplateDecl>,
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
        // Pass 1: collect all `var`, `extern scope`, and `extern claim` declarations first so
        // `provider` and other blocks can reference them regardless of declaration or file order.
        for file in files {
            for item in &file.items {
                match &item.value {
                    TopItem::Var(v) => self.lower_var(v),
                    TopItem::ExternScope(e) => self.lower_extern_scope(None, e),
                    TopItem::ExternClaim(e) => self.lower_extern_claim(None, e),
                    _ => {}
                }
            }
        }
        // Pass 2: collect provider and templates (`realm`, `client`, `flow`).
        for file in files {
            for item in &file.items {
                match &item.value {
                    TopItem::Var(_)
                    | TopItem::ExternScope(_)
                    | TopItem::ExternClaim(_)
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
                    TopItem::ClientTemplate(t) => {
                        if self.client_templates.contains_key(&t.name.value) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!("duplicate client template `{}`", t.name.value),
                                t.name.span,
                            ));
                        } else {
                            self.program.symbols.define(
                                SymbolKind::ClientTemplate,
                                format!("template.client.{}", t.name.value),
                                t.name.span,
                            );
                            self.client_templates
                                .insert(t.name.value.clone(), t.clone());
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
                                format!("template.flow.{}", f.name.value),
                                f.name.span,
                            );
                            self.flow_templates.insert(f.name.value.clone(), f.clone());
                        }
                    }
                }
            }
        }
    }

    pub(super) fn lower_extern_scope(&mut self, realm_name: Option<&str>, decl: &ExternDecl) {
        let name = decl.name.value.clone();
        let wire_name = decl
            .wire_name
            .as_ref()
            .map(|w| w.value.clone())
            .unwrap_or_else(|| name.clone());
        let doc = match (&decl.doc, &decl.wire_name) {
            (Some(d), Some(w)) => Some(format!("`extern scope {name}` (`\"{}\"`): {d}", w.value)),
            (Some(d), None) => Some(format!("`extern scope {name}`: {d}")),
            (None, Some(w)) => Some(format!("External OIDC scope `{name}` (`\"{}\"`)", w.value)),
            (None, None) => Some(format!("External OIDC scope `{name}`")),
        };
        let sym = ExternSymbol {
            name: name.clone(),
            wire_name,
            doc: doc.clone(),
            span: decl.span,
        };
        if let Some(rn) = realm_name {
            if let Some(realm) = self.program.realms.get_mut(rn) {
                if realm.extern_scopes.contains_key(name.as_str()) {
                    self.diags.push(Diagnostic::error(
                        "E102",
                        format!("duplicate `extern scope {name}` in realm `{rn}`"),
                        decl.name.span,
                    ));
                    return;
                }
                realm
                    .extern_scopes
                    .insert(ScopeName::from(name.clone()), sym);
            }
            self.program.symbols.define_with_doc(
                SymbolKind::ExternScope,
                format!("realm.{rn}.extern.scope.{name}"),
                decl.name.span,
                doc,
            );
        } else {
            if self.program.extern_scopes.contains_key(name.as_str()) {
                self.diags.push(Diagnostic::error(
                    "E102",
                    format!("duplicate `extern scope {name}`"),
                    decl.name.span,
                ));
                return;
            }
            self.program
                .extern_scopes
                .insert(ScopeName::from(name.clone()), sym);
            self.program.symbols.define_with_doc(
                SymbolKind::ExternScope,
                format!("extern.scope.{name}"),
                decl.name.span,
                doc,
            );
        }
    }

    pub(super) fn lower_extern_claim(&mut self, realm_name: Option<&str>, decl: &ExternDecl) {
        let name = decl.name.value.clone();
        let wire_name = decl
            .wire_name
            .as_ref()
            .map(|w| w.value.clone())
            .unwrap_or_else(|| name.clone());
        let doc = match (&decl.doc, &decl.wire_name) {
            (Some(d), Some(w)) => Some(format!("`extern claim {name}` (`\"{}\"`): {d}", w.value)),
            (Some(d), None) => Some(format!("`extern claim {name}`: {d}")),
            (None, Some(w)) => Some(format!("External JWT claim `{name}` (`\"{}\"`)", w.value)),
            (None, None) => Some(format!("External JWT claim `{name}`")),
        };
        let sym = ExternSymbol {
            name: name.clone(),
            wire_name,
            doc: doc.clone(),
            span: decl.span,
        };
        if let Some(rn) = realm_name {
            if let Some(realm) = self.program.realms.get_mut(rn) {
                if realm.extern_claims.contains_key(name.as_str()) {
                    self.diags.push(Diagnostic::error(
                        "E102",
                        format!("duplicate `extern claim {name}` in realm `{rn}`"),
                        decl.name.span,
                    ));
                    return;
                }
                realm.extern_claims.insert(name.clone(), sym);
            }
            self.program.symbols.define_with_doc(
                SymbolKind::ExternClaim,
                format!("realm.{rn}.extern.claim.{name}"),
                decl.name.span,
                doc,
            );
        } else {
            if self.program.extern_claims.contains_key(name.as_str()) {
                self.diags.push(Diagnostic::error(
                    "E102",
                    format!("duplicate `extern claim {name}`"),
                    decl.name.span,
                ));
                return;
            }
            self.program.extern_claims.insert(name.clone(), sym);
            self.program.symbols.define_with_doc(
                SymbolKind::ExternClaim,
                format!("extern.claim.{name}"),
                decl.name.span,
                doc,
            );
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

        let var_type = match VarType::from_expr(&decl.var_type) {
            Some(ty) => ty,
            None => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "invalid variable type; expected `string`, `secret`, `url`, `email`, `duration`, `bool`, `number`, `any`, `list(T)`, `set(T)`, `map(T)`, `object({...})`, or `tuple([...])`",
                    decl.var_type.span,
                ));
                VarType::String
            }
        };

        let default = decl.default.as_ref().map(|def_expr| {
            self.validate_default_for_type(&decl.name.value, &var_type, def_expr);
            self.lower_hcl_expr(def_expr, &HashMap::new())
        });

        let sensitive = var_type.is_sensitive();
        let dsl_ty = var_type.display_dsl();
        let var_doc = match &decl.doc {
            Some(d) => format!("`var.{}`: `{dsl_ty}` — {d}", decl.name.value),
            None => format!("`var.{}`: `{dsl_ty}`", decl.name.value),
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
                description: decl.doc.clone(),
                default,
                sensitive,
                required_keys: BTreeSet::new(),
                span: decl.span,
            },
        );
    }

    fn validate_default_for_type(&mut self, name: &str, ty: &VarType, expr: &Spanned<Expr>) {
        match ty {
            VarType::Any | VarType::RawHcl { .. } => {}
            VarType::Bool => {
                if !matches!(expr.value, Expr::Bool(_)) {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!("default value for `var.{name}: bool` must be `true` or `false`"),
                        expr.span,
                    ));
                }
            }
            VarType::Number => {
                if !matches!(expr.value, Expr::Int(_)) {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!("default value for `var.{name}: number` must be a number"),
                        expr.span,
                    ));
                }
            }
            VarType::String | VarType::Secret => {
                if !matches!(expr.value, Expr::String(_)) {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!(
                            "default value for `var.{name}: {}` must be a string literal",
                            ty.display_dsl()
                        ),
                        expr.span,
                    ));
                }
            }
            VarType::Url => match &expr.value {
                Expr::String(s)
                    if s.is_empty() || s.starts_with("http://") || s.starts_with("https://") => {}
                Expr::String(s) => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!(
                            "invalid `url` default `{s}` for `var.{name}` — expected `http://...` or `https://...`"
                        ),
                        expr.span,
                    ));
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!(
                            "default value for `var.{name}: url` must be an HTTP(S) URL string"
                        ),
                        expr.span,
                    ));
                }
            },
            VarType::Email => match &expr.value {
                Expr::String(s)
                    if s.is_empty()
                        || s.split_once('@')
                            .is_some_and(|(l, r)| !l.is_empty() && r.contains('.')) => {}
                Expr::String(s) => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!("invalid `email` default `{s}` for `var.{name}`"),
                        expr.span,
                    ));
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!("default value for `var.{name}: email` must be an email string"),
                        expr.span,
                    ));
                }
            },
            VarType::Duration => match &expr.value {
                Expr::Duration { .. } => {}
                Expr::String(s) if realmspec_syntax::token::parse_duration_str(s).is_some() => {}
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!("default value for `var.{name}: duration` must be a duration (e.g. `5m`, `14d`)"),
                        expr.span,
                    ));
                }
            },
            VarType::List(inner) | VarType::Set(inner) => match &expr.value {
                Expr::List(items) => {
                    for it in items {
                        self.validate_default_for_type(name, inner, it);
                    }
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!(
                            "default value for `var.{name}: {}` must be a list",
                            ty.display_dsl()
                        ),
                        expr.span,
                    ));
                }
            },
            VarType::Map(inner) => match &expr.value {
                Expr::Map(entries) => {
                    for (_, v) in entries {
                        self.validate_default_for_type(name, inner, v);
                    }
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!(
                            "default value for `var.{name}: {}` must be a map (`{{ ... }}`)",
                            ty.display_dsl()
                        ),
                        expr.span,
                    ));
                }
            },
        }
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
                    self.check_url_var_expr(&attr.value, "`provider keycloak.url`");
                    cfg.url = self.lower_hcl_expr(&attr.value, &HashMap::new());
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
                    self.check_secret_var_expr(&attr.value, "`provider keycloak.password`");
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
                            self.diags.push(Diagnostic::error(
                                "E105",
                                format!(
                                    "cannot access key `.{key}` on `var.{vname}` of type `{ty_name}` (expected `map(...)` or `object(...)`)"
                                ),
                                p.span,
                            ));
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
                if let Expr::Path(p) = &target.value {
                    if p.segments.len() == 2 && p.first() == Some("var") {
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
                                self.diags.push(Diagnostic::error(
                                    "E105",
                                    format!(
                                        "cannot index `var.{vname}` of type `{ty_name}` (expected `map(...)` or `list(...)`)"
                                    ),
                                    expr.span,
                                ));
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
                }
                self.diags.push(Diagnostic::error(
                    "E105",
                    "indexing is only supported on `var.<map>[<key>]` (prefer dot-access `var.<map>.<key>`)",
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

    pub(super) fn check_secret_var_expr(&mut self, expr: &Spanned<Expr>, context: &str) {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("var") => {
                let vname = &p.segments[1].value;
                if let Some(tf_var) = self.program.variables.get(vname.as_str()) {
                    if !matches!(tf_var.var_type, VarType::Secret | VarType::Any) {
                        self.diags.push(
                            Diagnostic::error(
                                "E105",
                                format!(
                                    "`var.{vname}` has type `{}` — expected `secret` for {context}",
                                    tf_var.var_type.display_dsl()
                                ),
                                expr.span,
                            )
                            .with_help(format!("declare `var {vname}: secret`")),
                        );
                    }
                }
            }
            Expr::Path(p) if p.segments.len() == 3 && p.first() == Some("var") => {
                let vname = &p.segments[1].value;
                if let Some(tf_var) = self.program.variables.get(vname.as_str()) {
                    let ok = match &tf_var.var_type {
                        VarType::Map(inner) => {
                            matches!(inner.as_ref(), VarType::Secret | VarType::Any)
                        }
                        VarType::Any
                        | VarType::RawHcl {
                            sensitive: true, ..
                        } => true,
                        _ => false,
                    };
                    if !ok {
                        self.diags.push(
                            Diagnostic::error(
                                "E105",
                                format!(
                                    "`var.{vname}` has type `{}` — expected `map(secret)` for {context}",
                                    tf_var.var_type.display_dsl()
                                ),
                                expr.span,
                            )
                            .with_help(format!("declare `var {vname}: map(secret)`")),
                        );
                    }
                }
            }
            Expr::Index { target, .. } => {
                if let Expr::Path(p) = &target.value
                    && p.segments.len() == 2
                    && p.first() == Some("var")
                {
                    let vname = &p.segments[1].value;
                    if let Some(tf_var) = self.program.variables.get(vname.as_str()) {
                        let ok = match &tf_var.var_type {
                            VarType::Map(inner) => {
                                matches!(inner.as_ref(), VarType::Secret | VarType::Any)
                            }
                            VarType::Any => true,
                            _ => false,
                        };
                        if !ok {
                            self.diags.push(
                                Diagnostic::error(
                                    "E105",
                                    format!(
                                        "`var.{vname}` has type `{}` — expected `map(secret)` for {context}",
                                        tf_var.var_type.display_dsl()
                                    ),
                                    expr.span,
                                )
                                .with_help(format!("declare `var {vname}: map(secret)`")),
                            );
                        }
                    }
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
            let vname = &p.segments[1].value;
            if let Some(tf_var) = self.program.variables.get(vname.as_str()) {
                if !matches!(
                    tf_var.var_type,
                    VarType::Url | VarType::String | VarType::Any
                ) {
                    self.diags.push(
                        Diagnostic::error(
                            "E105",
                            format!(
                                "`var.{vname}` has type `{}` — expected `url` (or `string`) for {context}",
                                tf_var.var_type.display_dsl()
                            ),
                            expr.span,
                        )
                        .with_help(format!("declare `var {vname}: url`")),
                    );
                }
            }
        }
    }

    pub(super) fn check_bool_var_expr(&mut self, expr: &Spanned<Expr>, context: &str) {
        if let Expr::Path(p) = &expr.value
            && p.segments.len() == 2
            && p.first() == Some("var")
        {
            let vname = &p.segments[1].value;
            if let Some(tf_var) = self.program.variables.get(vname.as_str()) {
                if !matches!(tf_var.var_type, VarType::Bool | VarType::Any) {
                    self.diags.push(
                        Diagnostic::error(
                            "E105",
                            format!(
                                "`var.{vname}` has type `{}` — expected `bool` for {context}",
                                tf_var.var_type.display_dsl()
                            ),
                            expr.span,
                        )
                        .with_help(format!("declare `var {vname}: bool`")),
                    );
                }
            }
        }
    }

    /// Resolve a bare scope symbol (built-in OIDC scope, realm `client_scope`, realm `extern scope`,
    /// or global `extern scope`) into its wire scope name, recording symbol references for LSP & W402.
    pub(super) fn resolve_scope_symbol(
        &mut self,
        realm_name: &str,
        expr: &Spanned<Expr>,
    ) -> Option<ScopeName> {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 1 => {
                let sym = &p.segments[0].value;
                // 1. Realm-scoped `extern scope`
                if let Some(ext) = self
                    .program
                    .realms
                    .get(realm_name)
                    .and_then(|r| r.extern_scopes.get(sym.as_str()))
                {
                    let wire = ext.wire_name.clone();
                    self.program
                        .symbols
                        .record_ref(&format!("realm.{realm_name}.extern.scope.{sym}"), expr.span);
                    return Some(ScopeName::from(wire));
                }
                // 2. Global `extern scope`
                if let Some(ext) = self.program.extern_scopes.get(sym.as_str()) {
                    let wire = ext.wire_name.clone();
                    self.program
                        .symbols
                        .record_ref(&format!("extern.scope.{sym}"), expr.span);
                    return Some(ScopeName::from(wire));
                }
                // 3. Built-in Keycloak OIDC scope
                if is_builtin_scope(sym) {
                    return Some(ScopeName::from(sym.clone()));
                }
                // 4. Realm `client_scope` (may be declared later in the realm; validated by E206 in lints)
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
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected OIDC scope symbol (e.g. `profile`, `email`, or a declared `client_scope` / `extern scope`)",
                    expr.span,
                ));
                None
            }
        }
    }

    pub(super) fn resolve_scope_list(
        &mut self,
        realm_name: &str,
        expr: &Spanned<Expr>,
    ) -> Option<Vec<ScopeName>> {
        match &expr.value {
            Expr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    if let Some(s) = self.resolve_scope_symbol(realm_name, it) {
                        out.push(s);
                    }
                }
                Some(out)
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected list of OIDC scope symbols (e.g. `[profile, email, roles]`)",
                    expr.span,
                ));
                None
            }
        }
    }

    /// Resolve a claim symbol against realm/global `extern claim` declarations (or keep bare identifier).
    pub(super) fn resolve_claim_symbol(
        &mut self,
        realm_name: &str,
        claim: &Spanned<String>,
    ) -> String {
        let sym = &claim.value;
        if let Some(ext) = self
            .program
            .realms
            .get(realm_name)
            .and_then(|r| r.extern_claims.get(sym.as_str()))
        {
            let wire = ext.wire_name.clone();
            self.program.symbols.record_ref(
                &format!("realm.{realm_name}.extern.claim.{sym}"),
                claim.span,
            );
            return wire;
        }
        if let Some(ext) = self.program.extern_claims.get(sym.as_str()) {
            let wire = ext.wire_name.clone();
            self.program
                .symbols
                .record_ref(&format!("extern.claim.{sym}"), claim.span);
            return wire;
        }
        sym.clone()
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
    default_scopes  = [roles, offline_access, email]
    optional_scopes = [offline_access]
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
    map realm.core.group.ledger-admin -> group.ledger-admins (sync = force)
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

    #[test]
    fn strong_typing_externs_and_template_cycles() {
        let bad = r#"
var bad_url: url = "not-a-url"
var plain: string = "x"
var not_a_map: string

template client a : b {}
template client b : a {}

realm "r" {
  client "web" : web {
    secret         = var.plain
    redirect       = ["https://app.example/*"]
    default_scopes = ["profile"]
  }
  client "cyc" : a {
    redirect = ["https://cyc.example/*"]
  }
  client "dot" : web {
    secret   = var.not_a_map.key
    redirect = ["https://dot.example/*"]
  }
}
"#;
        let parsed = parse_source(FileId(0), bad);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
        assert!(codes.contains(&"E105"), "expected E105 in {codes:?}");
        assert!(codes.contains(&"E112"), "expected E112 in {codes:?}");
        assert!(
            res.diagnostics
                .items()
                .iter()
                .filter(|d| d.code == "E105")
                .count()
                >= 4,
            "expected multiple E105 type errors: {:?}",
            res.diagnostics.items()
        );

        let good = r#"
extern scope read_org = "read:org"
extern claim acme_roles = "https://acme.example/roles"
var secrets: map(secret)

template client mcp_spa : spa {
  redirect += ["http://localhost/*"]
}

realm "r" {
  client_secrets = var.secrets
  extern scope legacy_scope

  client "app" : mcp_spa {
    redirect       += ["https://app.example/*"]
    default_scopes -= [web-origins, acr]
    default_scopes += [read_org, legacy_scope]
    map realm_roles -> claim acme_roles (access)
  }

  client "api" : service {}
}
"#;
        let parsed = parse_source(FileId(0), good);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        assert!(
            !res.diagnostics.has_errors(),
            "{:?}",
            res.diagnostics.items()
        );
        assert_eq!(
            res.diagnostics.warning_count(),
            0,
            "{:?}",
            res.diagnostics.items()
        );
        let realm = &res.program.realms["r"];
        let app = &realm.clients["app"];
        let scopes: Vec<&str> = app
            .default_scopes
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| s.as_str())
            .collect();
        assert!(!scopes.contains(&"web-origins"));
        assert!(!scopes.contains(&"acr"));
        assert!(scopes.contains(&"read:org"));
        assert!(scopes.contains(&"legacy_scope"));
        assert_eq!(
            app.realm_role_mappers[0].claim_name,
            "https://acme.example/roles"
        );
        assert!(realm.clients["api"].secret.is_some());
        assert!(
            res.program.variables["secrets"]
                .required_keys
                .contains("api")
        );
    }

    #[test]
    fn broker_client_requires_typed_symbol_in_source_realm() {
        let bad = r#"
realm "core" {}
realm "other" {
  client "wrong-broker" : broker {}
}
realm "spoke" {
  idp "a" from realm.core {
    broker_client = "raw-string"
  }
  idp "b" from realm.core {
    broker_client = realm.core.client.missing-broker
  }
  idp "c" from realm.core {
    broker_client = realm.other.client.wrong-broker
  }
}
"#;
        let parsed = parse_source(FileId(0), bad);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
        assert!(codes.contains(&"E105"), "expected E105 in {codes:?}");
        assert!(codes.contains(&"E103"), "expected E103 in {codes:?}");
        assert!(codes.contains(&"E108"), "expected E108 in {codes:?}");
    }
}
