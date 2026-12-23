mod client;
mod collisions;
mod confine;
mod directory;
mod expr;
mod externs;
mod flow;
mod gate;
mod idp;
mod lets;
mod lints;
mod mappers;
mod policies;
mod realm;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use realmspec_source::{Diagnostic, DiagnosticBag, DiagnosticFix, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::{
    AttrSpec, FlowBindingAttr, ImportAttr, MovedAttr, ProviderAttr, path_display, suggest_closest,
};
use crate::ids::*;
use crate::model::*;

pub use confine::lower_confined;
use expr::{extract_group_path_from_ref, interpolate};
use gate::AccessGate;

pub struct LowerResult {
    pub program: Program,
    pub diagnostics: DiagnosticBag,
}

pub fn lower(files: &[FileAst]) -> LowerResult {
    let mut ctx = LowerCtx::default();
    let expanded = ctx.expand_files_with_lets(files);
    ctx.collect_globals(&expanded);
    ctx.lower_realms(&expanded);
    ctx.lower_cross_realm_idps(&expanded);
    ctx.lower_access_gates();
    ctx.resolve_pending_flow_idp_refs();
    ctx.lower_top_raw_hcl(&expanded);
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
    global_lets: lets::LetScope,
    realm_lets: HashMap<String, lets::LetScope>,
    realm_local_lets: HashMap<String, BTreeMap<String, LetBinding>>,
    pub(super) realm_templates: HashMap<String, RealmTemplateDecl>,
    pub(super) client_templates: HashMap<String, ClientTemplateDecl>,
    pub(super) flow_templates: HashMap<String, FlowTemplateDecl>,
    pub(super) extern_idp_decls: HashMap<String, ExternIdpDecl>,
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
    /// Access gates declared with their realm, completed once IdPs and broker clients exist.
    pending_access_gates: Vec<AccessGate>,
    /// Deferred flow authenticator IdP references (`idp.<alias>`) verified after IdPs are lowered.
    pub(super) pending_flow_idp_refs: Vec<(RealmName, Spanned<String>)>,
}

fn register_template<T: Clone>(
    map: &mut HashMap<String, T>,
    symbols: &mut SymbolTable,
    diags: &mut DiagnosticBag,
    kind: SymbolKind,
    label: &str,
    name: &Spanned<String>,
    decl: &T,
) {
    if map.contains_key(&name.value) {
        diags.push(Diagnostic::error(
            "E102",
            format!("duplicate {label} template `{}`", name.value),
            name.span,
        ));
    } else {
        symbols.define(kind, format!("template.{label}.{}", name.value), name.span);
        map.insert(name.value.clone(), decl.clone());
    }
}

impl LowerCtx {
    fn collect_globals(&mut self, files: &[FileAst]) {
        // Pass 1: `var` and `extern` declarations first so `provider` / blocks can reference them.
        for file in files {
            for item in &file.items {
                match &item.value {
                    TopItem::Var(v) => self.lower_var(v),
                    TopItem::ExternScope(e) => self.lower_extern_scope(e),
                    TopItem::ExternClaim(e) => self.lower_extern_claim(e),
                    TopItem::ExternIdp(e) => self.lower_extern_idp(e),
                    _ => {}
                }
            }
        }
        // Pass 2: provider and templates (`realm`, `client`, `flow`).
        for file in files {
            for item in &file.items {
                match &item.value {
                    TopItem::Provider(p) => self.lower_provider(p),
                    TopItem::RealmTemplate(t) => register_template(
                        &mut self.realm_templates,
                        &mut self.program.symbols,
                        &mut self.diags,
                        SymbolKind::RealmTemplate,
                        "realm",
                        &t.name,
                        t,
                    ),
                    TopItem::ClientTemplate(t) => register_template(
                        &mut self.client_templates,
                        &mut self.program.symbols,
                        &mut self.diags,
                        SymbolKind::ClientTemplate,
                        "client",
                        &t.name,
                        t,
                    ),
                    TopItem::FlowTemplate(f) => register_template(
                        &mut self.flow_templates,
                        &mut self.program.symbols,
                        &mut self.diags,
                        SymbolKind::FlowTemplate,
                        "flow",
                        &f.name,
                        f,
                    ),
                    _ => {}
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

        let var_type = match VarType::from_expr(&decl.var_type) {
            Some(ty) => ty,
            None => {
                self.push_e105(
                    "invalid variable type; expected `string`, `secret`, `url`, `email`, `duration`, `bool`, `number`, `any`, `list(T)`, `set(T)`, `map(T)`, `object({...})`, or `tuple([...])`",
                    decl.var_type.span,
                );
                VarType::String
            }
        };

        let default = decl.default.as_ref().map(|def_expr| {
            self.validate_default_for_type(&decl.name.value, &var_type, def_expr);
            self.lower_hcl_expr(def_expr, &HashMap::new())
        });

        let sensitive = var_type.is_sensitive();
        let dsl_ty = var_type.to_string();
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
            VarType::Bool if matches!(expr.value, Expr::Bool(_)) => {}
            VarType::Bool => self.push_e105(
                format!("default value for `var.{name}: bool` must be `true` or `false`"),
                expr.span,
            ),
            VarType::Number if matches!(expr.value, Expr::Int(_)) => {}
            VarType::Number => self.push_e105(
                format!("default value for `var.{name}: number` must be a number"),
                expr.span,
            ),
            VarType::String | VarType::Secret if matches!(expr.value, Expr::String(_)) => {}
            VarType::String | VarType::Secret => self.push_e105(
                format!(
                    "default value for `var.{name}: {}` must be a string literal",
                    ty
                ),
                expr.span,
            ),
            VarType::Url => match &expr.value {
                Expr::String(s)
                    if s.is_empty() || s.starts_with("http://") || s.starts_with("https://") => {}
                Expr::String(s) => self.push_e105(
                    format!(
                        "invalid `url` default `{s}` for `var.{name}` — expected `http://...` or `https://...`"
                    ),
                    expr.span,
                ),
                _ => self.push_e105(
                    format!("default value for `var.{name}: url` must be an HTTP(S) URL string"),
                    expr.span,
                ),
            },
            VarType::Email => match &expr.value {
                Expr::String(s)
                    if s.is_empty()
                        || s.split_once('@')
                            .is_some_and(|(l, r)| !l.is_empty() && r.contains('.')) => {}
                Expr::String(s) => self.push_e105(
                    format!("invalid `email` default `{s}` for `var.{name}`"),
                    expr.span,
                ),
                _ => self.push_e105(
                    format!("default value for `var.{name}: email` must be an email string"),
                    expr.span,
                ),
            },
            VarType::Duration => match &expr.value {
                Expr::Duration { .. } => {}
                Expr::String(s) if realmspec_syntax::token::parse_duration_str(s).is_some() => {}
                _ => self.push_e105(
                    format!(
                        "default value for `var.{name}: duration` must be a duration (e.g. `5m`, `14d`)"
                    ),
                    expr.span,
                ),
            },
            VarType::List(inner) | VarType::Set(inner) => match &expr.value {
                Expr::List(items) => {
                    for it in items {
                        self.validate_default_for_type(name, inner, it);
                    }
                }
                _ => self.push_e105(
                    format!(
                        "default value for `var.{name}: {}` must be a list",
                        ty
                    ),
                    expr.span,
                ),
            },
            VarType::Map(inner) => match &expr.value {
                Expr::Map(entries) => {
                    for (_, v) in entries {
                        self.validate_default_for_type(name, inner, v);
                    }
                }
                _ => self.push_e105(
                    format!(
                        "default value for `var.{name}: {}` must be a map (`{{ ... }}`)",
                        ty
                    ),
                    expr.span,
                ),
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
                    TopItem::Hcl(raw) => self.program.hcl_blocks.push(raw.body.value.clone()),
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
        let (mut from, mut to) = (None, None);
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
        let (mut to, mut id) = (None, None);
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
            && let Some(r) = self.program.realms.get_mut(realm)
        {
            r.builtin_roles.insert((client_id.clone(), name.clone()));
        }
    }

    pub(super) fn resolve_role_ref(
        &mut self,
        current_realm: &str,
        expr: &Spanned<Expr>,
    ) -> Option<RoleRef> {
        let Expr::Path(path) = &expr.value else {
            self.push_e105(
                "expected role reference (`role.<name>`, `client.<id>.<role>`, or `builtin.<client>.<role>`)",
                expr.span,
            );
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
}
