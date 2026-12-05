mod client;
mod collisions;
mod directory;
mod flow;
mod idp;
mod lets;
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
use crate::catalogue::{format_keycloak_duration, is_builtin_scope, lookup_idp_kind};
use crate::ids::*;
use crate::model::*;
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
    ctx.lower_access_gates(&expanded);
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
    /// Deferred flow authenticator IdP references (`idp.<alias>`) verified after IdPs are lowered.
    pub(super) pending_flow_idp_refs: Vec<(RealmName, Spanned<String>)>,
}

impl LowerCtx {
    fn collect_globals(&mut self, files: &[FileAst]) {
        // Pass 1: collect all `var`, `extern scope`, and `extern claim` declarations first so
        // `provider` and other blocks can reference them regardless of declaration or file order.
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
        // Pass 2: collect provider and templates (`realm`, `client`, `flow`).
        for file in files {
            for item in &file.items {
                match &item.value {
                    TopItem::Var(_)
                    | TopItem::Let(_)
                    | TopItem::ExternScope(_)
                    | TopItem::ExternClaim(_)
                    | TopItem::ExternIdp(_)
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

    fn lower_extern_idp(&mut self, decl: &ExternIdpDecl) {
        let name = decl.name.value.clone();
        if self.program.extern_idps.contains_key(&name) {
            self.diags.push(Diagnostic::error(
                "E102",
                format!("duplicate `extern idp {name}`"),
                decl.name.span,
            ));
            return;
        }
        if lookup_idp_kind(&decl.kind.value).is_none() {
            self.diags.push(Diagnostic::error(
                "E107",
                format!(
                    "unknown IdP provider kind `{}` on `extern idp {name}`; expected `oidc`, `keycloak_oidc`, `saml`, `github`, `google`, `gitlab`, or `microsoft`",
                    decl.kind.value
                ),
                decl.kind.span,
            ));
        }

        let mut scopes = BTreeMap::new();
        let mut claims = BTreeMap::new();
        let mut groups = BTreeMap::new();

        for item in &decl.items {
            match item {
                ExternIdpItem::Attr(_) => {}
                ExternIdpItem::Scope(s) => {
                    let sname = s.name.value.clone();
                    if scopes.contains_key(sname.as_str()) {
                        self.diags.push(Diagnostic::error(
                            "E102",
                            format!("duplicate `scope {sname}` in `extern idp {name}`"),
                            s.name.span,
                        ));
                        continue;
                    }
                    let wire_name = s
                        .wire_name
                        .as_ref()
                        .map(|w| w.value.clone())
                        .unwrap_or_else(|| sname.clone());
                    let sdoc = match (&s.doc, &s.wire_name) {
                        (Some(d), Some(w)) => {
                            Some(format!("`{name}` scope `{sname}` (`\"{}\"`): {d}", w.value))
                        }
                        (Some(d), None) => Some(format!("`{name}` scope `{sname}`: {d}")),
                        (None, Some(w)) => Some(format!(
                            "External scope `{sname}` (`\"{}\"` on `{name}`)",
                            w.value
                        )),
                        (None, None) => Some(format!("External scope `{sname}` on `{name}`")),
                    };
                    self.program.symbols.define_with_doc(
                        SymbolKind::ExternScope,
                        format!("extern.idp.{name}.scope.{sname}"),
                        s.name.span,
                        sdoc.clone(),
                    );
                    scopes.insert(
                        ScopeName::from(sname.clone()),
                        ExternSymbol {
                            name: sname,
                            wire_name,
                            values: BTreeMap::new(),
                            doc: sdoc,
                            span: s.span,
                        },
                    );
                }
                ExternIdpItem::Claim(c) => {
                    let cname = c.name.value.clone();
                    if claims.contains_key(cname.as_str()) {
                        self.diags.push(Diagnostic::error(
                            "E102",
                            format!("duplicate `claim {cname}` in `extern idp {name}`"),
                            c.name.span,
                        ));
                        continue;
                    }
                    let wire_name = c
                        .wire_name
                        .as_ref()
                        .map(|w| w.value.clone())
                        .unwrap_or_else(|| cname.clone());
                    let cdoc = match (&c.doc, &c.wire_name) {
                        (Some(d), Some(w)) => {
                            Some(format!("`{name}` claim `{cname}` (`\"{}\"`): {d}", w.value))
                        }
                        (Some(d), None) => Some(format!("`{name}` claim `{cname}`: {d}")),
                        (None, Some(w)) => Some(format!(
                            "External claim `{cname}` (`\"{}\"` on `{name}`)",
                            w.value
                        )),
                        (None, None) => Some(format!("External claim `{cname}` on `{name}`")),
                    };
                    let sym_prefix = format!("extern.idp.{name}.claim.{cname}");
                    let mut values = BTreeMap::new();
                    for v in &c.values {
                        let vname = v.name.value.clone();
                        if values.contains_key(&vname) {
                            self.diags.push(Diagnostic::error(
                                "E102",
                                format!(
                                    "duplicate value `{vname}` in `claim {cname}` of `extern idp {name}`"
                                ),
                                v.name.span,
                            ));
                            continue;
                        }
                        let wire_value = v
                            .wire_value
                            .as_ref()
                            .map(|w| w.value.clone())
                            .unwrap_or_else(|| vname.clone());
                        let vdoc = match (&v.doc, &v.wire_value) {
                            (Some(d), Some(w)) => {
                                Some(format!("`{cname}.{vname}` = `\"{}\"` — {d}", w.value))
                            }
                            (Some(d), None) => {
                                Some(format!("`{cname}.{vname}` = `\"{vname}\"` — {d}"))
                            }
                            (None, Some(w)) => {
                                Some(format!("`{cname}.{vname}` = `\"{}\"`", w.value))
                            }
                            (None, None) => Some(format!("`{cname}.{vname}` = `\"{vname}\"`")),
                        };
                        self.program.symbols.define_with_doc(
                            SymbolKind::ExternClaimValue,
                            format!("{sym_prefix}.{vname}"),
                            v.name.span,
                            vdoc.clone(),
                        );
                        values.insert(
                            vname.clone(),
                            ExternClaimVariant {
                                name: vname,
                                wire_value,
                                doc: vdoc,
                                span: v.span,
                            },
                        );
                    }
                    self.program.symbols.define_with_doc(
                        SymbolKind::ExternClaim,
                        sym_prefix,
                        c.name.span,
                        cdoc.clone(),
                    );
                    claims.insert(
                        cname.clone(),
                        ExternSymbol {
                            name: cname,
                            wire_name,
                            values,
                            doc: cdoc,
                            span: c.span,
                        },
                    );
                }
                ExternIdpItem::Group(g) => {
                    self.collect_extern_idp_group(&name, None, g, &mut groups);
                }
            }
        }

        let idp_doc = match &decl.doc {
            Some(d) => Some(format!("`extern idp {name} : {}` — {d}", decl.kind.value)),
            None => Some(format!(
                "External Identity Provider `{name}` (`:{}`)",
                decl.kind.value
            )),
        };
        self.program.symbols.define_with_doc(
            SymbolKind::ExternIdp,
            format!("extern.idp.{name}"),
            decl.name.span,
            idp_doc.clone(),
        );
        self.program.extern_idps.insert(
            name.clone(),
            ExternIdp {
                name: name.clone(),
                kind: decl.kind.value.clone(),
                scopes,
                claims,
                groups,
                doc: idp_doc,
                span: decl.span,
            },
        );
        self.extern_idp_decls.insert(name, decl.clone());
    }

    fn collect_extern_idp_group(
        &mut self,
        idp_name: &str,
        parent: Option<&GroupPath>,
        decl: &ExternGroupDecl,
        out: &mut BTreeMap<GroupPath, realmspec_source::Span>,
    ) {
        let gpath = match parent {
            Some(p) => p.child(&decl.name.value),
            None => GroupPath::from(decl.name.value.clone()),
        };
        if out.contains_key(&gpath) {
            self.diags.push(Diagnostic::error(
                "E102",
                format!("duplicate group `{gpath}` in `extern idp {idp_name}`"),
                decl.name.span,
            ));
            return;
        }
        let gdoc = match &decl.doc {
            Some(d) => Some(format!("External group `{idp_name}.group.{gpath}` — {d}")),
            None => Some(format!("External group `{idp_name}.group.{gpath}`")),
        };
        self.program.symbols.define_with_doc(
            SymbolKind::Group,
            format!("extern.idp.{idp_name}.group.{gpath}"),
            decl.name.span,
            gdoc,
        );
        out.insert(gpath.clone(), decl.name.span);
        for child in &decl.children {
            self.collect_extern_idp_group(idp_name, Some(&gpath), child, out);
        }
    }

    pub(super) fn lower_extern_scope(&mut self, decl: &ExternDecl) {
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
            values: BTreeMap::new(),
            doc: doc.clone(),
            span: decl.span,
        };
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

    pub(super) fn lower_extern_claim(&mut self, decl: &ExternDecl) {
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
        let mut values = BTreeMap::new();
        let sym_prefix = format!("extern.claim.{name}");
        for v in &decl.values {
            let vname = v.name.value.clone();
            if values.contains_key(&vname) {
                self.diags.push(Diagnostic::error(
                    "E102",
                    format!("duplicate value `{vname}` in `extern claim {name}`"),
                    v.name.span,
                ));
                continue;
            }
            let wire_value = v
                .wire_value
                .as_ref()
                .map(|w| w.value.clone())
                .unwrap_or_else(|| vname.clone());
            let vdoc = match (&v.doc, &v.wire_value) {
                (Some(d), Some(w)) => Some(format!("`{name}.{vname}` = `\"{}\"` — {d}", w.value)),
                (Some(d), None) => Some(format!("`{name}.{vname}` = `\"{vname}\"` — {d}")),
                (None, Some(w)) => Some(format!("`{name}.{vname}` = `\"{}\"`", w.value)),
                (None, None) => Some(format!("`{name}.{vname}` = `\"{vname}\"`")),
            };
            self.program.symbols.define_with_doc(
                SymbolKind::ExternClaimValue,
                format!("{sym_prefix}.{vname}"),
                v.name.span,
                vdoc.clone(),
            );
            values.insert(
                vname.clone(),
                ExternClaimVariant {
                    name: vname,
                    wire_value,
                    doc: vdoc,
                    span: v.span,
                },
            );
        }

        let sym = ExternSymbol {
            name: name.clone(),
            wire_name,
            values,
            doc: doc.clone(),
            span: decl.span,
        };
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
                        self.program.hcl_blocks.push(raw.body.value.clone());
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
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!("expected bare identifier for {what}"),
                    expr.span,
                ));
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
                            allowed.iter().map(|v| format!("`{v}`")).collect::<Vec<_>>().join(", ")
                        ),
                        expr.span,
                    )
                    .with_help(format!("write `{s}` without quotes")),
                );
                return None;
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!(
                        "`{attr_name}` expects a bare enum symbol ({})",
                        allowed
                            .iter()
                            .map(|v| format!("`{v}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    expr.span,
                ));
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
                    allowed
                        .iter()
                        .map(|v| format!("`{v}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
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

    pub(super) fn expect_ident_list(
        &mut self,
        expr: &Spanned<Expr>,
        what: &str,
    ) -> Option<Vec<String>> {
        match &expr.value {
            Expr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    if let Some(id) = self.expect_ident_val(it, what) {
                        out.push(id);
                    }
                }
                Some(out)
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!("expected list of bare identifiers for {what}"),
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
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected duration literal (e.g. `5m`, `14d`, `60d`)",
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
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected duration literal (e.g. `30s`, `15m`, `12h`)",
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

    /// Resolve a bare scope symbol (optional `extern idp` scope, realm `extern scope`,
    /// global `extern scope`, built-in OIDC scope, or realm `client_scope`) into its wire scope name.
    pub(super) fn resolve_scope_symbol_in(
        &mut self,
        realm_name: &str,
        extern_idp: Option<&str>,
        expr: &Spanned<Expr>,
    ) -> Option<ScopeName> {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 1 => {
                let sym = &p.segments[0].value;
                // 0. Enclosing `extern idp` scope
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
                // 1. Global `extern scope`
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
        self.resolve_scope_list_in(realm_name, None, expr)
    }

    pub(super) fn resolve_scope_list_in(
        &mut self,
        realm_name: &str,
        extern_idp: Option<&str>,
        expr: &Spanned<Expr>,
    ) -> Option<Vec<ScopeName>> {
        match &expr.value {
            Expr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for it in items {
                    if let Some(s) = self.resolve_scope_symbol_in(realm_name, extern_idp, it) {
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
        if let Some(ext) = self.program.extern_claims.get(claim_alias) {
            return Some((format!("extern.claim.{claim_alias}"), ext));
        }
        None
    }

    /// Resolve a claim symbol against `extern idp` / realm / global `extern claim` declarations.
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
  idp from realm.core {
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
extern scope legacy_scope
extern claim acme_roles = "https://acme.example/roles"
var secrets: map(secret)

template client mcp_spa : spa {
  redirect += ["http://localhost/*"]
}

realm "r" {
  client_secrets = var.secrets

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
  idp from realm.core as "a" {
    broker_client = "raw-string"
  }
  idp from realm.core as "b" {
    broker_client = realm.core.client.missing-broker
  }
  idp from realm.core as "c" {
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

    #[test]
    fn extern_claim_enum_values_typecheck_and_resolve_wire_values() {
        let good = r#"
var ext_secret: secret

extern idp corp : oidc {
  issuer = "https://idp.corp.example"
}

extern claim corp_roles = "https://corp.example/roles" {
  admin
  ops = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
}

realm "r" {
  roles {
    contributor "Contributor"
    operator    "Operator"
  }

  idp from extern.idp.corp {
    client_id = "r-client"
    secret    = var.ext_secret

    map claim corp_roles == corp_roles.ops   -> role.contributor (sync = force)
    map claim corp_roles == corp_roles.admin -> role.operator    (sync = force)
  }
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
        let mappers = &res.program.realms["r"].idps["corp"].role_mappers;
        assert_eq!(mappers.len(), 2);
        assert_eq!(mappers[0].claim, "https://corp.example/roles");
        assert_eq!(
            mappers[0].expected_value,
            "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
        );
        assert_eq!(mappers[1].claim, "https://corp.example/roles");
        assert_eq!(mappers[1].expected_value, "admin");

        let bad = r#"
var ext_secret: secret
extern idp corp : oidc {
  issuer = "https://idp.corp.example"
}
extern claim a = "a" { x }
extern claim b = "b" { y }

realm "r" {
  roles { r1 "R1" }
  idp from extern.idp.corp {
    client_id = "r-client"
    secret    = var.ext_secret

    map claim a == b.y      -> role.r1 (sync = force)
    map claim a == a.ghost  -> role.r1 (sync = force)
    map a.x                 -> role.r1 (sync = force)
  }
}
"#;
        let parsed = parse_source(FileId(0), bad);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
        assert!(
            codes.contains(&"E105"),
            "expected E105 mismatch in {codes:?}"
        );
        assert!(
            codes.contains(&"E103"),
            "expected E103 unknown variant in {codes:?}"
        );
    }

    #[test]
    fn extern_idp_contract_inherits_attrs_and_resolves_scoped_symbols() {
        let src = r#"
var partner_secret: secret

extern idp partner : keycloak_oidc {
  display_name = "Partner SSO"
  issuer       = "https://identity.partner.example/realms/internal"

  scope read_org = "read:org"
  claim roles = "https://partner.example/roles" {
    admin
    ops = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
  }
  group "infra" {
    group "ops"
  }
}

extern idp corp_saml : saml {
  display_name = "Corp SAML"
  entity_id    = "https://idp.corp.example/saml"
  sso_url      = "https://idp.corp.example/sso"
}

realm "orbit" {
  roles {
    admin    "Orbit admin"
    operator "Orbit operator"
  }

  group "admins" {
    roles = [role.admin]
  }

  idp from extern.idp.partner {
    client_id      = "orbit-broker"
    secret         = var.partner_secret
    default_scopes = [openid, profile, email, read_org]
    sync           = import

    map claim roles == roles.ops            -> role.operator (sync = force)
    map claim roles == roles.admin          -> role.admin    (sync = force)
    map extern.idp.partner.group.infra.ops  -> group.admins  (sync = force)
  }

  idp from extern.idp.corp_saml as "corp" {
    sync = force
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
        assert_eq!(
            res.diagnostics.warning_count(),
            0,
            "{:?}",
            res.diagnostics.items()
        );

        let orbit = &res.program.realms["orbit"];
        let idp = &orbit.idps["partner"];
        assert_eq!(idp.display_name.as_deref(), Some("Partner SSO"));
        assert_eq!(idp.provider_id, "keycloak-oidc");
        assert_eq!(idp.default_scopes, "openid profile email read:org");
        match &idp.origin {
            HirIdpOrigin::ExternalIssuer { issuer, .. } => {
                assert_eq!(issuer, "https://identity.partner.example/realms/internal");
            }
            other => panic!("expected ExternalIssuer, got {other:?}"),
        }
        assert_eq!(idp.role_mappers.len(), 2);
        assert_eq!(idp.role_mappers[0].claim, "https://partner.example/roles");
        assert_eq!(
            idp.role_mappers[0].expected_value,
            "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
        );
        assert_eq!(idp.role_mappers[1].expected_value, "admin");
        assert_eq!(idp.mappers.len(), 1);
        assert_eq!(idp.mappers[0].claim, "groups");
        assert_eq!(idp.mappers[0].expected_value, "ops");

        let saml = &orbit.saml_idps["corp"];
        assert_eq!(saml.display_name.as_deref(), Some("Corp SAML"));
        assert_eq!(saml.entity_id, "https://idp.corp.example/saml");
        assert_eq!(saml.sso_url, "https://idp.corp.example/sso");
        assert_eq!(saml.sync_mode, "FORCE");
    }

    #[test]
    fn extern_idp_errors_and_unused_warning() {
        let src = r#"
var sec: secret

extern idp unused_ext : oidc {
  issuer = "https://unused.example"
}

extern idp partner : oidc {
  issuer = "https://partner.example"
  group "known"
}

extern idp other : oidc {
  issuer = "https://other.example"
}

realm "r" {
  group "dst" {}

  idp from extern.idp.ghost as "missing" {
    client_id = "c"
    secret    = var.sec
  }

  idp from extern.idp.partner as "p" {
    client_id = "c"
    secret    = var.sec
    map extern.idp.partner.group.unknown -> group.dst (sync = force)
  }

  idp from extern.idp.other {
    client_id = "c"
    secret    = var.sec
    map extern.idp.partner.group.known -> group.dst (sync = force)
  }
}
"#;
        let parsed = parse_source(FileId(0), src);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
        assert!(codes.contains(&"W402"), "expected W402 unused in {codes:?}");
        assert!(codes.contains(&"E103"), "expected E103 in {codes:?}");
        assert!(codes.contains(&"E105"), "expected E105 in {codes:?}");
    }

    #[test]
    fn extern_idp_rejects_unprefixed_syntax() {
        let bare_from = r#"
extern idp partner : oidc { issuer = "https://idp.partner.example" }
realm "r" {
  idp from partner { client_id = "c" }
}
"#;
        let parsed = parse_source(FileId(0), bare_from);
        assert!(
            parsed.diagnostics.iter().any(|d| d.code == "E019"),
            "expected E019 on bare `idp from partner`: {:?}",
            parsed.diagnostics
        );

        let bare_group = r#"
var sec: secret
extern idp partner : oidc {
  issuer = "https://idp.partner.example"
  group "ops"
}
realm "r" {
  group "admins" {}
  idp from extern.idp.partner {
    client_id = "c"
    secret    = var.sec
    map partner.group.ops -> group.admins (sync = force)
  }
}
"#;
        let parsed = parse_source(FileId(0), bare_group);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        assert!(
            res.diagnostics.items().iter().any(|d| d.code == "E105"),
            "expected E105 on unprefixed `partner.group.ops`: {:?}",
            res.diagnostics.items()
        );
    }

    #[test]
    fn typed_default_provider_and_authorization_symbols() {
        let good = r#"
var sec: secret
extern idp partner : oidc { issuer = "https://idp.partner.example" }

template flow idp_first(target_idp) {
  required auth.cookie
  alternative auth.idp_redirector(default_provider = target_idp)
}

realm "r" {
  roles { admin "Admin" }

  idp from extern.idp.partner {
    client_id = "c"
    secret    = var.sec
  }

  flow "direct" {
    required auth.cookie
    alternative auth.idp_redirector(default_provider = idp.partner)
  }

  flow "templated" from idp_first(idp.partner)

  flow_bindings {
    browser      = flow.direct
    direct_grant = flow.templated
  }

  client "api" : service {
    secret = var.sec
    authorization {
      policy_enforcement_mode = ENFORCING
      scopes                  = [read, write]

      resource "projects" {
        uris   = ["/api/projects/*"]
        scopes = [read, write]
      }

      role_policy "admins" {
        roles = [role.admin]
      }

      permission "projects-write" {
        resources = [resource.projects]
        scopes    = [write]
        policies  = [policy.admins]
      }
    }
  }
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
        assert!(
            res.program.symbols.unresolved_refs().is_empty(),
            "{:?}",
            res.program.symbols.unresolved_refs()
        );

        let idp_sym = res
            .program
            .symbols
            .lookup("realm.r.idp.partner")
            .expect("idp symbol defined");
        assert_eq!(idp_sym.references.len(), 2);

        let res_sym = res
            .program
            .symbols
            .lookup("realm.r.client.api.authz.resource.projects")
            .expect("authz resource symbol defined");
        assert_eq!(res_sym.references.len(), 1);

        let pol_sym = res
            .program
            .symbols
            .lookup("realm.r.client.api.authz.policy.admins")
            .expect("authz policy symbol defined");
        assert_eq!(pol_sym.references.len(), 1);

        let bad = r#"
var sec: secret
realm "r" {
  flow "bad-str" {
    alternative auth.idp_redirector(default_provider = "partner")
  }
  flow "bad-missing" {
    alternative auth.idp_redirector(default_provider = idp.ghost)
  }
  client "api" : service {
    secret = var.sec
    authorization {
      scopes = ["read"]
      resource "projects" {
        uris   = ["/api/projects/*"]
        scopes = [unknown_scope]
      }
      permission "p" {
        resources = [resource.missing, "projects"]
        policies  = [policy.missing]
      }
    }
  }
}
"#;
        let parsed = parse_source(FileId(0), bad);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let res = lower(&[parsed.ast]);
        let codes: Vec<&str> = res.diagnostics.items().iter().map(|d| d.code).collect();
        assert!(codes.contains(&"E103"), "expected E103 in {codes:?}");
        assert!(codes.contains(&"E105"), "expected E105 in {codes:?}");
    }
}
