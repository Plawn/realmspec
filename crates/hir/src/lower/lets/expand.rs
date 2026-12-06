use realmspec_source::Spanned;
use realmspec_syntax::ast::*;

use crate::lower::LowerCtx;
use crate::lower::lets::LetScope;

impl LowerCtx {
    pub(super) fn expand_top_item_in_place(&mut self, item: &mut TopItem, global_scope: &LetScope) {
        match item {
            TopItem::Var(v) => {
                if let Some(d) = &mut v.default {
                    self.expand_expr_mut(d, global_scope, &[]);
                }
            }
            TopItem::Provider(p) => self.expand_attrs_mut(&mut p.attrs, global_scope, &[]),
            TopItem::ExternScope(e) | TopItem::ExternClaim(e) => {
                self.expand_extern_decl_mut(e, global_scope);
            }
            TopItem::ExternIdp(e) => {
                for it in &mut e.items {
                    match it {
                        ExternIdpItem::Attr(a) => {
                            self.expand_expr_mut(&mut a.value, global_scope, &[]);
                        }
                        ExternIdpItem::Scope(s) | ExternIdpItem::Claim(s) => {
                            self.expand_extern_decl_mut(s, global_scope);
                        }
                        ExternIdpItem::Group(_) => {}
                    }
                }
            }
            TopItem::Realm(r) => {
                let scope = self.scope_for_realm(&r.name.value);
                self.expand_realm_items_mut(&mut r.items, &scope);
            }
            TopItem::Moved(m) | TopItem::Import(m) => {
                self.expand_attrs_mut(&mut m.attrs, global_scope, &[]);
            }
            // Templates are expanded per-realm at instantiation time.
            TopItem::Let(_)
            | TopItem::RealmTemplate(_)
            | TopItem::ClientTemplate(_)
            | TopItem::FlowTemplate(_)
            | TopItem::Hcl(_) => {}
        }
    }

    fn expand_attrs_mut(&mut self, attrs: &mut [Attr], scope: &LetScope, flow_params: &[String]) {
        for a in attrs {
            self.expand_expr_mut(&mut a.value, scope, flow_params);
        }
    }

    fn expand_extern_decl_mut(&mut self, decl: &mut ExternDecl, scope: &LetScope) {
        if let Some(w) = &mut decl.wire_name {
            self.expand_string_mut(w, scope, &[]);
        }
        for v in &mut decl.values {
            if let Some(w) = &mut v.wire_value {
                self.expand_string_mut(w, scope, &[]);
            }
        }
    }

    pub(super) fn expand_realm_items_mut(&mut self, items: &mut [RealmItem], scope: &LetScope) {
        for item in items {
            match item {
                RealmItem::Attr(a) => self.expand_expr_mut(&mut a.value, scope, &[]),
                RealmItem::Tokens(b)
                | RealmItem::Themes(b)
                | RealmItem::FlowBindings(b)
                | RealmItem::Smtp(b)
                | RealmItem::PasswordPolicy(b)
                | RealmItem::OtpPolicy(b)
                | RealmItem::BruteForce(b)
                | RealmItem::Events(b)
                | RealmItem::WebAuthn { block: b, .. } => {
                    self.expand_attrs_mut(&mut b.attrs, scope, &[]);
                }
                RealmItem::RequiredAction(ra) => self.expand_attrs_mut(&mut ra.attrs, scope, &[]),
                RealmItem::Organization(b) | RealmItem::User(b) => {
                    self.expand_attrs_mut(&mut b.attrs, scope, &[]);
                }
                RealmItem::Moved(m) | RealmItem::Import(m) => {
                    self.expand_attrs_mut(&mut m.attrs, scope, &[]);
                }
                RealmItem::Roles(b) => self.expand_roles_block_mut(b, scope),
                RealmItem::Group(g) => self.expand_group_decl_mut(g, scope),
                RealmItem::Client(c) => self.expand_client_items_mut(&mut c.items, scope),
                RealmItem::ClientScope(cs) => self.expand_client_items_mut(&mut cs.items, scope),
                RealmItem::Flow(f) => {
                    if let Some(call) = &mut f.from_template {
                        self.expand_call_args_mut(&mut call.args, scope, &[]);
                    }
                    self.expand_flow_steps_mut(&mut f.steps, scope, &[]);
                }
                RealmItem::UserProfile(up) => {
                    self.expand_attrs_mut(&mut up.attrs, scope, &[]);
                    for a in &mut up.attributes {
                        self.expand_attrs_mut(&mut a.attrs, scope, &[]);
                    }
                }
                RealmItem::Localization(loc) => {
                    self.expand_attrs_mut(&mut loc.attrs, scope, &[]);
                    for l in &mut loc.locales {
                        self.expand_attrs_mut(&mut l.attrs, scope, &[]);
                    }
                }
                RealmItem::Ldap(ldap) => {
                    self.expand_attrs_mut(&mut ldap.attrs, scope, &[]);
                    for m in &mut ldap.attr_mappers {
                        self.expand_string_mut(&mut m.ldap_attr, scope, &[]);
                        self.expand_string_mut(&mut m.user_attr, scope, &[]);
                    }
                    if let Some(sg) = &mut ldap.sync_groups {
                        self.expand_attrs_mut(&mut sg.attrs, scope, &[]);
                    }
                }
                RealmItem::AccessGate(ag) => {
                    self.expand_attrs_mut(&mut ag.attrs, scope, &[]);
                    for e in &mut ag.entries {
                        self.expand_string_mut(&mut e.app_key, scope, &[]);
                        if let Some(l) = &mut e.label {
                            self.expand_string_mut(l, scope, &[]);
                        }
                        self.expand_attrs_mut(&mut e.options, scope, &[]);
                    }
                }
                RealmItem::Idp(idp) => {
                    for ii in &mut idp.items {
                        match ii {
                            IdpItem::Attr(a) => self.expand_expr_mut(&mut a.value, scope, &[]),
                            IdpItem::MapClaim(mc) => {
                                self.expand_expr_mut(&mut mc.expected, scope, &[]);
                                self.expand_mapper_options_mut(&mut mc.options, scope);
                            }
                            IdpItem::Hcl(_) => {}
                        }
                    }
                }
                RealmItem::Let(_) | RealmItem::Hcl(_) | RealmItem::HclResource(_) => {}
            }
        }
    }

    fn expand_roles_block_mut(&mut self, block: &mut RolesBlock, scope: &LetScope) {
        for r in &mut block.roles {
            if let Some(d) = &mut r.description {
                self.expand_string_mut(d, scope, &[]);
            }
            self.expand_role_expr_list_mut(&mut r.composite, scope);
        }
    }

    fn expand_group_decl_mut(&mut self, group: &mut GroupDecl, scope: &LetScope) {
        if let Some(d) = &mut group.description {
            self.expand_expr_mut(d, scope, &[]);
        }
        self.expand_role_expr_list_mut(&mut group.roles, scope);
        for child in &mut group.children {
            self.expand_group_decl_mut(child, scope);
        }
    }

    /// Expand expressions in `roles = [...]` / `composite = [...]`, flattening a `let` list
    /// when referenced directly (e.g. `roles = [let.admin_roles]`).
    fn expand_role_expr_list_mut(&mut self, exprs: &mut Vec<Spanned<Expr>>, scope: &LetScope) {
        let mut out = Vec::with_capacity(exprs.len());
        for mut e in std::mem::take(exprs) {
            self.expand_expr_mut(&mut e, scope, &[]);
            if let Expr::List(items) = e.value {
                out.extend(items);
            } else {
                out.push(e);
            }
        }
        *exprs = out;
    }

    pub(super) fn expand_client_items_mut(&mut self, items: &mut [ClientItem], scope: &LetScope) {
        for item in items {
            match item {
                ClientItem::Attr(a) => self.expand_expr_mut(&mut a.value, scope, &[]),
                ClientItem::Roles(b) => self.expand_roles_block_mut(b, scope),
                ClientItem::Map(m) => {
                    match &mut m.source.value {
                        ClientMapperSource::UserAttribute(s)
                        | ClientMapperSource::UserProperty(s)
                        | ClientMapperSource::Hardcoded(s) => self.expand_string_mut(s, scope, &[]),
                        ClientMapperSource::RealmRoles
                        | ClientMapperSource::ClientRoles
                        | ClientMapperSource::Groups => {}
                    }
                    self.expand_mapper_options_mut(&mut m.options, scope);
                }
                ClientItem::Authorization(authz) => {
                    self.expand_attrs_mut(&mut authz.attrs, scope, &[]);
                    for b in authz
                        .resources
                        .iter_mut()
                        .chain(&mut authz.role_policies)
                        .chain(&mut authz.permissions)
                    {
                        self.expand_attrs_mut(&mut b.attrs, scope, &[]);
                    }
                }
                ClientItem::Hcl(_) => {}
            }
        }
    }

    fn expand_mapper_options_mut(&mut self, opts: &mut [MapperOption], scope: &LetScope) {
        for o in opts {
            if let MapperOption::Named { value, .. } = o {
                self.expand_expr_mut(value, scope, &[]);
            }
        }
    }

    pub(super) fn expand_flow_steps_mut(
        &mut self,
        steps: &mut [FlowStep],
        scope: &LetScope,
        flow_params: &[String],
    ) {
        for step in steps {
            match step {
                FlowStep::Subflow {
                    name,
                    steps: children,
                    ..
                } => {
                    self.expand_string_mut(name, scope, flow_params);
                    self.expand_flow_steps_mut(children, scope, flow_params);
                }
                FlowStep::Execution { args, .. } => {
                    self.expand_call_args_mut(args, scope, flow_params);
                }
            }
        }
    }

    fn expand_call_args_mut(
        &mut self,
        args: &mut [CallArg],
        scope: &LetScope,
        flow_params: &[String],
    ) {
        for a in args {
            self.expand_expr_mut(&mut a.value, scope, flow_params);
        }
    }
}
