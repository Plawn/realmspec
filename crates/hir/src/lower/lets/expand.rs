use realmspec_source::Spanned;
use realmspec_syntax::ast::*;

use crate::lower::LowerCtx;
use crate::lower::lets::LetScope;

impl LowerCtx {
    pub(super) fn expand_attrs_in_scope(
        &mut self,
        attrs: &[Attr],
        scope: &LetScope,
        flow_params: &[String],
    ) -> Vec<Attr> {
        attrs
            .iter()
            .map(|a| Attr {
                path: a.path.clone(),
                op: a.op,
                value: self.expand_expr_in_scope(&a.value, scope, flow_params),
                span: a.span,
            })
            .collect()
    }

    fn expand_block_attrs(&mut self, block: &BlockAttrs, scope: &LetScope) -> BlockAttrs {
        BlockAttrs {
            attrs: self.expand_attrs_in_scope(&block.attrs, scope, &[]),
            span: block.span,
        }
    }

    fn expand_named_block(&mut self, block: &NamedBlockDecl, scope: &LetScope) -> NamedBlockDecl {
        NamedBlockDecl {
            name: block.name.clone(),
            attrs: self.expand_attrs_in_scope(&block.attrs, scope, &[]),
            doc: block.doc.clone(),
            span: block.span,
        }
    }

    pub(super) fn expand_migration(
        &mut self,
        block: &MigrationBlock,
        scope: &LetScope,
    ) -> MigrationBlock {
        MigrationBlock {
            attrs: self.expand_attrs_in_scope(&block.attrs, scope, &[]),
            span: block.span,
        }
    }

    pub(super) fn expand_extern_decl(&mut self, decl: &ExternDecl, scope: &LetScope) -> ExternDecl {
        ExternDecl {
            name: decl.name.clone(),
            wire_name: decl
                .wire_name
                .as_ref()
                .map(|w| self.expand_string_in_scope(w, scope, &[])),
            values: decl
                .values
                .iter()
                .map(|v| ExternClaimValue {
                    name: v.name.clone(),
                    wire_value: v
                        .wire_value
                        .as_ref()
                        .map(|w| self.expand_string_in_scope(w, scope, &[])),
                    doc: v.doc.clone(),
                    span: v.span,
                })
                .collect(),
            doc: decl.doc.clone(),
            span: decl.span,
        }
    }

    pub(super) fn expand_extern_idp(
        &mut self,
        decl: &ExternIdpDecl,
        scope: &LetScope,
    ) -> ExternIdpDecl {
        ExternIdpDecl {
            name: decl.name.clone(),
            kind: decl.kind.clone(),
            items: decl
                .items
                .iter()
                .map(|item| match item {
                    ExternIdpItem::Attr(a) => ExternIdpItem::Attr(Attr {
                        path: a.path.clone(),
                        op: a.op,
                        value: self.expand_expr_in_scope(&a.value, scope, &[]),
                        span: a.span,
                    }),
                    ExternIdpItem::Scope(s) => {
                        ExternIdpItem::Scope(self.expand_extern_decl(s, scope))
                    }
                    ExternIdpItem::Claim(c) => {
                        ExternIdpItem::Claim(self.expand_extern_decl(c, scope))
                    }
                    ExternIdpItem::Group(g) => ExternIdpItem::Group(g.clone()),
                })
                .collect(),
            doc: decl.doc.clone(),
            span: decl.span,
        }
    }

    pub(super) fn expand_realm_items_in_scope(
        &mut self,
        items: &[RealmItem],
        scope: &LetScope,
    ) -> Vec<RealmItem> {
        items
            .iter()
            .map(|item| match item {
                RealmItem::Let(l) => RealmItem::Let(l.clone()),
                RealmItem::Attr(a) => RealmItem::Attr(Attr {
                    path: a.path.clone(),
                    op: a.op,
                    value: self.expand_expr_in_scope(&a.value, scope, &[]),
                    span: a.span,
                }),
                RealmItem::Tokens(b) => RealmItem::Tokens(self.expand_block_attrs(b, scope)),
                RealmItem::Themes(b) => RealmItem::Themes(self.expand_block_attrs(b, scope)),
                RealmItem::Roles(b) => RealmItem::Roles(self.expand_roles_block(b, scope)),
                RealmItem::Group(g) => RealmItem::Group(self.expand_group_decl(g, scope)),
                RealmItem::Client(c) => RealmItem::Client(ClientDecl {
                    id: c.id.clone(),
                    bases: c.bases.clone(),
                    items: self.expand_client_items_in_scope(&c.items, scope),
                    doc: c.doc.clone(),
                    span: c.span,
                }),
                RealmItem::ClientScope(cs) => RealmItem::ClientScope(ClientScopeDecl {
                    name: cs.name.clone(),
                    items: self.expand_client_items_in_scope(&cs.items, scope),
                    doc: cs.doc.clone(),
                    span: cs.span,
                }),
                RealmItem::Flow(f) => RealmItem::Flow(FlowDecl {
                    alias: f.alias.clone(),
                    from_template: f.from_template.as_ref().map(|call| FlowTemplateCall {
                        template: call.template.clone(),
                        args: self.expand_call_args(&call.args, scope, &[]),
                        span: call.span,
                    }),
                    steps: self.expand_flow_steps_in_scope(&f.steps, scope, &[]),
                    doc: f.doc.clone(),
                    span: f.span,
                }),
                RealmItem::FlowBindings(b) => {
                    RealmItem::FlowBindings(self.expand_block_attrs(b, scope))
                }
                RealmItem::RequiredAction(ra) => RealmItem::RequiredAction(RequiredActionDecl {
                    alias: ra.alias.clone(),
                    attrs: self.expand_attrs_in_scope(&ra.attrs, scope, &[]),
                    span: ra.span,
                }),
                RealmItem::Smtp(b) => RealmItem::Smtp(self.expand_block_attrs(b, scope)),
                RealmItem::PasswordPolicy(b) => {
                    RealmItem::PasswordPolicy(self.expand_block_attrs(b, scope))
                }
                RealmItem::OtpPolicy(b) => RealmItem::OtpPolicy(self.expand_block_attrs(b, scope)),
                RealmItem::BruteForce(b) => {
                    RealmItem::BruteForce(self.expand_block_attrs(b, scope))
                }
                RealmItem::WebAuthn {
                    passwordless,
                    block,
                } => RealmItem::WebAuthn {
                    passwordless: *passwordless,
                    block: self.expand_block_attrs(block, scope),
                },
                RealmItem::Events(b) => RealmItem::Events(self.expand_block_attrs(b, scope)),
                RealmItem::UserProfile(up) => RealmItem::UserProfile(UserProfileDecl {
                    attrs: self.expand_attrs_in_scope(&up.attrs, scope, &[]),
                    attributes: up
                        .attributes
                        .iter()
                        .map(|a| self.expand_named_block(a, scope))
                        .collect(),
                    span: up.span,
                }),
                RealmItem::Localization(loc) => RealmItem::Localization(LocalizationDecl {
                    attrs: self.expand_attrs_in_scope(&loc.attrs, scope, &[]),
                    locales: loc
                        .locales
                        .iter()
                        .map(|l| self.expand_named_block(l, scope))
                        .collect(),
                    span: loc.span,
                }),
                RealmItem::Organization(o) => {
                    RealmItem::Organization(self.expand_named_block(o, scope))
                }
                RealmItem::Ldap(ldap) => RealmItem::Ldap(LdapDecl {
                    name: ldap.name.clone(),
                    attrs: self.expand_attrs_in_scope(&ldap.attrs, scope, &[]),
                    attr_mappers: ldap
                        .attr_mappers
                        .iter()
                        .map(|m| LdapAttrMap {
                            ldap_attr: self.expand_string_in_scope(&m.ldap_attr, scope, &[]),
                            user_attr: self.expand_string_in_scope(&m.user_attr, scope, &[]),
                            span: m.span,
                        })
                        .collect(),
                    sync_groups: ldap
                        .sync_groups
                        .as_ref()
                        .map(|sg| self.expand_block_attrs(sg, scope)),
                    span: ldap.span,
                }),
                RealmItem::User(u) => RealmItem::User(self.expand_named_block(u, scope)),
                RealmItem::AccessGate(ag) => RealmItem::AccessGate(AccessGateDecl {
                    attrs: self.expand_attrs_in_scope(&ag.attrs, scope, &[]),
                    entries: ag
                        .entries
                        .iter()
                        .map(|e| GateEntry {
                            client: e.client.clone(),
                            app_key: self.expand_string_in_scope(&e.app_key, scope, &[]),
                            label: e
                                .label
                                .as_ref()
                                .map(|l| self.expand_string_in_scope(l, scope, &[])),
                            options: self.expand_attrs_in_scope(&e.options, scope, &[]),
                            span: e.span,
                        })
                        .collect(),
                    span: ag.span,
                }),
                RealmItem::Idp(idp) => RealmItem::Idp(IdpDecl {
                    alias: idp.alias.clone(),
                    origin: idp.origin.clone(),
                    items: idp
                        .items
                        .iter()
                        .map(|ii| match ii {
                            IdpItem::Attr(a) => IdpItem::Attr(Attr {
                                path: a.path.clone(),
                                op: a.op,
                                value: self.expand_expr_in_scope(&a.value, scope, &[]),
                                span: a.span,
                            }),
                            IdpItem::MapClaim(mc) => IdpItem::MapClaim(IdpClaimMapperDecl {
                                claim: mc.claim.clone(),
                                expected: self.expand_expr_in_scope(&mc.expected, scope, &[]),
                                target_group: mc.target_group.clone(),
                                options: self.expand_mapper_options(&mc.options, scope),
                                span: mc.span,
                            }),
                            IdpItem::Hcl(h) => IdpItem::Hcl(h.clone()),
                        })
                        .collect(),
                    span: idp.span,
                }),
                RealmItem::Moved(m) => RealmItem::Moved(self.expand_migration(m, scope)),
                RealmItem::Import(m) => RealmItem::Import(self.expand_migration(m, scope)),
                RealmItem::Hcl(h) => RealmItem::Hcl(h.clone()),
                RealmItem::HclResource(h) => RealmItem::HclResource(h.clone()),
            })
            .collect()
    }

    fn expand_roles_block(&mut self, block: &RolesBlock, scope: &LetScope) -> RolesBlock {
        RolesBlock {
            roles: block
                .roles
                .iter()
                .map(|r| RoleEntry {
                    name: r.name.clone(),
                    description: r
                        .description
                        .as_ref()
                        .map(|d| self.expand_string_in_scope(d, scope, &[])),
                    composite: self.expand_role_expr_list(&r.composite, scope),
                    span: r.span,
                })
                .collect(),
            span: block.span,
        }
    }

    fn expand_group_decl(&mut self, group: &GroupDecl, scope: &LetScope) -> GroupDecl {
        GroupDecl {
            name: group.name.clone(),
            description: group
                .description
                .as_ref()
                .map(|d| self.expand_expr_in_scope(d, scope, &[])),
            doc: group.doc.clone(),
            roles: self.expand_role_expr_list(&group.roles, scope),
            children: group
                .children
                .iter()
                .map(|c| self.expand_group_decl(c, scope))
                .collect(),
            hcl_blocks: group.hcl_blocks.clone(),
            span: group.span,
        }
    }

    /// Expand expressions in `roles = [...]` / `composite = [...]`, flattening a `let` list
    /// when referenced directly (e.g. `roles = [let.admin_roles]`).
    fn expand_role_expr_list(
        &mut self,
        exprs: &[Spanned<Expr>],
        scope: &LetScope,
    ) -> Vec<Spanned<Expr>> {
        let mut out = Vec::with_capacity(exprs.len());
        for e in exprs {
            let expanded = self.expand_expr_in_scope(e, scope, &[]);
            if let Expr::List(items) = expanded.value {
                out.extend(items);
            } else {
                out.push(expanded);
            }
        }
        out
    }

    pub(super) fn expand_client_items_in_scope(
        &mut self,
        items: &[ClientItem],
        scope: &LetScope,
    ) -> Vec<ClientItem> {
        items
            .iter()
            .map(|item| match item {
                ClientItem::Attr(a) => ClientItem::Attr(Attr {
                    path: a.path.clone(),
                    op: a.op,
                    value: self.expand_expr_in_scope(&a.value, scope, &[]),
                    span: a.span,
                }),
                ClientItem::Roles(b) => ClientItem::Roles(self.expand_roles_block(b, scope)),
                ClientItem::Map(m) => {
                    let src = match &m.source.value {
                        ClientMapperSource::RealmRoles => ClientMapperSource::RealmRoles,
                        ClientMapperSource::ClientRoles => ClientMapperSource::ClientRoles,
                        ClientMapperSource::Groups => ClientMapperSource::Groups,
                        ClientMapperSource::UserAttribute(s) => ClientMapperSource::UserAttribute(
                            self.expand_string_in_scope(s, scope, &[]),
                        ),
                        ClientMapperSource::UserProperty(s) => ClientMapperSource::UserProperty(
                            self.expand_string_in_scope(s, scope, &[]),
                        ),
                        ClientMapperSource::Hardcoded(s) => ClientMapperSource::Hardcoded(
                            self.expand_string_in_scope(s, scope, &[]),
                        ),
                    };
                    ClientItem::Map(ClientMapperDecl {
                        source: Spanned::new(src, m.source.span),
                        claim: m.claim.clone(),
                        options: self.expand_mapper_options(&m.options, scope),
                        span: m.span,
                    })
                }
                ClientItem::Authorization(authz) => ClientItem::Authorization(AuthorizationDecl {
                    attrs: self.expand_attrs_in_scope(&authz.attrs, scope, &[]),
                    resources: authz
                        .resources
                        .iter()
                        .map(|r| self.expand_named_block(r, scope))
                        .collect(),
                    role_policies: authz
                        .role_policies
                        .iter()
                        .map(|p| self.expand_named_block(p, scope))
                        .collect(),
                    permissions: authz
                        .permissions
                        .iter()
                        .map(|p| self.expand_named_block(p, scope))
                        .collect(),
                    span: authz.span,
                }),
                ClientItem::Hcl(h) => ClientItem::Hcl(h.clone()),
            })
            .collect()
    }

    fn expand_mapper_options(
        &mut self,
        opts: &[MapperOption],
        scope: &LetScope,
    ) -> Vec<MapperOption> {
        opts.iter()
            .map(|o| match o {
                MapperOption::Flag(f) => MapperOption::Flag(f.clone()),
                MapperOption::Named { key, value } => MapperOption::Named {
                    key: key.clone(),
                    value: self.expand_expr_in_scope(value, scope, &[]),
                },
            })
            .collect()
    }

    pub(super) fn expand_flow_steps_in_scope(
        &mut self,
        steps: &[FlowStep],
        scope: &LetScope,
        flow_params: &[String],
    ) -> Vec<FlowStep> {
        steps
            .iter()
            .map(|step| match step {
                FlowStep::Subflow {
                    requirement,
                    name,
                    steps: children,
                    span,
                } => FlowStep::Subflow {
                    requirement: requirement.clone(),
                    name: self.expand_string_in_scope(name, scope, flow_params),
                    steps: self.expand_flow_steps_in_scope(children, scope, flow_params),
                    span: *span,
                },
                FlowStep::Execution {
                    requirement,
                    authenticator,
                    args,
                    span,
                } => FlowStep::Execution {
                    requirement: requirement.clone(),
                    authenticator: authenticator.clone(),
                    args: self.expand_call_args(args, scope, flow_params),
                    span: *span,
                },
            })
            .collect()
    }

    fn expand_call_args(
        &mut self,
        args: &[CallArg],
        scope: &LetScope,
        flow_params: &[String],
    ) -> Vec<CallArg> {
        args.iter()
            .map(|a| CallArg {
                name: a.name.clone(),
                value: self.expand_expr_in_scope(&a.value, scope, flow_params),
                span: a.span,
            })
            .collect()
    }
}
