use realmspec_source::{Diagnostic, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::{AuthzAttr, AuthzPermAttr, AuthzPolicyAttr, AuthzResourceAttr, SamlClientAttr};
use crate::catalogue::{CLAIM_VALUE_TYPE_NAMES, ClientMapperFlag, ClientMapperOption};
use crate::ids::*;
use crate::lower::LowerCtx;
use crate::model::*;

impl LowerCtx {
    pub(super) fn lower_saml_client(&mut self, realm_name: &str, decl: &ClientDecl) {
        let id = decl.id.value.clone();
        let mut sc = SamlClient {
            id: ClientId::from(id.clone()),
            name: None,
            description: decl.doc.clone(),
            enabled: true,
            root_url: None,
            valid_redirect_uris: Vec::new(),
            assertion_consumer_post_url: None,
            master_saml_processing_url: None,
            sign_documents: true,
            sign_assertions: false,
            name_id_format: "username".to_string(),
            hcl_blocks: Vec::new(),
            span: decl.span,
        };
        for item in &decl.items {
            match item {
                ClientItem::Attr(attr) => match SamlClientAttr::from_path(&attr.path) {
                    Some(SamlClientAttr::Name) => sc.name = self.expect_string_val(&attr.value),
                    Some(SamlClientAttr::Description) => {
                        sc.description = self.expect_string_val(&attr.value)
                    }
                    Some(SamlClientAttr::Enabled) => self.set_bool(&mut sc.enabled, &attr.value),
                    Some(SamlClientAttr::RootUrl) => {
                        sc.root_url = self.expect_string_val(&attr.value)
                    }
                    Some(SamlClientAttr::Redirect) => {
                        self.set_str_list(&mut sc.valid_redirect_uris, &attr.value)
                    }
                    Some(SamlClientAttr::AcsUrl) => {
                        sc.assertion_consumer_post_url = self.expect_string_val(&attr.value)
                    }
                    Some(SamlClientAttr::MasterSamlProcessingUrl) => {
                        sc.master_saml_processing_url = self.expect_string_val(&attr.value)
                    }
                    Some(SamlClientAttr::SignDocuments) => {
                        self.set_bool(&mut sc.sign_documents, &attr.value)
                    }
                    Some(SamlClientAttr::SignAssertions) => {
                        self.set_bool(&mut sc.sign_assertions, &attr.value)
                    }
                    Some(SamlClientAttr::NameIdFormat) => self.set_enum(
                        &mut sc.name_id_format,
                        &attr.value,
                        "name_id_format",
                        &["username", "email", "persistent", "transient"],
                    ),
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("saml client `{id}`"),
                        SamlClientAttr::SPECS,
                    ),
                },
                ClientItem::Hcl(s) => sc.hcl_blocks.push(s.value.clone()),
                ClientItem::Roles(r) => {
                    self.diags.push(Diagnostic::error(
                        "E106",
                        "`roles` blocks are not supported inside SAML clients",
                        r.span,
                    ));
                }
                ClientItem::Map(m) => {
                    self.diags.push(Diagnostic::error(
                        "E106",
                        "OIDC `map` mappers are not supported inside SAML clients",
                        m.span,
                    ));
                }
                ClientItem::Authorization(a) => {
                    self.diags.push(Diagnostic::error(
                        "E106",
                        "`authorization` blocks are not supported inside SAML clients",
                        a.span,
                    ));
                }
            }
        }
        self.program.symbols.define_with_doc(
            SymbolKind::Client,
            format!("realm.{realm_name}.client.{id}"),
            decl.id.span,
            Some(format!("SAML 2.0 client `{id}`")),
        );
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.saml_clients.insert(ClientId::from(id), sc);
        }
    }

    pub(super) fn lower_client_authorization(
        &mut self,
        realm_name: &str,
        client: &mut Client,
        decl: &AuthorizationDecl,
    ) {
        let cid = client.id.clone();
        let mut policy_enforcement_mode = "ENFORCING".to_string();
        let mut decision_strategy = "UNANIMOUS".to_string();
        let mut scopes = Vec::new();
        let mut declared_scopes = std::collections::BTreeSet::new();
        for attr in &decl.attrs {
            match AuthzAttr::from_path(&attr.path) {
                Some(AuthzAttr::PolicyEnforcementMode) => self.set_enum(
                    &mut policy_enforcement_mode,
                    &attr.value,
                    "policy_enforcement_mode",
                    &["ENFORCING", "PERMISSIVE", "DISABLED"],
                ),
                Some(AuthzAttr::DecisionStrategy) => self.set_enum(
                    &mut decision_strategy,
                    &attr.value,
                    "decision_strategy",
                    &["UNANIMOUS", "AFFIRMATIVE"],
                ),
                Some(AuthzAttr::Scopes) => {
                    if let Expr::List(items) = &attr.value.value {
                        for it in items {
                            if let Some(name) = self.expect_authz_scope_symbol(it) {
                                if declared_scopes.insert(name.clone()) {
                                    self.program.symbols.define(
                                        SymbolKind::AuthzScope,
                                        format!(
                                            "realm.{realm_name}.client.{cid}.authz.scope.{name}"
                                        ),
                                        it.span,
                                    );
                                    scopes.push(name);
                                }
                            }
                        }
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E105",
                            "`authorization.scopes` must be a list of scope symbols (e.g. `[read, write]`)",
                            attr.value.span,
                        ));
                    }
                }
                None => self.warn_unknown_attr(&attr.path, "authorization", AuthzAttr::SPECS),
            }
        }
        let mut resources = Vec::new();
        let mut declared_resources = std::collections::BTreeSet::new();
        for r in &decl.resources {
            declared_resources.insert(r.name.value.clone());
            self.program.symbols.define(
                SymbolKind::AuthzResource,
                format!(
                    "realm.{realm_name}.client.{cid}.authz.resource.{}",
                    r.name.value
                ),
                r.name.span,
            );
            let mut uris = Vec::new();
            let mut rscopes = Vec::new();
            for attr in &r.attrs {
                match AuthzResourceAttr::from_path(&attr.path) {
                    Some(AuthzResourceAttr::Uris) => self.set_str_list(&mut uris, &attr.value),
                    Some(AuthzResourceAttr::Scopes) => {
                        self.resolve_authz_scope_refs(
                            realm_name,
                            cid.as_str(),
                            &declared_scopes,
                            &attr.value,
                            &mut rscopes,
                        );
                    }
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("resource `{}`", r.name.value),
                        AuthzResourceAttr::SPECS,
                    ),
                }
            }
            resources.push(AuthzResource {
                name: r.name.value.clone(),
                uris,
                scopes: rscopes,
            });
        }
        let mut role_policies = Vec::new();
        let mut declared_policies = std::collections::BTreeSet::new();
        for (pol_idx, p) in decl.role_policies.iter().enumerate() {
            declared_policies.insert(p.name.value.clone());
            self.program.symbols.define(
                SymbolKind::AuthzPolicy,
                format!(
                    "realm.{realm_name}.client.{cid}.authz.policy.{}",
                    p.name.value
                ),
                p.name.span,
            );
            let mut desc = p.doc.clone();
            let mut ds = "UNANIMOUS".to_string();
            let mut logic = "POSITIVE".to_string();
            for attr in &p.attrs {
                match AuthzPolicyAttr::from_path(&attr.path) {
                    Some(AuthzPolicyAttr::Description) => {
                        desc = self.expect_string_val(&attr.value)
                    }
                    Some(AuthzPolicyAttr::DecisionStrategy) => self.set_enum(
                        &mut ds,
                        &attr.value,
                        "decision_strategy",
                        &["UNANIMOUS", "AFFIRMATIVE"],
                    ),
                    Some(AuthzPolicyAttr::Logic) => {
                        self.set_enum(&mut logic, &attr.value, "logic", &["POSITIVE", "NEGATIVE"])
                    }
                    Some(AuthzPolicyAttr::Roles) => {
                        if let Expr::List(items) = &attr.value.value {
                            for it in items {
                                self.pending_authz_policy_roles.push((
                                    RealmName::from(realm_name),
                                    client.id.clone(),
                                    pol_idx,
                                    it.clone(),
                                ));
                            }
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                "`role_policy` `roles` must be a list of role references",
                                attr.value.span,
                            ));
                        }
                    }
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("role_policy `{}`", p.name.value),
                        AuthzPolicyAttr::SPECS,
                    ),
                }
            }
            role_policies.push(AuthzRolePolicy {
                name: p.name.value.clone(),
                description: desc,
                decision_strategy: ds,
                logic,
                roles: Vec::new(),
            });
        }
        let mut permissions = Vec::new();
        for p in &decl.permissions {
            let mut desc = p.doc.clone();
            let mut ds = "UNANIMOUS".to_string();
            let mut pres = Vec::new();
            let mut pscopes = Vec::new();
            let mut policies = Vec::new();
            for attr in &p.attrs {
                match AuthzPermAttr::from_path(&attr.path) {
                    Some(AuthzPermAttr::Description) => desc = self.expect_string_val(&attr.value),
                    Some(AuthzPermAttr::DecisionStrategy) => self.set_enum(
                        &mut ds,
                        &attr.value,
                        "decision_strategy",
                        &["UNANIMOUS", "AFFIRMATIVE"],
                    ),
                    Some(AuthzPermAttr::Resources) => {
                        self.resolve_authz_prefixed_refs(
                            realm_name,
                            cid.as_str(),
                            "resource",
                            "resource",
                            &declared_resources,
                            &attr.value,
                            &mut pres,
                        );
                    }
                    Some(AuthzPermAttr::Scopes) => {
                        self.resolve_authz_scope_refs(
                            realm_name,
                            cid.as_str(),
                            &declared_scopes,
                            &attr.value,
                            &mut pscopes,
                        );
                    }
                    Some(AuthzPermAttr::Policies) => {
                        self.resolve_authz_prefixed_refs(
                            realm_name,
                            cid.as_str(),
                            "policy",
                            "role_policy",
                            &declared_policies,
                            &attr.value,
                            &mut policies,
                        );
                    }
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("permission `{}`", p.name.value),
                        AuthzPermAttr::SPECS,
                    ),
                }
            }
            permissions.push(AuthzPermission {
                name: p.name.value.clone(),
                description: desc,
                decision_strategy: ds,
                resources: pres,
                scopes: pscopes,
                policies,
                span: p.name.span,
            });
        }

        client.service_accounts = true;
        client.authorization = Some(ClientAuthorization {
            policy_enforcement_mode,
            decision_strategy,
            scopes,
            resources,
            role_policies,
            permissions,
        });
    }

    fn expect_authz_scope_symbol(&mut self, expr: &Spanned<Expr>) -> Option<String> {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 1 => Some(p.segments[0].value.clone()),
            Expr::String(s) => {
                self.diags.push(
                    Diagnostic::error(
                        "E105",
                        format!(
                            "authorization scope `{s}` must be a bare symbol (`{s}`), not a string literal"
                        ),
                        expr.span,
                    )
                    .with_help(format!("remove quotes and write `{s}`")),
                );
                None
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected a bare authorization scope symbol (e.g. `read` or `write`)",
                    expr.span,
                ));
                None
            }
        }
    }

    fn resolve_authz_scope_refs(
        &mut self,
        realm_name: &str,
        cid: &str,
        declared_scopes: &std::collections::BTreeSet<String>,
        expr: &Spanned<Expr>,
        out: &mut Vec<String>,
    ) {
        let Expr::List(items) = &expr.value else {
            self.diags.push(Diagnostic::error(
                "E105",
                "authorization `scopes` must be a list of scope symbols (e.g. `[read, write]`)",
                expr.span,
            ));
            return;
        };
        for it in items {
            let Some(name) = self.expect_authz_scope_symbol(it) else {
                continue;
            };
            if !declared_scopes.contains(&name) {
                self.diags.push(
                    Diagnostic::error(
                        "E103",
                        format!(
                            "unknown authorization scope `{name}` on client `{realm_name}/{cid}`"
                        ),
                        it.span,
                    )
                    .with_help(format!(
                        "declare `{name}` in `authorization {{ scopes = [..., {name}] }}`"
                    )),
                );
                continue;
            }
            self.program.symbols.record_ref(
                &format!("realm.{realm_name}.client.{cid}.authz.scope.{name}"),
                it.span,
            );
            out.push(name);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_authz_prefixed_refs(
        &mut self,
        realm_name: &str,
        cid: &str,
        prefix: &str,
        decl_keyword: &str,
        declared: &std::collections::BTreeSet<String>,
        expr: &Spanned<Expr>,
        out: &mut Vec<String>,
    ) {
        let Expr::List(items) = &expr.value else {
            self.diags.push(Diagnostic::error(
                "E105",
                format!("expected a list of `{prefix}.<name>` references"),
                expr.span,
            ));
            return;
        };
        for it in items {
            match &it.value {
                Expr::Path(p) if p.segments.len() == 2 && p.first() == Some(prefix) => {
                    let name = &p.segments[1].value;
                    if !declared.contains(name) {
                        self.diags.push(
                            Diagnostic::error(
                                "E103",
                                format!(
                                    "unknown authorization `{decl_keyword}` `{name}` on client `{realm_name}/{cid}`"
                                ),
                                p.span,
                            )
                            .with_help(format!(
                                "declare `{decl_keyword} \"{name}\" {{ ... }}` inside `authorization {{ ... }}`"
                            )),
                        );
                        continue;
                    }
                    self.program.symbols.record_ref(
                        &format!("realm.{realm_name}.client.{cid}.authz.{prefix}.{name}"),
                        p.span,
                    );
                    out.push(name.clone());
                }
                Expr::Path(p) if p.segments.len() == 1 => {
                    let name = &p.segments[0].value;
                    self.diags.push(
                        Diagnostic::error(
                            "E105",
                            format!(
                                "authorization reference `{name}` must use the `{prefix}.` prefix (`{prefix}.{name}`)"
                            ),
                            p.span,
                        )
                        .with_help(format!("write `{prefix}.{name}`")),
                    );
                }
                Expr::String(s) => {
                    self.diags.push(
                        Diagnostic::error(
                            "E105",
                            format!(
                                "expected typed reference `{prefix}.{s}` instead of string literal `\"{s}\"`"
                            ),
                            it.span,
                        )
                        .with_help(format!("write `{prefix}.{s}`")),
                    );
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!("expected a `{prefix}.<name>` reference"),
                        it.span,
                    ));
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn lower_protocol_mapper(
        &mut self,
        realm_name: &str,
        m: &ClientMapperDecl,
        realm_role_mappers: &mut Vec<RealmRoleMapper>,
        client_role_mappers: &mut Vec<ClientRoleMapper>,
        group_mappers: &mut Vec<GroupMapper>,
        user_attribute_mappers: &mut Vec<UserAttributeMapper>,
        user_property_mappers: &mut Vec<UserPropertyMapper>,
        hardcoded_claim_mappers: &mut Vec<HardcodedClaimMapper>,
    ) {
        let mut add_id = false;
        let mut add_access = false;
        let mut add_userinfo = false;
        let mut full_path = false;
        let mut multivalued = false;
        let mut multivalued_explicit = false;
        let mut aggregate_attributes = false;
        let mut claim_value_type = "String".to_string();
        let mut client_filter: Option<String> = None;
        let mut custom_name: Option<String> = None;

        for opt in &m.options {
            match opt {
                MapperOption::Flag(f) => match ClientMapperFlag::parse(&f.value) {
                    Some(ClientMapperFlag::Id) => add_id = true,
                    Some(ClientMapperFlag::Access) => add_access = true,
                    Some(ClientMapperFlag::Userinfo) => add_userinfo = true,
                    None => {
                        self.diags.push(Diagnostic::warning(
                            "W102",
                            format!("unknown mapper flag `{}`", f.value),
                            f.span,
                        ));
                    }
                },
                MapperOption::Named { key, value } => match ClientMapperOption::parse(&key.value) {
                    Some(ClientMapperOption::FullPath) => {
                        if let Some(b) = self.expect_bool_val(value) {
                            full_path = b;
                        }
                    }
                    Some(ClientMapperOption::Multivalued) => {
                        if let Some(b) = self.expect_bool_val(value) {
                            multivalued = b;
                            multivalued_explicit = true;
                        }
                    }
                    Some(ClientMapperOption::AggregateAttributes) => {
                        if let Some(b) = self.expect_bool_val(value) {
                            aggregate_attributes = b;
                        }
                    }
                    Some(ClientMapperOption::ClaimType) => {
                        if let Some(s) = self.expect_enum_val(value, "type", CLAIM_VALUE_TYPE_NAMES)
                        {
                            claim_value_type = s;
                        }
                    }
                    Some(ClientMapperOption::Client) => match &value.value {
                        Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("client") => {
                            let cid = p.segments[1].value.clone();
                            self.program
                                .symbols
                                .record_ref(&format!("realm.{realm_name}.client.{cid}"), p.span);
                            client_filter = Some(cid);
                        }
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E108",
                                "`client` option in `map client_roles` must be a typed client reference (`client.<id>`)",
                                value.span,
                            ));
                        }
                    },
                    Some(ClientMapperOption::Name) => custom_name = self.expect_string_val(value),
                    None => {
                        self.diags.push(Diagnostic::warning(
                            "W102",
                            format!("unknown mapper option `{}`", key.value),
                            key.span,
                        ));
                    }
                },
            }
        }
        if !add_id && !add_access && !add_userinfo {
            add_id = true;
            add_access = true;
            add_userinfo = true;
        }

        let claim_wire = self.resolve_claim_symbol(realm_name, &m.claim);
        let claim_sym = &m.claim.value;

        match &m.source.value {
            ClientMapperSource::RealmRoles => {
                realm_role_mappers.push(RealmRoleMapper {
                    name: custom_name
                        .unwrap_or_else(|| format!("realm-roles-to-{claim_sym}-claim")),
                    claim_name: claim_wire,
                    multivalued: if multivalued_explicit {
                        multivalued
                    } else {
                        true
                    },
                    add_to_access_token: add_access,
                    add_to_id_token: add_id,
                    add_to_userinfo: add_userinfo,
                });
            }
            ClientMapperSource::ClientRoles => {
                client_role_mappers.push(ClientRoleMapper {
                    name: custom_name
                        .unwrap_or_else(|| format!("client-roles-to-{claim_sym}-claim")),
                    claim_name: claim_wire,
                    client_id_for_role_mappings: client_filter.map(ClientId::from),
                    multivalued: if multivalued_explicit {
                        multivalued
                    } else {
                        true
                    },
                    add_to_access_token: add_access,
                    add_to_id_token: add_id,
                    add_to_userinfo: add_userinfo,
                });
            }
            ClientMapperSource::Groups => {
                group_mappers.push(GroupMapper {
                    name: custom_name.unwrap_or_else(|| claim_sym.clone()),
                    claim_name: claim_wire,
                    full_path,
                    add_to_access_token: add_access,
                    add_to_id_token: add_id,
                    add_to_userinfo: add_userinfo,
                });
            }
            ClientMapperSource::UserAttribute(attr_name) => {
                user_attribute_mappers.push(UserAttributeMapper {
                    name: custom_name.unwrap_or_else(|| format!("attr-{claim_sym}")),
                    user_attribute: attr_name.value.clone(),
                    claim_name: claim_wire,
                    claim_value_type,
                    multivalued,
                    aggregate_attributes,
                    add_to_access_token: add_access,
                    add_to_id_token: add_id,
                    add_to_userinfo: add_userinfo,
                });
            }
            ClientMapperSource::UserProperty(prop_name) => {
                user_property_mappers.push(UserPropertyMapper {
                    name: custom_name.unwrap_or_else(|| format!("prop-{claim_sym}")),
                    user_property: prop_name.value.clone(),
                    claim_name: claim_wire,
                    claim_value_type,
                    add_to_access_token: add_access,
                    add_to_id_token: add_id,
                    add_to_userinfo: add_userinfo,
                });
            }
            ClientMapperSource::Hardcoded(val) => {
                hardcoded_claim_mappers.push(HardcodedClaimMapper {
                    name: custom_name.unwrap_or_else(|| format!("hardcoded-{claim_sym}")),
                    claim_name: claim_wire,
                    claim_value: val.value.clone(),
                    claim_value_type,
                    add_to_access_token: add_access,
                    add_to_id_token: add_id,
                    add_to_userinfo: add_userinfo,
                });
            }
        }
    }
}
