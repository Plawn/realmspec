use realmspec_source::Diagnostic;
use realmspec_syntax::ast::*;

use crate::attrs::{AuthzAttr, AuthzPermAttr, AuthzPolicyAttr, AuthzResourceAttr, SamlClientAttr};
use crate::ids::*;
use crate::lower::LowerCtx;
use crate::model::*;

impl LowerCtx {
    pub(super) fn lower_saml_client(&mut self, realm_name: &str, decl: &ClientDecl) {
        let id = decl.id.value.clone();
        let mut sc = SamlClient {
            id: ClientId::from(id.clone()),
            name: None,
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
        let mut policy_enforcement_mode = "ENFORCING".to_string();
        let mut decision_strategy = "UNANIMOUS".to_string();
        let mut scopes = Vec::new();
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
                Some(AuthzAttr::Scopes) => self.set_str_list(&mut scopes, &attr.value),
                None => self.warn_unknown_attr(&attr.path, "authorization", AuthzAttr::SPECS),
            }
        }
        let mut resources = Vec::new();
        for r in &decl.resources {
            let mut uris = Vec::new();
            let mut rscopes = Vec::new();
            for attr in &r.attrs {
                match AuthzResourceAttr::from_path(&attr.path) {
                    Some(AuthzResourceAttr::Uris) => self.set_str_list(&mut uris, &attr.value),
                    Some(AuthzResourceAttr::Scopes) => self.set_str_list(&mut rscopes, &attr.value),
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
        for (pol_idx, p) in decl.role_policies.iter().enumerate() {
            let mut ds = "UNANIMOUS".to_string();
            let mut logic = "POSITIVE".to_string();
            for attr in &p.attrs {
                match AuthzPolicyAttr::from_path(&attr.path) {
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
                decision_strategy: ds,
                logic,
                roles: Vec::new(),
            });
        }
        let mut permissions = Vec::new();
        for p in &decl.permissions {
            let mut ds = "UNANIMOUS".to_string();
            let mut pres = Vec::new();
            let mut pscopes = Vec::new();
            let mut policies = Vec::new();
            for attr in &p.attrs {
                match AuthzPermAttr::from_path(&attr.path) {
                    Some(AuthzPermAttr::DecisionStrategy) => self.set_enum(
                        &mut ds,
                        &attr.value,
                        "decision_strategy",
                        &["UNANIMOUS", "AFFIRMATIVE"],
                    ),
                    Some(AuthzPermAttr::Resources) => self.set_str_list(&mut pres, &attr.value),
                    Some(AuthzPermAttr::Scopes) => self.set_str_list(&mut pscopes, &attr.value),
                    Some(AuthzPermAttr::Policies) => self.set_str_list(&mut policies, &attr.value),
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("permission `{}`", p.name.value),
                        AuthzPermAttr::SPECS,
                    ),
                }
            }
            permissions.push(AuthzPermission {
                name: p.name.value.clone(),
                decision_strategy: ds,
                resources: pres,
                scopes: pscopes,
                policies,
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
                MapperOption::Flag(f) => match f.value.as_str() {
                    "id" => add_id = true,
                    "access" => add_access = true,
                    "userinfo" => add_userinfo = true,
                    other => {
                        self.diags.push(Diagnostic::warning(
                            "W102",
                            format!("unknown mapper flag `{other}`"),
                            f.span,
                        ));
                    }
                },
                MapperOption::Named { key, value } => match key.value.as_str() {
                    "full_path" => {
                        if let Some(b) = self.expect_bool_val(value) {
                            full_path = b;
                        }
                    }
                    "multivalued" => {
                        if let Some(b) = self.expect_bool_val(value) {
                            multivalued = b;
                            multivalued_explicit = true;
                        }
                    }
                    "aggregate_attributes" => {
                        if let Some(b) = self.expect_bool_val(value) {
                            aggregate_attributes = b;
                        }
                    }
                    "type" => {
                        if let Some(s) = self.expect_enum_val(
                            value,
                            "type",
                            &["String", "long", "int", "boolean", "JSON"],
                        ) {
                            claim_value_type = s;
                        }
                    }
                    "client" => match &value.value {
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
                    "name" => custom_name = self.expect_string_val(value),
                    other => {
                        self.diags.push(Diagnostic::warning(
                            "W102",
                            format!("unknown mapper option `{other}`"),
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
