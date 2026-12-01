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
                    Some(SamlClientAttr::Enabled) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            sc.enabled = b;
                        }
                    }
                    Some(SamlClientAttr::RootUrl) => {
                        sc.root_url = self.expect_string_val(&attr.value)
                    }
                    Some(SamlClientAttr::Redirect) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            sc.valid_redirect_uris = l;
                        }
                    }
                    Some(SamlClientAttr::AcsUrl) => {
                        sc.assertion_consumer_post_url = self.expect_string_val(&attr.value)
                    }
                    Some(SamlClientAttr::MasterSamlProcessingUrl) => {
                        sc.master_saml_processing_url = self.expect_string_val(&attr.value)
                    }
                    Some(SamlClientAttr::SignDocuments) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            sc.sign_documents = b;
                        }
                    }
                    Some(SamlClientAttr::SignAssertions) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            sc.sign_assertions = b;
                        }
                    }
                    Some(SamlClientAttr::NameIdFormat) => {
                        if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                            sc.name_id_format = s;
                        }
                    }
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
                Some(AuthzAttr::PolicyEnforcementMode) => {
                    if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                        policy_enforcement_mode = s;
                    }
                }
                Some(AuthzAttr::DecisionStrategy) => {
                    if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                        decision_strategy = s;
                    }
                }
                Some(AuthzAttr::Scopes) => {
                    if let Some(l) = self.expect_string_list(&attr.value) {
                        scopes = l;
                    }
                }
                None => self.warn_unknown_attr(&attr.path, "authorization", AuthzAttr::SPECS),
            }
        }
        let mut resources = Vec::new();
        for r in &decl.resources {
            let mut uris = Vec::new();
            let mut rscopes = Vec::new();
            for attr in &r.attrs {
                match AuthzResourceAttr::from_path(&attr.path) {
                    Some(AuthzResourceAttr::Uris) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            uris = l;
                        }
                    }
                    Some(AuthzResourceAttr::Scopes) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            rscopes = l;
                        }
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
        for (pol_idx, p) in decl.role_policies.iter().enumerate() {
            let mut ds = "UNANIMOUS".to_string();
            let mut logic = "POSITIVE".to_string();
            for attr in &p.attrs {
                match AuthzPolicyAttr::from_path(&attr.path) {
                    Some(AuthzPolicyAttr::DecisionStrategy) => {
                        if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                            ds = s;
                        }
                    }
                    Some(AuthzPolicyAttr::Logic) => {
                        if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                            logic = s;
                        }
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
                    Some(AuthzPermAttr::DecisionStrategy) => {
                        if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                            ds = s;
                        }
                    }
                    Some(AuthzPermAttr::Resources) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            pres = l;
                        }
                    }
                    Some(AuthzPermAttr::Scopes) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            pscopes = l;
                        }
                    }
                    Some(AuthzPermAttr::Policies) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            policies = l;
                        }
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
                    "type" | "claim_value_type" => {
                        if let Some(s) = self.expect_ident_or_string_val(value) {
                            claim_value_type = s;
                        }
                    }
                    "client" => client_filter = self.expect_ident_or_string_val(value),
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

        match &m.source.value {
            ClientMapperSource::RealmRoles => {
                realm_role_mappers.push(RealmRoleMapper {
                    name: custom_name
                        .unwrap_or_else(|| format!("realm-roles-to-{}-claim", m.claim.value)),
                    claim_name: m.claim.value.clone(),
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
                        .unwrap_or_else(|| format!("client-roles-to-{}-claim", m.claim.value)),
                    claim_name: m.claim.value.clone(),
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
                    name: custom_name.unwrap_or_else(|| m.claim.value.clone()),
                    claim_name: m.claim.value.clone(),
                    full_path,
                    add_to_access_token: add_access,
                    add_to_id_token: add_id,
                    add_to_userinfo: add_userinfo,
                });
            }
            ClientMapperSource::UserAttribute(attr_name) => {
                user_attribute_mappers.push(UserAttributeMapper {
                    name: custom_name.unwrap_or_else(|| format!("attr-{}", m.claim.value)),
                    user_attribute: attr_name.value.clone(),
                    claim_name: m.claim.value.clone(),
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
                    name: custom_name.unwrap_or_else(|| format!("prop-{}", m.claim.value)),
                    user_property: prop_name.value.clone(),
                    claim_name: m.claim.value.clone(),
                    claim_value_type,
                    add_to_access_token: add_access,
                    add_to_id_token: add_id,
                    add_to_userinfo: add_userinfo,
                });
            }
            ClientMapperSource::Hardcoded(val) => {
                hardcoded_claim_mappers.push(HardcodedClaimMapper {
                    name: custom_name.unwrap_or_else(|| format!("hardcoded-{}", m.claim.value)),
                    claim_name: m.claim.value.clone(),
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
