use realmspec_hir::*;

use crate::writer::*;

struct ProtocolMapperSet<'a> {
    owner_addr: &'a str,
    owner_attr: &'a str,
    owner_id_ref: &'a str,
    audience: &'a [AudienceMapper],
    realm_roles: &'a [RealmRoleMapper],
    client_roles: &'a [ClientRoleMapper],
    groups: &'a [GroupMapper],
    user_attributes: &'a [UserAttributeMapper],
    user_properties: &'a [UserPropertyMapper],
    hardcoded_claims: &'a [HardcodedClaimMapper],
}

pub(crate) fn emit_client_scope(
    w: &mut HclWriter,
    realm: &Realm,
    realm_id_ref: &str,
    scope: &ClientScope,
) {
    let s_addr = client_scope_addr(&realm.name, &scope.name);
    let scope_uuid_ref = format!("keycloak_openid_client_scope.{s_addr}.id");

    w.resource("keycloak_openid_client_scope", &s_addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_str("name", &scope.name);
        w.opt_str("description", scope.description.as_deref());
        w.opt_str("consent_screen_text", scope.consent_screen_text.as_deref());
        w.attr_bool("include_in_token_scope", scope.include_in_token_scope);
        w.opt_int("gui_order", scope.gui_order);
        w.hcl_snippets(&scope.hcl_blocks);
    });

    emit_protocol_mappers(
        w,
        realm,
        realm_id_ref,
        &ProtocolMapperSet {
            owner_addr: &s_addr,
            owner_attr: "client_scope_id",
            owner_id_ref: &scope_uuid_ref,
            audience: &scope.audience_mappers,
            realm_roles: &scope.realm_role_mappers,
            client_roles: &scope.client_role_mappers,
            groups: &scope.group_mappers,
            user_attributes: &scope.user_attribute_mappers,
            user_properties: &scope.user_property_mappers,
            hardcoded_claims: &scope.hardcoded_claim_mappers,
        },
    );
}

pub(crate) fn emit_client(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str, client: &Client) {
    let realm_name = &realm.name;
    let c_addr = client_addr(realm_name, &client.id);
    let client_uuid_ref = format!("keycloak_openid_client.{c_addr}.id");

    w.resource("keycloak_openid_client", &c_addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_str("client_id", &client.id);
        w.opt_str("name", client.name.as_deref());
        w.opt_str("description", client.description.as_deref());
        w.attr_bool("enabled", client.enabled);
        w.blank();
        w.attr_str(
            "access_type",
            if client.public {
                "PUBLIC"
            } else {
                "CONFIDENTIAL"
            },
        );
        if !client.public {
            w.opt_expr("client_secret", client.secret.as_ref());
        }
        w.blank();
        w.attr_bool("standard_flow_enabled", client.standard_flow);
        w.attr_bool("implicit_flow_enabled", client.implicit_flow);
        w.attr_bool("direct_access_grants_enabled", client.direct_access_grants);
        if client.service_accounts {
            w.attr_bool("service_accounts_enabled", true);
        }
        if !client.full_scope_allowed {
            w.attr_bool("full_scope_allowed", false);
        }
        if client.frontchannel_logout {
            w.attr_bool("frontchannel_logout_enabled", true);
        }
        w.attr_bool(
            "backchannel_logout_session_required",
            client.backchannel_logout_session,
        );
        w.opt_str("pkce_code_challenge_method", client.pkce.as_deref());
        w.opt_str("root_url", client.root_url.as_deref());
        w.opt_str("base_url", client.base_url.as_deref());
        w.opt_str("admin_url", client.admin_url.as_deref());
        if client.is_broker {
            w.non_empty_template_str_list("valid_redirect_uris", &client.redirect_uris);
        } else {
            w.non_empty_str_list("valid_redirect_uris", &client.redirect_uris);
        }
        w.non_empty_str_list("web_origins", &client.web_origins);
        w.non_empty_str_list(
            "valid_post_logout_redirect_uris",
            &client.post_logout_redirect_uris,
        );

        if let Some(ov) = &client.browser_flow_override {
            let f_addr = flow_addr(realm_name, &ov.flow_alias);
            let browser_ref = format!("keycloak_authentication_flow.{f_addr}.id");
            w.blank();
            if let Some(cond) = &ov.condition {
                w.block("dynamic \"authentication_flow_binding_overrides\"", |w| {
                    w.attr_raw("for_each", &format!("{} ? [1] : []", format_hcl_expr(cond)));
                    w.block("content", |w| w.attr_raw("browser_id", &browser_ref));
                });
            } else {
                w.block("authentication_flow_binding_overrides", |w| {
                    w.attr_raw("browser_id", &browser_ref);
                });
            }
        }

        w.opt_block(
            "authorization",
            client.authorization.as_ref(),
            |w, authz| {
                w.attr_str("policy_enforcement_mode", &authz.policy_enforcement_mode);
                w.attr_str("decision_strategy", &authz.decision_strategy);
            },
        );

        w.hcl_snippets(&client.hcl_blocks);
    });

    // Keycloak attaches `offline_access`, `address`, `phone`, `microprofile-jwt`, and
    // `organization` as optional scopes on every newly created client. If a client promotes
    // any of those into `default_scopes` without also managing `optional_scopes`, Keycloak
    // rejects `keycloak_openid_client_default_scopes` at apply time. Emit an explicit empty
    // `optional_scopes` resource and order `default_scopes` after `optional_scopes`.
    const KEYCLOAK_DEFAULT_OPTIONAL_SCOPES: &[&str] = &[
        "address",
        "phone",
        "offline_access",
        "microprofile-jwt",
        "organization",
    ];
    let auto_clear_optional = client.optional_scopes.is_none()
        && client.default_scopes.as_ref().is_some_and(|defs| {
            defs.iter()
                .any(|s| KEYCLOAK_DEFAULT_OPTIONAL_SCOPES.contains(&s.as_str()))
        });
    let has_optional_resource = client.optional_scopes.is_some() || auto_clear_optional;

    if let Some(scopes) = &client.default_scopes {
        let extra_dep = has_optional_resource
            .then(|| format!("keycloak_openid_client_optional_scopes.{c_addr}"));
        emit_client_scope_attachment(
            w,
            realm,
            realm_id_ref,
            &c_addr,
            &client_uuid_ref,
            "keycloak_openid_client_default_scopes",
            "default_scopes",
            scopes,
            extra_dep.as_deref(),
        );
    }
    if let Some(scopes) = &client.optional_scopes {
        emit_client_scope_attachment(
            w,
            realm,
            realm_id_ref,
            &c_addr,
            &client_uuid_ref,
            "keycloak_openid_client_optional_scopes",
            "optional_scopes",
            scopes,
            None,
        );
    } else if auto_clear_optional {
        emit_client_scope_attachment(
            w,
            realm,
            realm_id_ref,
            &c_addr,
            &client_uuid_ref,
            "keycloak_openid_client_optional_scopes",
            "optional_scopes",
            &[],
            None,
        );
    }

    for role in client.roles.values() {
        let r_addr = client_role_addr(realm_name, &client.id, &role.name);
        w.resource("keycloak_role", &r_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw("client_id", &client_uuid_ref);
            w.attr_str("name", &role.name);
            w.opt_str("description", role.description.as_deref());
            let refs: Vec<String> = role.composite_roles.iter().map(role_ref_to_hcl).collect();
            w.non_empty_raw_list("composite_roles", &refs);
        });
    }

    let sa_user_ref = format!("keycloak_openid_client.{c_addr}.service_account_user_id");
    for (idx, rref) in client.service_account_roles.iter().enumerate() {
        match rref {
            RoleRef::RealmRole {
                realm: r_realm,
                name,
            } => {
                let sa_addr = tf_ident(&[&c_addr, "sa_realm_role", name, &(idx + 1).to_string()]);
                let role_addr = realm_role_addr(r_realm, name);
                w.resource(
                    "keycloak_openid_client_service_account_realm_role",
                    &sa_addr,
                    |w| {
                        w.attr_raw("realm_id", realm_id_ref);
                        w.attr_raw("service_account_user_id", &sa_user_ref);
                        w.attr_raw("role", &format!("keycloak_role.{role_addr}.name"));
                    },
                );
            }
            RoleRef::ClientRole {
                realm: r_realm,
                client_id: target_cid,
                name,
            } => {
                let sa_addr =
                    tf_ident(&[&c_addr, "sa_role", target_cid, name, &(idx + 1).to_string()]);
                let target_c_addr = client_addr(r_realm, target_cid);
                let target_r_addr = client_role_addr(r_realm, target_cid, name);
                w.resource(
                    "keycloak_openid_client_service_account_role",
                    &sa_addr,
                    |w| {
                        w.attr_raw("realm_id", realm_id_ref);
                        w.attr_raw("service_account_user_id", &sa_user_ref);
                        w.attr_raw(
                            "client_id",
                            &format!("keycloak_openid_client.{target_c_addr}.id"),
                        );
                        w.attr_raw("role", &format!("keycloak_role.{target_r_addr}.name"));
                    },
                );
            }
            RoleRef::BuiltinClientRole {
                realm: r_realm,
                client_id: target_cid,
                name,
            } => {
                let sa_addr = tf_ident(&[
                    &c_addr,
                    "sa_builtin",
                    target_cid,
                    name,
                    &(idx + 1).to_string(),
                ]);
                let data_c_addr = tf_ident(&[r_realm, "builtin", target_cid]);
                let data_r_addr = tf_ident(&[r_realm, "builtin", target_cid, name]);
                w.resource(
                    "keycloak_openid_client_service_account_role",
                    &sa_addr,
                    |w| {
                        w.attr_raw("realm_id", realm_id_ref);
                        w.attr_raw("service_account_user_id", &sa_user_ref);
                        w.attr_raw(
                            "client_id",
                            &format!("data.keycloak_openid_client.{data_c_addr}.id"),
                        );
                        w.attr_raw("role", &format!("data.keycloak_role.{data_r_addr}.name"));
                    },
                );
            }
        }
    }

    for (idx, rref) in client.scope_mappings.iter().enumerate() {
        let sm_addr = tf_ident(&[&c_addr, "scope_map", &(idx + 1).to_string()]);
        w.resource("keycloak_generic_role_mapper", &sm_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw("client_id", &client_uuid_ref);
            w.attr_raw("role_id", &role_ref_to_hcl(rref));
        });
    }

    emit_protocol_mappers(
        w,
        realm,
        realm_id_ref,
        &ProtocolMapperSet {
            owner_addr: &c_addr,
            owner_attr: "client_id",
            owner_id_ref: &client_uuid_ref,
            audience: &client.audience_mappers,
            realm_roles: &client.realm_role_mappers,
            client_roles: &client.client_role_mappers,
            groups: &client.group_mappers,
            user_attributes: &client.user_attribute_mappers,
            user_properties: &client.user_property_mappers,
            hardcoded_claims: &client.hardcoded_claim_mappers,
        },
    );

    if let Some(authz) = &client.authorization {
        emit_client_authorization(w, realm_id_ref, &c_addr, &client_uuid_ref, authz);
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_client_scope_attachment(
    w: &mut HclWriter,
    realm: &Realm,
    realm_id_ref: &str,
    c_addr: &str,
    client_uuid_ref: &str,
    tf_type: &str,
    attr_name: &str,
    scopes: &[ScopeName],
    extra_dep: Option<&str>,
) {
    w.resource(tf_type, c_addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("client_id", client_uuid_ref);
        w.attr_str_list(attr_name, scopes);
        let mut custom_deps: Vec<String> = scopes
            .iter()
            .filter(|s| realm.client_scopes.contains_key(*s))
            .map(|s| {
                format!(
                    "keycloak_openid_client_scope.{}",
                    client_scope_addr(&realm.name, s)
                )
            })
            .collect();
        if let Some(dep) = extra_dep {
            custom_deps.push(dep.to_string());
        }
        w.non_empty_raw_list("depends_on", &custom_deps);
    });
}

fn emit_client_authorization(
    w: &mut HclWriter,
    realm_id_ref: &str,
    c_addr: &str,
    client_uuid_ref: &str,
    authz: &ClientAuthorization,
) {
    for scope in &authz.scopes {
        let s_addr = tf_ident(&[c_addr, "authz_scope", scope]);
        w.resource("keycloak_openid_client_authorization_scope", &s_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw("resource_server_id", client_uuid_ref);
            w.attr_str("name", scope);
        });
    }

    for res in &authz.resources {
        let r_addr = tf_ident(&[c_addr, "authz_res", &res.name]);
        w.resource(
            "keycloak_openid_client_authorization_resource",
            &r_addr,
            |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw("resource_server_id", client_uuid_ref);
                w.attr_str("name", &res.name);
                w.non_empty_str_list("uris", &res.uris);
                let scope_refs: Vec<String> = res
                    .scopes
                    .iter()
                    .map(|s| {
                        format!(
                            "keycloak_openid_client_authorization_scope.{}.name",
                            tf_ident(&[c_addr, "authz_scope", s])
                        )
                    })
                    .collect();
                w.non_empty_raw_list("scopes", &scope_refs);
            },
        );
    }

    for pol in &authz.role_policies {
        let p_addr = tf_ident(&[c_addr, "authz_pol", &pol.name]);
        w.resource("keycloak_openid_client_role_policy", &p_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw("resource_server_id", client_uuid_ref);
            w.attr_str("name", &pol.name);
            w.opt_str("description", pol.description.as_deref());
            w.attr_str("type", "role");
            w.attr_str("decision_strategy", &pol.decision_strategy);
            w.attr_str("logic", &pol.logic);
            for rref in &pol.roles {
                w.block("role", |w| {
                    w.attr_raw("id", &role_ref_to_hcl(rref));
                    w.attr_bool("required", true);
                });
            }
        });
    }

    for perm in &authz.permissions {
        let pm_addr = tf_ident(&[c_addr, "authz_perm", &perm.name]);
        w.resource(
            "keycloak_openid_client_authorization_permission",
            &pm_addr,
            |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw("resource_server_id", client_uuid_ref);
                w.attr_str("name", &perm.name);
                w.opt_str("description", perm.description.as_deref());
                w.attr_str("decision_strategy", &perm.decision_strategy);
                let res_refs: Vec<String> = perm
                    .resources
                    .iter()
                    .map(|r| {
                        format!(
                            "keycloak_openid_client_authorization_resource.{}.id",
                            tf_ident(&[c_addr, "authz_res", r])
                        )
                    })
                    .collect();
                w.non_empty_raw_list("resources", &res_refs);
                let scope_refs: Vec<String> = perm
                    .scopes
                    .iter()
                    .map(|s| {
                        format!(
                            "keycloak_openid_client_authorization_scope.{}.id",
                            tf_ident(&[c_addr, "authz_scope", s])
                        )
                    })
                    .collect();
                w.non_empty_raw_list("scopes", &scope_refs);
                let pol_refs: Vec<String> = perm
                    .policies
                    .iter()
                    .map(|p| {
                        format!(
                            "keycloak_openid_client_role_policy.{}.id",
                            tf_ident(&[c_addr, "authz_pol", p])
                        )
                    })
                    .collect();
                w.non_empty_raw_list("policies", &pol_refs);
            },
        );
    }
}

fn emit_protocol_mappers(
    w: &mut HclWriter,
    realm: &Realm,
    realm_id_ref: &str,
    m: &ProtocolMapperSet<'_>,
) {
    for (idx, aud) in m.audience.iter().enumerate() {
        let m_addr = tf_ident(&[m.owner_addr, "aud", &aud.name, &(idx + 1).to_string()]);
        w.resource("keycloak_openid_audience_protocol_mapper", &m_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw(m.owner_attr, m.owner_id_ref);
            w.attr_str("name", &aud.name);
            if let Some(target_cid) = &aud.included_client_audience {
                if realm.clients.contains_key(target_cid) {
                    let target_addr = client_addr(&realm.name, target_cid);
                    w.attr_raw(
                        "included_client_audience",
                        &format!("keycloak_openid_client.{target_addr}.client_id"),
                    );
                } else {
                    w.attr_str("included_client_audience", target_cid);
                }
            }
            w.opt_str(
                "included_custom_audience",
                aud.included_custom_audience.as_deref(),
            );
            w.attr_bool("add_to_access_token", aud.add_to_access_token);
            w.attr_bool("add_to_id_token", aud.add_to_id_token);
        });
    }

    for (idx, rm) in m.realm_roles.iter().enumerate() {
        let m_addr = tf_ident(&[
            m.owner_addr,
            "roles",
            &rm.claim_name,
            &(idx + 1).to_string(),
        ]);
        w.resource(
            "keycloak_openid_user_realm_role_protocol_mapper",
            &m_addr,
            |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw(m.owner_attr, m.owner_id_ref);
                w.attr_str("name", &rm.name);
                w.attr_str("claim_name", &rm.claim_name);
                w.attr_str("claim_value_type", "String");
                w.attr_bool("multivalued", rm.multivalued);
                w.attr_bool("add_to_access_token", rm.add_to_access_token);
                w.attr_bool("add_to_id_token", rm.add_to_id_token);
                w.attr_bool("add_to_userinfo", rm.add_to_userinfo);
            },
        );
    }

    for (idx, cm) in m.client_roles.iter().enumerate() {
        let m_addr = tf_ident(&[
            m.owner_addr,
            "croles",
            &cm.claim_name,
            &(idx + 1).to_string(),
        ]);
        w.resource(
            "keycloak_openid_user_client_role_protocol_mapper",
            &m_addr,
            |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw(m.owner_attr, m.owner_id_ref);
                w.attr_str("name", &cm.name);
                w.attr_str("claim_name", &cm.claim_name);
                w.attr_str("claim_value_type", "String");
                if let Some(target_cid) = &cm.client_id_for_role_mappings {
                    if realm.clients.contains_key(target_cid) {
                        let target_addr = client_addr(&realm.name, target_cid);
                        w.attr_raw(
                            "client_id_for_role_mappings",
                            &format!("keycloak_openid_client.{target_addr}.client_id"),
                        );
                    } else {
                        w.attr_str("client_id_for_role_mappings", target_cid);
                    }
                }
                w.attr_bool("multivalued", cm.multivalued);
                w.attr_bool("add_to_access_token", cm.add_to_access_token);
                w.attr_bool("add_to_id_token", cm.add_to_id_token);
                w.attr_bool("add_to_userinfo", cm.add_to_userinfo);
            },
        );
    }

    for (idx, gm) in m.groups.iter().enumerate() {
        let m_addr = tf_ident(&[
            m.owner_addr,
            "groups",
            &gm.claim_name,
            &(idx + 1).to_string(),
        ]);
        w.resource(
            "keycloak_openid_group_membership_protocol_mapper",
            &m_addr,
            |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw(m.owner_attr, m.owner_id_ref);
                w.attr_str("name", &gm.name);
                w.attr_str("claim_name", &gm.claim_name);
                w.attr_bool("full_path", gm.full_path);
                w.attr_bool("add_to_id_token", gm.add_to_id_token);
                w.attr_bool("add_to_access_token", gm.add_to_access_token);
                w.attr_bool("add_to_userinfo", gm.add_to_userinfo);
            },
        );
    }

    for (idx, ua) in m.user_attributes.iter().enumerate() {
        let m_addr = tf_ident(&[
            m.owner_addr,
            "uattr",
            &ua.claim_name,
            &(idx + 1).to_string(),
        ]);
        w.resource(
            "keycloak_openid_user_attribute_protocol_mapper",
            &m_addr,
            |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw(m.owner_attr, m.owner_id_ref);
                w.attr_str("name", &ua.name);
                w.attr_str("user_attribute", &ua.user_attribute);
                w.attr_str("claim_name", &ua.claim_name);
                w.attr_str("claim_value_type", &ua.claim_value_type);
                w.attr_bool("multivalued", ua.multivalued);
                if ua.aggregate_attributes {
                    w.attr_bool("aggregate_attributes", true);
                }
                w.attr_bool("add_to_id_token", ua.add_to_id_token);
                w.attr_bool("add_to_access_token", ua.add_to_access_token);
                w.attr_bool("add_to_userinfo", ua.add_to_userinfo);
            },
        );
    }

    for (idx, up) in m.user_properties.iter().enumerate() {
        let m_addr = tf_ident(&[
            m.owner_addr,
            "uprop",
            &up.claim_name,
            &(idx + 1).to_string(),
        ]);
        w.resource(
            "keycloak_openid_user_property_protocol_mapper",
            &m_addr,
            |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw(m.owner_attr, m.owner_id_ref);
                w.attr_str("name", &up.name);
                w.attr_str("user_property", &up.user_property);
                w.attr_str("claim_name", &up.claim_name);
                w.attr_str("claim_value_type", &up.claim_value_type);
                w.attr_bool("add_to_id_token", up.add_to_id_token);
                w.attr_bool("add_to_access_token", up.add_to_access_token);
                w.attr_bool("add_to_userinfo", up.add_to_userinfo);
            },
        );
    }

    for (idx, hc) in m.hardcoded_claims.iter().enumerate() {
        let m_addr = tf_ident(&[m.owner_addr, "hc", &hc.claim_name, &(idx + 1).to_string()]);
        w.resource(
            "keycloak_openid_hardcoded_claim_protocol_mapper",
            &m_addr,
            |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw(m.owner_attr, m.owner_id_ref);
                w.attr_str("name", &hc.name);
                w.attr_str("claim_name", &hc.claim_name);
                w.attr_str("claim_value", &hc.claim_value);
                w.attr_str("claim_value_type", &hc.claim_value_type);
                w.attr_bool("add_to_id_token", hc.add_to_id_token);
                w.attr_bool("add_to_access_token", hc.add_to_access_token);
                w.attr_bool("add_to_userinfo", hc.add_to_userinfo);
            },
        );
    }
}

pub(crate) fn emit_saml_client(
    w: &mut HclWriter,
    realm_name: &str,
    realm_id_ref: &str,
    sc: &SamlClient,
) {
    let c_addr = tf_ident(&[realm_name, "saml_client", &sc.id]);
    w.resource("keycloak_saml_client", &c_addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_str("client_id", &sc.id);
        w.opt_str("name", sc.name.as_deref());
        w.opt_str("description", sc.description.as_deref());
        w.attr_bool("enabled", sc.enabled);
        w.opt_str("root_url", sc.root_url.as_deref());
        w.non_empty_str_list("valid_redirect_uris", &sc.valid_redirect_uris);
        w.opt_str(
            "assertion_consumer_post_url",
            sc.assertion_consumer_post_url.as_deref(),
        );
        w.opt_str(
            "master_saml_processing_url",
            sc.master_saml_processing_url.as_deref(),
        );
        w.attr_bool("sign_documents", sc.sign_documents);
        w.attr_bool("sign_assertions", sc.sign_assertions);
        w.attr_str("name_id_format", &sc.name_id_format);
        w.hcl_snippets(&sc.hcl_blocks);
    });
}
