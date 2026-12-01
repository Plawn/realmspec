use realmspec_hir::*;

use crate::writer::*;

pub(crate) fn emit_client_scope(
    w: &mut HclWriter,
    realm_name: &str,
    realm_id_ref: &str,
    scope: &ClientScope,
) {
    let s_addr = client_scope_addr(realm_name, &scope.name);
    let scope_uuid_ref = format!("keycloak_openid_client_scope.{s_addr}.id");

    w.line(&format!(
        "resource \"keycloak_openid_client_scope\" \"{s_addr}\" {{"
    ));
    w.indent();
    w.attr_raw("realm_id", realm_id_ref);
    w.attr_str("name", &scope.name);
    if let Some(desc) = &scope.description {
        w.attr_str("description", desc);
    }
    if let Some(text) = &scope.consent_screen_text {
        w.attr_str("consent_screen_text", text);
    }
    w.attr_bool("include_in_token_scope", scope.include_in_token_scope);
    if let Some(ord) = scope.gui_order {
        w.attr_int("gui_order", ord);
    }
    for snippet in &scope.hcl_blocks {
        w.blank();
        w.indented_snippet(snippet);
    }
    w.dedent();
    w.line("}");
    w.blank();

    emit_protocol_mappers(
        w,
        realm_id_ref,
        &s_addr,
        "client_scope_id",
        &scope_uuid_ref,
        &scope.audience_mappers,
        &scope.realm_role_mappers,
        &scope.client_role_mappers,
        &scope.group_mappers,
        &scope.user_attribute_mappers,
        &scope.user_property_mappers,
        &scope.hardcoded_claim_mappers,
    );
}

pub(crate) fn emit_client(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str, client: &Client) {
    let realm_name = &realm.name;
    let c_addr = client_addr(realm_name, &client.id);
    let client_uuid_ref = format!("keycloak_openid_client.{c_addr}.id");

    w.line(&format!(
        "resource \"keycloak_openid_client\" \"{c_addr}\" {{"
    ));
    w.indent();
    w.attr_raw("realm_id", realm_id_ref);
    w.attr_str("client_id", &client.id);
    if let Some(name) = &client.name {
        w.attr_str("name", name);
    }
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
        if let Some(secret) = &client.secret {
            w.attr_expr("client_secret", secret);
        }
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
    if let Some(pkce) = &client.pkce {
        w.attr_str("pkce_code_challenge_method", pkce);
    }
    if let Some(u) = &client.root_url {
        w.attr_str("root_url", u);
    }
    if let Some(u) = &client.base_url {
        w.attr_str("base_url", u);
    }
    if let Some(u) = &client.admin_url {
        w.attr_str("admin_url", u);
    }
    if !client.redirect_uris.is_empty() {
        w.attr_str_list("valid_redirect_uris", &client.redirect_uris);
    }
    if !client.web_origins.is_empty() {
        w.attr_str_list("web_origins", &client.web_origins);
    }
    if !client.post_logout_redirect_uris.is_empty() {
        w.attr_str_list(
            "valid_post_logout_redirect_uris",
            &client.post_logout_redirect_uris,
        );
    }

    if let Some(ov) = &client.browser_flow_override {
        let f_addr = flow_addr(realm_name, &ov.flow_alias);
        let browser_ref = format!("keycloak_authentication_flow.{f_addr}.id");
        w.blank();
        if let Some(cond) = &ov.condition {
            w.line("dynamic \"authentication_flow_binding_overrides\" {");
            w.indent();
            w.attr_raw("for_each", &format!("{} ? [1] : []", format_hcl_expr(cond)));
            w.line("content {");
            w.indent();
            w.attr_raw("browser_id", &browser_ref);
            w.dedent();
            w.line("}");
            w.dedent();
            w.line("}");
        } else {
            w.line("authentication_flow_binding_overrides {");
            w.indent();
            w.attr_raw("browser_id", &browser_ref);
            w.dedent();
            w.line("}");
        }
    }

    if let Some(authz) = &client.authorization {
        w.blank();
        w.line("authorization {");
        w.indent();
        w.attr_str("policy_enforcement_mode", &authz.policy_enforcement_mode);
        w.attr_str("decision_strategy", &authz.decision_strategy);
        w.dedent();
        w.line("}");
    }

    for snippet in &client.hcl_blocks {
        w.blank();
        w.indented_snippet(snippet);
    }

    w.dedent();
    w.line("}");
    w.blank();

    // Default scopes
    if let Some(scopes) = &client.default_scopes {
        w.line(&format!(
            "resource \"keycloak_openid_client_default_scopes\" \"{c_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("client_id", &client_uuid_ref);
        w.attr_str_list("default_scopes", scopes);
        let custom_deps: Vec<String> = scopes
            .iter()
            .filter(|s| realm.client_scopes.contains_key(*s))
            .map(|s| {
                format!(
                    "keycloak_openid_client_scope.{}",
                    client_scope_addr(realm_name, s)
                )
            })
            .collect();
        if !custom_deps.is_empty() {
            w.attr_raw_list("depends_on", &custom_deps);
        }
        w.dedent();
        w.line("}");
        w.blank();
    }

    // Optional scopes
    if let Some(scopes) = &client.optional_scopes {
        w.line(&format!(
            "resource \"keycloak_openid_client_optional_scopes\" \"{c_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("client_id", &client_uuid_ref);
        w.attr_str_list("optional_scopes", scopes);
        let custom_deps: Vec<String> = scopes
            .iter()
            .filter(|s| realm.client_scopes.contains_key(*s))
            .map(|s| {
                format!(
                    "keycloak_openid_client_scope.{}",
                    client_scope_addr(realm_name, s)
                )
            })
            .collect();
        if !custom_deps.is_empty() {
            w.attr_raw_list("depends_on", &custom_deps);
        }
        w.dedent();
        w.line("}");
        w.blank();
    }

    // Client roles
    for role in client.roles.values() {
        let r_addr = client_role_addr(realm_name, &client.id, &role.name);
        w.line(&format!("resource \"keycloak_role\" \"{r_addr}\" {{"));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("client_id", &client_uuid_ref);
        w.attr_str("name", &role.name);
        if let Some(desc) = &role.description {
            w.attr_str("description", desc);
        }
        if !role.composite_roles.is_empty() {
            let refs: Vec<String> = role.composite_roles.iter().map(role_ref_to_hcl).collect();
            w.attr_raw_list("composite_roles", &refs);
        }
        w.dedent();
        w.line("}");
        w.blank();
    }

    // Service account roles
    let sa_user_ref = format!("keycloak_openid_client.{c_addr}.service_account_user_id");
    for (idx, rref) in client.service_account_roles.iter().enumerate() {
        match rref {
            RoleRef::RealmRole {
                realm: r_realm,
                name,
            } => {
                let sa_addr = tf_ident(&[&c_addr, "sa_realm_role", name, &(idx + 1).to_string()]);
                let role_addr = realm_role_addr(r_realm, name);
                w.line(&format!(
                    "resource \"keycloak_openid_client_service_account_realm_role\" \"{sa_addr}\" {{"
                ));
                w.indent();
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw("service_account_user_id", &sa_user_ref);
                w.attr_raw("role", &format!("keycloak_role.{role_addr}.name"));
                w.dedent();
                w.line("}");
                w.blank();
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
                w.line(&format!(
                    "resource \"keycloak_openid_client_service_account_role\" \"{sa_addr}\" {{"
                ));
                w.indent();
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw("service_account_user_id", &sa_user_ref);
                w.attr_raw(
                    "client_id",
                    &format!("keycloak_openid_client.{target_c_addr}.id"),
                );
                w.attr_raw("role", &format!("keycloak_role.{target_r_addr}.name"));
                w.dedent();
                w.line("}");
                w.blank();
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
                w.line(&format!(
                    "resource \"keycloak_openid_client_service_account_role\" \"{sa_addr}\" {{"
                ));
                w.indent();
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw("service_account_user_id", &sa_user_ref);
                w.attr_raw(
                    "client_id",
                    &format!("data.keycloak_openid_client.{data_c_addr}.id"),
                );
                w.attr_raw("role", &format!("data.keycloak_role.{data_r_addr}.name"));
                w.dedent();
                w.line("}");
                w.blank();
            }
        }
    }

    // Scope mappings (keycloak_generic_role_mapper)
    for (idx, rref) in client.scope_mappings.iter().enumerate() {
        let sm_addr = tf_ident(&[&c_addr, "scope_map", &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_generic_role_mapper\" \"{sm_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("client_id", &client_uuid_ref);
        w.attr_raw("role_id", &role_ref_to_hcl(rref));
        w.dedent();
        w.line("}");
        w.blank();
    }

    // Protocol mappers
    emit_protocol_mappers(
        w,
        realm_id_ref,
        &c_addr,
        "client_id",
        &client_uuid_ref,
        &client.audience_mappers,
        &client.realm_role_mappers,
        &client.client_role_mappers,
        &client.group_mappers,
        &client.user_attribute_mappers,
        &client.user_property_mappers,
        &client.hardcoded_claim_mappers,
    );

    // Authorization Services / UMA
    if let Some(authz) = &client.authorization {
        emit_client_authorization(w, realm_id_ref, &c_addr, &client_uuid_ref, authz);
    }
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
        w.line(&format!(
            "resource \"keycloak_openid_client_authorization_scope\" \"{s_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("resource_server_id", client_uuid_ref);
        w.attr_str("name", scope);
        w.dedent();
        w.line("}");
        w.blank();
    }

    for res in &authz.resources {
        let r_addr = tf_ident(&[c_addr, "authz_res", &res.name]);
        w.line(&format!(
            "resource \"keycloak_openid_client_authorization_resource\" \"{r_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("resource_server_id", client_uuid_ref);
        w.attr_str("name", &res.name);
        if !res.uris.is_empty() {
            w.attr_str_list("uris", &res.uris);
        }
        if !res.scopes.is_empty() {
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
            w.attr_raw_list("scopes", &scope_refs);
        }
        w.dedent();
        w.line("}");
        w.blank();
    }

    for pol in &authz.role_policies {
        let p_addr = tf_ident(&[c_addr, "authz_pol", &pol.name]);
        w.line(&format!(
            "resource \"keycloak_openid_client_authorization_role_policy\" \"{p_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("resource_server_id", client_uuid_ref);
        w.attr_str("name", &pol.name);
        w.attr_str("decision_strategy", &pol.decision_strategy);
        w.attr_str("logic", &pol.logic);
        for rref in &pol.roles {
            w.line("role {");
            w.indent();
            w.attr_raw("id", &role_ref_to_hcl(rref));
            w.attr_bool("required", true);
            w.dedent();
            w.line("}");
        }
        w.dedent();
        w.line("}");
        w.blank();
    }

    for perm in &authz.permissions {
        let pm_addr = tf_ident(&[c_addr, "authz_perm", &perm.name]);
        w.line(&format!(
            "resource \"keycloak_openid_client_authorization_permission\" \"{pm_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw("resource_server_id", client_uuid_ref);
        w.attr_str("name", &perm.name);
        w.attr_str("decision_strategy", &perm.decision_strategy);
        if !perm.resources.is_empty() {
            let refs: Vec<String> = perm
                .resources
                .iter()
                .map(|r| {
                    format!(
                        "keycloak_openid_client_authorization_resource.{}.id",
                        tf_ident(&[c_addr, "authz_res", r])
                    )
                })
                .collect();
            w.attr_raw_list("resources", &refs);
        }
        if !perm.scopes.is_empty() {
            let refs: Vec<String> = perm
                .scopes
                .iter()
                .map(|s| {
                    format!(
                        "keycloak_openid_client_authorization_scope.{}.id",
                        tf_ident(&[c_addr, "authz_scope", s])
                    )
                })
                .collect();
            w.attr_raw_list("scopes", &refs);
        }
        if !perm.policies.is_empty() {
            let refs: Vec<String> = perm
                .policies
                .iter()
                .map(|p| {
                    format!(
                        "keycloak_openid_client_authorization_role_policy.{}.id",
                        tf_ident(&[c_addr, "authz_pol", p])
                    )
                })
                .collect();
            w.attr_raw_list("policies", &refs);
        }
        w.dedent();
        w.line("}");
        w.blank();
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_protocol_mappers(
    w: &mut HclWriter,
    realm_id_ref: &str,
    owner_addr: &str,
    owner_attr: &str,
    owner_id_ref: &str,
    audience_mappers: &[AudienceMapper],
    realm_role_mappers: &[RealmRoleMapper],
    client_role_mappers: &[ClientRoleMapper],
    group_mappers: &[GroupMapper],
    user_attribute_mappers: &[UserAttributeMapper],
    user_property_mappers: &[UserPropertyMapper],
    hardcoded_claim_mappers: &[HardcodedClaimMapper],
) {
    for (idx, aud) in audience_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[owner_addr, "aud", &aud.name, &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_openid_audience_protocol_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw(owner_attr, owner_id_ref);
        w.attr_str("name", &aud.name);
        if let Some(cid) = &aud.included_client_audience {
            w.attr_str("included_client_audience", cid);
        }
        if let Some(custom) = &aud.included_custom_audience {
            w.attr_str("included_custom_audience", custom);
        }
        w.attr_bool("add_to_access_token", aud.add_to_access_token);
        w.attr_bool("add_to_id_token", aud.add_to_id_token);
        w.dedent();
        w.line("}");
        w.blank();
    }

    for (idx, rm) in realm_role_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[owner_addr, "roles", &rm.claim_name, &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_openid_user_realm_role_protocol_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw(owner_attr, owner_id_ref);
        w.attr_str("name", &rm.name);
        w.attr_str("claim_name", &rm.claim_name);
        w.attr_str("claim_value_type", "String");
        w.attr_bool("multivalued", rm.multivalued);
        w.attr_bool("add_to_access_token", rm.add_to_access_token);
        w.attr_bool("add_to_id_token", rm.add_to_id_token);
        w.attr_bool("add_to_userinfo", rm.add_to_userinfo);
        w.dedent();
        w.line("}");
        w.blank();
    }

    for (idx, cm) in client_role_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[owner_addr, "croles", &cm.claim_name, &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_openid_user_client_role_protocol_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw(owner_attr, owner_id_ref);
        w.attr_str("name", &cm.name);
        w.attr_str("claim_name", &cm.claim_name);
        w.attr_str("claim_value_type", "String");
        if let Some(cid) = &cm.client_id_for_role_mappings {
            w.attr_str("client_id_for_role_mappings", cid);
        }
        w.attr_bool("multivalued", cm.multivalued);
        w.attr_bool("add_to_access_token", cm.add_to_access_token);
        w.attr_bool("add_to_id_token", cm.add_to_id_token);
        w.attr_bool("add_to_userinfo", cm.add_to_userinfo);
        w.dedent();
        w.line("}");
        w.blank();
    }

    for (idx, gm) in group_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[owner_addr, "groups", &gm.claim_name, &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_openid_group_membership_protocol_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw(owner_attr, owner_id_ref);
        w.attr_str("name", &gm.name);
        w.attr_str("claim_name", &gm.claim_name);
        w.attr_bool("full_path", gm.full_path);
        w.attr_bool("add_to_id_token", gm.add_to_id_token);
        w.attr_bool("add_to_access_token", gm.add_to_access_token);
        w.attr_bool("add_to_userinfo", gm.add_to_userinfo);
        w.dedent();
        w.line("}");
        w.blank();
    }

    for (idx, ua) in user_attribute_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[owner_addr, "uattr", &ua.claim_name, &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_openid_user_attribute_protocol_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw(owner_attr, owner_id_ref);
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
        w.dedent();
        w.line("}");
        w.blank();
    }

    for (idx, up) in user_property_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[owner_addr, "uprop", &up.claim_name, &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_openid_user_property_protocol_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw(owner_attr, owner_id_ref);
        w.attr_str("name", &up.name);
        w.attr_str("user_property", &up.user_property);
        w.attr_str("claim_name", &up.claim_name);
        w.attr_str("claim_value_type", &up.claim_value_type);
        w.attr_bool("add_to_id_token", up.add_to_id_token);
        w.attr_bool("add_to_access_token", up.add_to_access_token);
        w.attr_bool("add_to_userinfo", up.add_to_userinfo);
        w.dedent();
        w.line("}");
        w.blank();
    }

    for (idx, hc) in hardcoded_claim_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[owner_addr, "hc", &hc.claim_name, &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_openid_hardcoded_claim_protocol_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_raw(owner_attr, owner_id_ref);
        w.attr_str("name", &hc.name);
        w.attr_str("claim_name", &hc.claim_name);
        w.attr_str("claim_value", &hc.claim_value);
        w.attr_str("claim_value_type", &hc.claim_value_type);
        w.attr_bool("add_to_id_token", hc.add_to_id_token);
        w.attr_bool("add_to_access_token", hc.add_to_access_token);
        w.attr_bool("add_to_userinfo", hc.add_to_userinfo);
        w.dedent();
        w.line("}");
        w.blank();
    }
}

pub(crate) fn emit_saml_client(
    w: &mut HclWriter,
    realm_name: &str,
    realm_id_ref: &str,
    sc: &SamlClient,
) {
    let c_addr = tf_ident(&[realm_name, "saml_client", &sc.id]);
    w.line(&format!(
        "resource \"keycloak_saml_client\" \"{c_addr}\" {{"
    ));
    w.indent();
    w.attr_raw("realm_id", realm_id_ref);
    w.attr_str("client_id", &sc.id);
    if let Some(name) = &sc.name {
        w.attr_str("name", name);
    }
    w.attr_bool("enabled", sc.enabled);
    if let Some(u) = &sc.root_url {
        w.attr_str("root_url", u);
    }
    if !sc.valid_redirect_uris.is_empty() {
        w.attr_str_list("valid_redirect_uris", &sc.valid_redirect_uris);
    }
    if let Some(u) = &sc.assertion_consumer_post_url {
        w.attr_str("assertion_consumer_post_url", u);
    }
    if let Some(u) = &sc.master_saml_processing_url {
        w.attr_str("master_saml_processing_url", u);
    }
    w.attr_bool("sign_documents", sc.sign_documents);
    w.attr_bool("sign_assertions", sc.sign_assertions);
    w.attr_str("name_id_format", &sc.name_id_format);
    for snippet in &sc.hcl_blocks {
        w.blank();
        w.indented_snippet(snippet);
    }
    w.dedent();
    w.line("}");
    w.blank();
}
