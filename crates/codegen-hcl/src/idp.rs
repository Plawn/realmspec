use realmspec_hir::*;

use crate::writer::*;

pub(crate) fn emit_idp(w: &mut HclWriter, realm_name: &str, realm_id_ref: &str, idp: &Idp) {
    let i_addr = tf_ident(&[realm_name, "idp", &idp.alias]);
    let tf_resource_type = match &idp.origin {
        HirIdpOrigin::Social {
            kind: SocialIdpKind::GitHub,
            ..
        } => "keycloak_oidc_github_identity_provider",
        HirIdpOrigin::Social {
            kind: SocialIdpKind::Google,
            ..
        } => "keycloak_oidc_google_identity_provider",
        _ => "keycloak_oidc_identity_provider",
    };

    w.line(&format!("resource \"{tf_resource_type}\" \"{i_addr}\" {{"));
    w.indent();
    if let Some(cond) = &idp.when {
        w.attr_raw("count", &format!("{} ? 1 : 0", format_hcl_expr(cond)));
        w.blank();
    }
    w.attr_raw("realm", realm_id_ref);
    if tf_resource_type == "keycloak_oidc_identity_provider" {
        w.attr_str("alias", &idp.alias);
        if let Some(dn) = &idp.display_name {
            w.attr_str("display_name", dn);
        }
        w.attr_str("provider_id", &idp.provider_id);
    }
    w.attr_bool("enabled", idp.enabled);
    w.blank();

    match &idp.origin {
        HirIdpOrigin::SameInstanceRealm {
            source_realm,
            broker_client_id,
            base_url,
        } => {
            let issuer = format!("{base_url}/realms/{source_realm}");
            let broker_addr = client_addr(source_realm, broker_client_id);
            w.attr_str("issuer", &issuer);
            w.attr_str(
                "authorization_url",
                &format!("{issuer}/protocol/openid-connect/auth"),
            );
            w.attr_str(
                "token_url",
                &format!("{issuer}/protocol/openid-connect/token"),
            );
            w.attr_str(
                "user_info_url",
                &format!("{issuer}/protocol/openid-connect/userinfo"),
            );
            w.attr_str(
                "jwks_url",
                &format!("{issuer}/protocol/openid-connect/certs"),
            );
            w.attr_str(
                "logout_url",
                &format!("{issuer}/protocol/openid-connect/logout"),
            );
            w.attr_raw(
                "client_id",
                &format!("keycloak_openid_client.{broker_addr}.client_id"),
            );
            w.attr_raw(
                "client_secret",
                &format!("keycloak_openid_client.{broker_addr}.client_secret"),
            );
        }
        HirIdpOrigin::ExternalIssuer {
            issuer,
            client_id,
            client_secret,
        } => {
            w.attr_str("issuer", issuer);
            w.attr_str(
                "authorization_url",
                &format!("{issuer}/protocol/openid-connect/auth"),
            );
            w.attr_str(
                "token_url",
                &format!("{issuer}/protocol/openid-connect/token"),
            );
            w.attr_str(
                "user_info_url",
                &format!("{issuer}/protocol/openid-connect/userinfo"),
            );
            w.attr_str(
                "jwks_url",
                &format!("{issuer}/protocol/openid-connect/certs"),
            );
            w.attr_str(
                "logout_url",
                &format!("{issuer}/protocol/openid-connect/logout"),
            );
            w.attr_expr("client_id", client_id);
            w.attr_expr("client_secret", client_secret);
        }
        HirIdpOrigin::Social {
            kind,
            client_id,
            client_secret,
        } => {
            match kind {
                SocialIdpKind::GitLab => {
                    w.attr_str("authorization_url", "https://gitlab.com/oauth/authorize");
                    w.attr_str("token_url", "https://gitlab.com/oauth/token");
                }
                SocialIdpKind::Microsoft => {
                    w.attr_str(
                        "authorization_url",
                        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                    );
                    w.attr_str(
                        "token_url",
                        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                    );
                }
                SocialIdpKind::GitHub | SocialIdpKind::Google => {}
            }
            w.attr_expr("client_id", client_id);
            w.attr_expr("client_secret", client_secret);
        }
    }

    w.attr_str("default_scopes", &idp.default_scopes);
    w.blank();
    if tf_resource_type == "keycloak_oidc_identity_provider" {
        w.attr_bool("validate_signature", idp.validate_signature);
        w.attr_bool("backchannel_supported", idp.backchannel_supported);
    }
    w.attr_bool("trust_email", idp.trust_email);
    w.attr_bool("store_token", idp.store_token);
    w.attr_str("sync_mode", &idp.sync_mode);
    if let Some(fbl) = &idp.first_broker_login_flow {
        w.attr_str("first_broker_login_flow_alias", fbl);
    }

    let mut extra = idp.extra_config.clone();
    if tf_resource_type == "keycloak_oidc_identity_provider" && idp.pkce_enabled {
        extra.insert("pkceEnabled".to_string(), "true".to_string());
        if let Some(m) = &idp.pkce_method {
            extra.insert("pkceMethod".to_string(), m.clone());
        }
    }
    if idp.allow_admin_role_mapping {
        extra.insert("allowAdminRoleMapping".to_string(), "true".to_string());
    }

    if !extra.is_empty() {
        w.blank();
        w.line("extra_config = {");
        w.indent();
        for (k, v) in &extra {
            w.attr_str(k, v);
        }
        w.dedent();
        w.line("}");
    }

    for snippet in &idp.hcl_blocks {
        w.blank();
        w.indented_snippet(snippet);
    }

    w.dedent();
    w.line("}");
    w.blank();

    // IdP claim -> group mappers
    let idp_alias_ref = if idp.when.is_some() {
        format!("{tf_resource_type}.{i_addr}[0].alias")
    } else {
        format!("{tf_resource_type}.{i_addr}.alias")
    };

    for (idx, m) in idp.mappers.iter().enumerate() {
        let m_addr = tf_ident(&[&i_addr, "mapper", &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_custom_identity_provider_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        if let Some(cond) = &idp.when {
            w.attr_raw("count", &format!("{} ? 1 : 0", format_hcl_expr(cond)));
        }
        w.attr_raw("realm", realm_id_ref);
        w.attr_str("name", &m.name);
        w.attr_raw("identity_provider_alias", &idp_alias_ref);
        w.attr_str("identity_provider_mapper", "oidc-advanced-group-idp-mapper");
        w.blank();
        w.line("extra_config = {");
        w.indent();
        w.attr_str("syncMode", &m.sync_mode);
        w.attr_raw(
            "claims",
            &format!(
                "jsonencode([{{ key = \"{}\", value = \"{}\" }}])",
                escape_hcl(&m.claim),
                escape_hcl(&m.expected_value)
            ),
        );
        w.attr_str(
            "are.claim.values.regex",
            if m.regex { "true" } else { "false" },
        );
        w.attr_str("group", &m.target_group_path.with_leading_slash());
        w.dedent();
        w.line("}");
        w.dedent();
        w.line("}");
        w.blank();
    }

    // IdP claim -> role mappers (oidc-role-idp-mapper)
    for (idx, rm) in idp.role_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[&i_addr, "role_mapper", &(idx + 1).to_string()]);
        w.line(&format!(
            "resource \"keycloak_custom_identity_provider_mapper\" \"{m_addr}\" {{"
        ));
        w.indent();
        if let Some(cond) = &idp.when {
            w.attr_raw("count", &format!("{} ? 1 : 0", format_hcl_expr(cond)));
        }
        w.attr_raw("realm", realm_id_ref);
        w.attr_str("name", &rm.name);
        w.attr_raw("identity_provider_alias", &idp_alias_ref);
        w.attr_str("identity_provider_mapper", "oidc-role-idp-mapper");
        w.blank();
        w.line("extra_config = {");
        w.indent();
        w.attr_str("syncMode", &rm.sync_mode);
        w.attr_str("claim", &rm.claim);
        w.attr_str("claim.value", &rm.expected_value);
        w.attr_str("role", &rm.target_role);
        w.dedent();
        w.line("}");
        w.dedent();
        w.line("}");
        w.blank();
    }
}

pub(crate) fn emit_saml_idp(
    w: &mut HclWriter,
    realm_name: &str,
    realm_id_ref: &str,
    idp: &SamlIdp,
) {
    let i_addr = tf_ident(&[realm_name, "saml_idp", &idp.alias]);
    w.line(&format!(
        "resource \"keycloak_saml_identity_provider\" \"{i_addr}\" {{"
    ));
    w.indent();
    if let Some(cond) = &idp.when {
        w.attr_raw("count", &format!("{} ? 1 : 0", format_hcl_expr(cond)));
    }
    w.attr_raw("realm", realm_id_ref);
    w.attr_str("alias", &idp.alias);
    if let Some(dn) = &idp.display_name {
        w.attr_str("display_name", dn);
    }
    w.attr_bool("enabled", idp.enabled);
    w.attr_str("entity_id", &idp.entity_id);
    w.attr_str("single_sign_on_service_url", &idp.sso_url);
    if let Some(slo) = &idp.slo_url {
        w.attr_str("single_logout_service_url", slo);
    }
    if let Some(cert) = &idp.signing_certificate {
        w.attr_expr("signing_certificate", cert);
    }
    if let Some(fmt) = &idp.name_id_policy_format {
        w.attr_str("name_id_policy_format", fmt);
    }
    w.attr_str("sync_mode", &idp.sync_mode);
    w.attr_bool("trust_email", idp.trust_email);
    if let Some(fbl) = &idp.first_broker_login_flow {
        w.attr_str("first_broker_login_flow_alias", fbl);
    }
    for snippet in &idp.hcl_blocks {
        w.blank();
        w.indented_snippet(snippet);
    }
    w.dedent();
    w.line("}");
    w.blank();
}
