use realmspec_hir::*;

use crate::writer::*;

pub(crate) fn emit_ldap(
    w: &mut HclWriter,
    realm_name: &str,
    realm_id_ref: &str,
    ldap: &LdapProvider,
) {
    let l_addr = tf_ident(&[realm_name, "ldap", &ldap.name]);
    let ldap_id_ref = format!("keycloak_ldap_user_federation.{l_addr}.id");

    w.resource("keycloak_ldap_user_federation", &l_addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_str("name", &ldap.name);
        w.attr_str("connection_url", &ldap.connection_url);
        w.attr_str("users_dn", &ldap.users_dn);
        w.opt_str("bind_dn", ldap.bind_dn.as_deref());
        w.opt_expr("bind_credential", ldap.bind_credential.as_ref());
        w.attr_str("vendor", &ldap.vendor.to_ascii_uppercase());
        w.attr_str("edit_mode", &ldap.edit_mode);
        w.attr_str("username_ldap_attribute", &ldap.username_attr);
        w.attr_str("rdn_ldap_attribute", &ldap.rdn_attr);
        w.attr_str("uuid_ldap_attribute", &ldap.uuid_attr);
        w.attr_str_list("user_object_classes", &ldap.user_object_classes);
    });

    for (idx, (ldap_attr, user_attr)) in ldap.attr_mappers.iter().enumerate() {
        let m_addr = tf_ident(&[&l_addr, "attr", user_attr, &(idx + 1).to_string()]);
        w.resource("keycloak_ldap_user_attribute_mapper", &m_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw("ldap_user_federation_id", &ldap_id_ref);
            w.attr_str("name", &format!("{ldap_attr}-to-{user_attr}"));
            w.attr_str("ldap_attribute", ldap_attr);
            w.attr_str("user_model_attribute", user_attr);
        });
    }

    if let Some(sg) = &ldap.sync_groups {
        let g_addr = tf_ident(&[&l_addr, "groups"]);
        w.resource("keycloak_ldap_group_mapper", &g_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw("ldap_user_federation_id", &ldap_id_ref);
            w.attr_str("name", "ldap-groups");
            w.attr_str("ldap_groups_dn", &sg.groups_dn);
            w.attr_str("mode", &sg.mode);
            w.attr_str("group_name_ldap_attribute", &sg.group_name_attr);
            w.attr_str_list("group_object_classes", &sg.group_object_classes);
            w.attr_str("membership_ldap_attribute", &sg.membership_attr);
            w.attr_str("membership_user_ldap_attribute", &ldap.username_attr);
        });
    }
}

pub(crate) fn emit_user(
    w: &mut HclWriter,
    realm_name: &str,
    realm_id_ref: &str,
    has_user_profile: bool,
    user: &DeclarativeUser,
) {
    let u_addr = tf_ident(&[realm_name, "user", &user.username]);
    let u_id_ref = format!("keycloak_user.{u_addr}.id");

    w.resource("keycloak_user", &u_addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_str("username", &user.username);
        w.attr_bool("enabled", user.enabled);
        w.opt_str("email", user.email.as_deref());
        w.opt_str("first_name", user.first_name.as_deref());
        w.opt_str("last_name", user.last_name.as_deref());
        w.attr_bool("email_verified", user.email_verified);
        w.map_attr("attributes", &user.attributes);
        if let Some(pw) = &user.initial_password {
            w.block("initial_password", |w| {
                w.attr_expr("value", pw);
                w.attr_bool("temporary", user.temporary_password);
            });
        }
        if has_user_profile {
            let up_addr = tf_ident(&[realm_name, "user_profile"]);
            w.attr_raw_list(
                "depends_on",
                &[format!("keycloak_realm_user_profile.{up_addr}")],
            );
        }
    });

    if !user.roles.is_empty() {
        w.resource("keycloak_user_roles", &u_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw("user_id", &u_id_ref);
            let refs: Vec<String> = user.roles.iter().map(role_ref_to_hcl).collect();
            w.attr_raw_list("role_ids", &refs);
        });
    }

    if !user.groups.is_empty() {
        w.resource("keycloak_user_groups", &u_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw("user_id", &u_id_ref);
            let refs: Vec<String> = user
                .groups
                .iter()
                .map(|gp| format!("keycloak_group.{}.id", group_addr(realm_name, gp)))
                .collect();
            w.attr_raw_list("group_ids", &refs);
        });
    }
}
