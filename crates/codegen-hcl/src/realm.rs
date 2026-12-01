use std::collections::BTreeSet;

use realmspec_hir::*;

use crate::client::{emit_client, emit_client_scope, emit_saml_client};
use crate::directory::{emit_ldap, emit_user};
use crate::flow::emit_flow;
use crate::idp::{emit_idp, emit_saml_idp};
use crate::writer::*;
use crate::{GENERATED_HEADER, emit_migrations};

pub(crate) fn emit_realm(realm: &Realm) -> String {
    let mut w = HclWriter::new();
    w.raw(GENERATED_HEADER);

    let r_addr = tf_ident(&[&realm.name]);
    let realm_id_ref = format!("keycloak_realm.{r_addr}.id");

    // ── Realm resource ──────────────────────────────────────────────────────
    w.section(&format!("Realm `{}`", realm.name));
    w.line(&format!("resource \"keycloak_realm\" \"{r_addr}\" {{"));
    w.indent();
    w.attr_str("realm", &realm.name);
    w.attr_bool("enabled", realm.enabled);
    if let Some(dn) = &realm.display_name {
        w.attr_str("display_name", dn);
    }
    w.blank();
    w.attr_bool("registration_allowed", realm.registration_allowed);
    w.attr_bool("reset_password_allowed", realm.reset_password_allowed);
    w.attr_bool("login_with_email_allowed", realm.login_with_email_allowed);
    w.attr_bool("duplicate_emails_allowed", realm.duplicate_emails_allowed);
    w.attr_bool("remember_me", realm.remember_me);
    w.attr_bool("verify_email", realm.verify_email);
    w.attr_bool("edit_username_allowed", realm.edit_username_allowed);
    w.attr_str("ssl_required", &realm.ssl_required);

    if realm.access_token_lifespan.is_some()
        || realm.sso_session_idle_timeout.is_some()
        || realm.sso_session_max_lifespan.is_some()
    {
        w.blank();
        if let Some(v) = &realm.access_token_lifespan {
            w.attr_str("access_token_lifespan", v);
        }
        if let Some(v) = &realm.sso_session_idle_timeout {
            w.attr_str("sso_session_idle_timeout", v);
        }
        if let Some(v) = &realm.sso_session_max_lifespan {
            w.attr_str("sso_session_max_lifespan", v);
        }
    }

    if let Some(sig) = &realm.default_signature_algorithm {
        w.blank();
        w.attr_str("default_signature_algorithm", sig);
    }

    if realm.login_theme.is_some() || realm.account_theme.is_some() || realm.email_theme.is_some() {
        w.blank();
        if let Some(t) = &realm.login_theme {
            w.attr_str("login_theme", t);
        }
        if let Some(t) = &realm.account_theme {
            w.attr_str("account_theme", t);
        }
        if let Some(t) = &realm.email_theme {
            w.attr_str("email_theme", t);
        }
    }

    if let Some(pp) = &realm.password_policy {
        w.blank();
        w.attr_str("password_policy", pp);
    }

    if let Some(smtp) = &realm.smtp {
        w.blank();
        w.line("smtp_server {");
        w.indent();
        w.attr_expr("host", &smtp.host);
        if let Some(port) = &smtp.port {
            w.attr_expr("port", port);
        }
        w.attr_expr("from", &smtp.from);
        if let Some(dn) = &smtp.from_display_name {
            w.attr_expr("from_display_name", dn);
        }
        if let Some(rt) = &smtp.reply_to {
            w.attr_expr("reply_to", rt);
        }
        if smtp.ssl {
            w.attr_bool("ssl", true);
        }
        if smtp.starttls {
            w.attr_bool("starttls", true);
        }
        if let (Some(u), Some(p)) = (&smtp.username, &smtp.password) {
            w.line("auth {");
            w.indent();
            w.attr_expr("username", u);
            w.attr_expr("password", p);
            w.dedent();
            w.line("}");
        }
        w.dedent();
        w.line("}");
    }

    if let Some(otp) = &realm.otp_policy {
        w.blank();
        w.line("otp_policy {");
        w.indent();
        w.attr_str("type", &otp.otp_type);
        w.attr_str("algorithm", &otp.algorithm);
        w.attr_int("digits", otp.digits);
        w.attr_int("period", otp.period);
        w.attr_int("look_ahead_window", otp.look_ahead_window);
        w.attr_int("initial_counter", otp.initial_counter);
        w.dedent();
        w.line("}");
    }

    if let Some(bf) = &realm.brute_force {
        w.blank();
        w.line("security_defenses {");
        w.indent();
        w.line("brute_force_detection {");
        w.indent();
        w.attr_bool("permanent_lockout", bf.permanent_lockout);
        w.attr_int("max_login_failures", bf.max_login_failures);
        w.attr_int("wait_increment_seconds", bf.wait_increment_seconds);
        w.attr_int("max_failure_wait_seconds", bf.max_failure_wait_seconds);
        w.attr_int(
            "minimum_quick_login_wait_seconds",
            bf.minimum_quick_login_wait_seconds,
        );
        w.attr_int(
            "quick_login_check_milli_seconds",
            bf.quick_login_check_milli_seconds,
        );
        w.attr_int("failure_reset_time_seconds", bf.failure_reset_time_seconds);
        w.dedent();
        w.line("}");
        w.dedent();
        w.line("}");
    }

    if let Some(wa) = &realm.webauthn {
        w.blank();
        emit_webauthn_block(&mut w, "web_authn_policy", wa);
    }

    if let Some(wa) = &realm.webauthn_passwordless {
        w.blank();
        emit_webauthn_block(&mut w, "web_authn_passwordless_policy", wa);
    }

    if let Some(loc) = &realm.localization {
        w.blank();
        w.line("internationalization {");
        w.indent();
        w.attr_str_list("supported_locales", &loc.supported_locales);
        w.attr_str("default_locale", &loc.default_locale);
        w.dedent();
        w.line("}");
    }

    if !realm.organizations.is_empty() {
        w.blank();
        w.attr_bool("organizations_enabled", true);
    }

    for snippet in &realm.hcl_blocks {
        w.blank();
        w.indented_snippet(snippet);
    }
    w.dedent();
    w.line("}");

    // ── Built-in data lookups (e.g. realm-management.realm-admin) ───────────
    if !realm.builtin_roles.is_empty() {
        w.blank();
        w.section("Built-in Keycloak lookups");
        let builtin_clients: BTreeSet<&str> = realm
            .builtin_roles
            .iter()
            .map(|(cid, _)| cid.as_str())
            .collect();
        for cid in builtin_clients {
            let d_addr = tf_ident(&[&realm.name, "builtin", cid]);
            w.line(&format!("data \"keycloak_openid_client\" \"{d_addr}\" {{"));
            w.indent();
            w.attr_raw("realm_id", &realm_id_ref);
            w.attr_str("client_id", cid);
            w.dedent();
            w.line("}");
            w.blank();
        }
        for (cid, rname) in &realm.builtin_roles {
            let c_addr = tf_ident(&[&realm.name, "builtin", cid]);
            let r_d_addr = tf_ident(&[&realm.name, "builtin", cid, rname]);
            w.line(&format!("data \"keycloak_role\" \"{r_d_addr}\" {{"));
            w.indent();
            w.attr_raw("realm_id", &realm_id_ref);
            w.attr_raw(
                "client_id",
                &format!("data.keycloak_openid_client.{c_addr}.id"),
            );
            w.attr_str("name", rname);
            w.dedent();
            w.line("}");
            w.blank();
        }
    }

    // ── Realm roles ─────────────────────────────────────────────────────────
    if !realm.roles.is_empty() {
        w.blank();
        w.section("Realm roles");
        for role in realm.roles.values() {
            let addr = realm_role_addr(&realm.name, &role.name);
            w.line(&format!("resource \"keycloak_role\" \"{addr}\" {{"));
            w.indent();
            w.attr_raw("realm_id", &realm_id_ref);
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
    }

    // ── Default roles & default groups ──────────────────────────────────────
    if !realm.default_roles.is_empty() {
        w.blank();
        w.section("Default roles");
        let addr = tf_ident(&[&realm.name, "default_roles"]);
        w.line(&format!(
            "resource \"keycloak_default_roles\" \"{addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", &realm_id_ref);
        let names: Vec<String> = realm
            .default_roles
            .iter()
            .map(|r| match r {
                RoleRef::RealmRole { name, .. }
                | RoleRef::ClientRole { name, .. }
                | RoleRef::BuiltinClientRole { name, .. } => name.as_str().to_string(),
            })
            .collect();
        w.attr_str_list("default_roles", &names);
        let deps: Vec<String> = realm
            .default_roles
            .iter()
            .filter_map(|r| match r {
                RoleRef::RealmRole { realm, name } => {
                    Some(format!("keycloak_role.{}", realm_role_addr(realm, name)))
                }
                RoleRef::ClientRole {
                    realm,
                    client_id,
                    name,
                } => Some(format!(
                    "keycloak_role.{}",
                    client_role_addr(realm, client_id, name)
                )),
                RoleRef::BuiltinClientRole { .. } => None,
            })
            .collect();
        if !deps.is_empty() {
            w.attr_raw_list("depends_on", &deps);
        }
        w.dedent();
        w.line("}");
        w.blank();
    }

    if !realm.default_groups.is_empty() {
        w.blank();
        w.section("Default groups");
        let addr = tf_ident(&[&realm.name, "default_groups"]);
        w.line(&format!(
            "resource \"keycloak_default_groups\" \"{addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", &realm_id_ref);
        let gids: Vec<String> = realm
            .default_groups
            .iter()
            .map(|gp| format!("keycloak_group.{}.id", group_addr(&realm.name, gp)))
            .collect();
        w.attr_raw_list("group_ids", &gids);
        w.dedent();
        w.line("}");
        w.blank();
    }

    // ── Custom OIDC client scopes ───────────────────────────────────────────
    if !realm.client_scopes.is_empty() {
        w.blank();
        w.section("Client scopes");
        for scope in realm.client_scopes.values() {
            emit_client_scope(&mut w, &realm.name, &realm_id_ref, scope);
        }
    }

    // ── Clients, client roles, scopes, mappers ──────────────────────────────
    if !realm.clients.is_empty() {
        w.blank();
        w.section("Clients OIDC");
        for client in realm.clients.values() {
            emit_client(&mut w, realm, &realm_id_ref, client);
        }
    }

    // ── Groups & role bindings (parent-first topological sort by depth) ─────
    if !realm.groups.is_empty() {
        w.blank();
        w.section("Groups");
        let mut sorted_groups: Vec<&Group> = realm.groups.values().collect();
        sorted_groups.sort_by_key(|g| (g.path.matches('/').count(), g.path.as_str()));

        for group in &sorted_groups {
            let g_addr = group_addr(&realm.name, &group.path);
            w.line(&format!("resource \"keycloak_group\" \"{g_addr}\" {{"));
            w.indent();
            w.attr_raw("realm_id", &realm_id_ref);
            if let Some(parent) = &group.parent_path {
                let p_addr = group_addr(&realm.name, parent);
                w.attr_raw("parent_id", &format!("keycloak_group.{p_addr}.id"));
            }
            w.attr_str("name", &group.name);
            for snippet in &group.hcl_blocks {
                w.blank();
                w.indented_snippet(snippet);
            }
            w.dedent();
            w.line("}");
            w.blank();

            if !group.roles.is_empty() {
                w.line(&format!(
                    "resource \"keycloak_group_roles\" \"{g_addr}\" {{"
                ));
                w.indent();
                w.attr_raw("realm_id", &realm_id_ref);
                w.attr_raw("group_id", &format!("keycloak_group.{g_addr}.id"));
                let role_refs: Vec<String> = group.roles.iter().map(role_ref_to_hcl).collect();
                w.attr_raw_list("role_ids", &role_refs);
                w.dedent();
                w.line("}");
                w.blank();
            }
        }
    }

    // ── Authentication flows ────────────────────────────────────────────────
    if !realm.flows.is_empty() {
        w.blank();
        w.section("Authentication flows");
        for flow in realm.flows.values() {
            emit_flow(&mut w, &realm.name, &realm_id_ref, flow);
        }
    }

    // ── Realm authentication flow bindings ──────────────────────────────────
    if let Some(fb) = &realm.flow_bindings {
        w.blank();
        w.section("Authentication bindings");
        let addr = tf_ident(&[&realm.name, "auth_bindings"]);
        w.line(&format!(
            "resource \"keycloak_authentication_bindings\" \"{addr}\" {{"
        ));
        w.indent();
        w.attr_raw("realm_id", &realm_id_ref);
        let mut emit_binding = |attr: &str, target: &Option<FlowBindingTarget>| {
            if let Some(t) = target {
                match t {
                    FlowBindingTarget::DeclaredFlow(alias) => {
                        let f_addr = flow_addr(&realm.name, alias);
                        w.attr_raw(
                            attr,
                            &format!("keycloak_authentication_flow.{f_addr}.alias"),
                        );
                    }
                    FlowBindingTarget::BuiltinAlias(alias) => w.attr_str(attr, alias),
                }
            }
        };
        emit_binding("browser_flow", &fb.browser_flow);
        emit_binding("registration_flow", &fb.registration_flow);
        emit_binding("direct_grant_flow", &fb.direct_grant_flow);
        emit_binding("reset_credentials_flow", &fb.reset_credentials_flow);
        emit_binding("client_authentication_flow", &fb.client_authentication_flow);
        emit_binding("docker_authentication_flow", &fb.docker_authentication_flow);
        emit_binding("first_broker_login_flow", &fb.first_broker_login_flow);
        w.dedent();
        w.line("}");
        w.blank();
    }

    // ── Required actions ────────────────────────────────────────────────────
    if !realm.required_actions.is_empty() {
        w.blank();
        w.section("Required actions");
        for ra in realm.required_actions.values() {
            let addr = tf_ident(&[&realm.name, "req_action", &ra.alias]);
            w.line(&format!(
                "resource \"keycloak_required_action\" \"{addr}\" {{"
            ));
            w.indent();
            w.attr_raw("realm_id", &realm_id_ref);
            w.attr_str("alias", &ra.alias);
            w.attr_str("name", &ra.name);
            w.attr_bool("enabled", ra.enabled);
            w.attr_bool("default_action", ra.default_action);
            if let Some(p) = ra.priority {
                w.attr_int("priority", p);
            }
            if !ra.config.is_empty() {
                w.line("config = {");
                w.indent();
                for (k, v) in &ra.config {
                    w.attr_key_str(k, v);
                }
                w.dedent();
                w.line("}");
            }
            w.dedent();
            w.line("}");
            w.blank();
        }
    }

    // ── Realm events ────────────────────────────────────────────────────────
    if let Some(ev) = &realm.events {
        w.blank();
        w.section("Realm events");
        let addr = tf_ident(&[&realm.name, "events"]);
        w.line(&format!("resource \"keycloak_realm_events\" \"{addr}\" {{"));
        w.indent();
        w.attr_raw("realm_id", &realm_id_ref);
        w.attr_bool("events_enabled", ev.events_enabled);
        if let Some(exp) = ev.events_expiration {
            w.attr_int("events_expiration", exp);
        }
        w.attr_bool("admin_events_enabled", ev.admin_events_enabled);
        w.attr_bool(
            "admin_events_details_enabled",
            ev.admin_events_details_enabled,
        );
        if !ev.events_listeners.is_empty() {
            w.attr_str_list("events_listeners", &ev.events_listeners);
        }
        if !ev.enabled_event_types.is_empty() {
            w.attr_str_list("enabled_event_types", &ev.enabled_event_types);
        }
        w.dedent();
        w.line("}");
        w.blank();
    }

    // ── Identity providers & IdP mappers ────────────────────────────────────
    if !realm.idps.is_empty() || !realm.saml_idps.is_empty() {
        w.blank();
        w.section("Identity providers");
        for idp in realm.idps.values() {
            emit_idp(&mut w, &realm.name, &realm_id_ref, idp);
        }
        for sidp in realm.saml_idps.values() {
            emit_saml_idp(&mut w, &realm.name, &realm_id_ref, sidp);
        }
    }

    // ── SAML clients ────────────────────────────────────────────────────────
    if !realm.saml_clients.is_empty() {
        w.blank();
        w.section("SAML clients");
        for sc in realm.saml_clients.values() {
            emit_saml_client(&mut w, &realm.name, &realm_id_ref, sc);
        }
    }

    // ── User Profile & Localization ─────────────────────────────────────────
    if let Some(up) = &realm.user_profile {
        w.blank();
        w.section("User profile");
        emit_user_profile(&mut w, &realm.name, &realm_id_ref, up);
    }

    if let Some(loc) = &realm.localization {
        let non_empty: Vec<_> = loc.messages.iter().filter(|(_, m)| !m.is_empty()).collect();
        if !non_empty.is_empty() {
            w.blank();
            w.section("Localization");
            for (locale, msgs) in non_empty {
                let addr = tf_ident(&[&realm.name, "locale", locale]);
                w.line(&format!(
                    "resource \"keycloak_realm_localization\" \"{addr}\" {{"
                ));
                w.indent();
                w.attr_raw("realm_id", &realm_id_ref);
                w.attr_str("locale", locale);
                w.line("texts = {");
                w.indent();
                for (k, v) in msgs {
                    w.attr_key_str(k, v);
                }
                w.dedent();
                w.line("}");
                w.dedent();
                w.line("}");
                w.blank();
            }
        }
    }

    // ── Organizations (Keycloak 26+) ────────────────────────────────────────
    if !realm.organizations.is_empty() {
        w.blank();
        w.section("Organizations");
        for org in realm.organizations.values() {
            let addr = tf_ident(&[&realm.name, "org", &org.name]);
            w.line(&format!("resource \"keycloak_organization\" \"{addr}\" {{"));
            w.indent();
            w.attr_raw("realm", &realm_id_ref);
            w.attr_str("name", &org.name);
            w.attr_str("alias", &org.alias);
            w.attr_bool("enabled", org.enabled);
            if let Some(desc) = &org.description {
                w.attr_str("description", desc);
            }
            for dom in &org.domains {
                w.line("domain {");
                w.indent();
                w.attr_str("name", dom);
                w.dedent();
                w.line("}");
            }
            w.dedent();
            w.line("}");
            w.blank();
        }
    }

    // ── LDAP user federation ────────────────────────────────────────────────
    if !realm.ldap_providers.is_empty() {
        w.blank();
        w.section("LDAP user federation");
        for ldap in realm.ldap_providers.values() {
            emit_ldap(&mut w, &realm.name, &realm_id_ref, ldap);
        }
    }

    // ── Declarative users ───────────────────────────────────────────────────
    if !realm.users.is_empty() {
        w.blank();
        w.section("Users");
        for user in realm.users.values() {
            emit_user(&mut w, &realm.name, &realm_id_ref, user);
        }
    }

    // ── Raw HCL blocks attached to this realm ───────────────────────────────
    if !realm.hcl_resources.is_empty() {
        w.blank();
        w.section("Raw HCL");
        for (i, block) in realm.hcl_resources.iter().enumerate() {
            if i > 0 {
                w.blank();
            }
            w.indented_snippet(block);
        }
    }

    if !realm.moved_blocks.is_empty() || !realm.import_blocks.is_empty() {
        w.blank();
        w.section("Migrations");
        emit_migrations(&mut w, &realm.moved_blocks, &realm.import_blocks);
    }

    w.finish()
}

fn emit_webauthn_block(w: &mut HclWriter, block_name: &str, wa: &WebAuthnPolicy) {
    w.line(&format!("{block_name} {{"));
    w.indent();
    w.attr_str("relying_party_entity_name", &wa.rp_entity_name);
    if let Some(rp_id) = &wa.rp_id {
        w.attr_str("relying_party_id", rp_id);
    }
    if !wa.signature_algorithms.is_empty() {
        w.attr_str_list("signature_algorithms", &wa.signature_algorithms);
    }
    if let Some(v) = &wa.attestation_conveyance_preference {
        w.attr_str("attestation_conveyance_preference", v);
    }
    if let Some(v) = &wa.authenticator_attachment {
        w.attr_str("authenticator_attachment", v);
    }
    if let Some(v) = &wa.require_resident_key {
        w.attr_str("require_resident_key", v);
    }
    if let Some(v) = &wa.user_verification_requirement {
        w.attr_str("user_verification_requirement", v);
    }
    w.dedent();
    w.line("}");
}

fn emit_user_profile(w: &mut HclWriter, realm_name: &str, realm_id_ref: &str, up: &UserProfile) {
    let addr = tf_ident(&[realm_name, "user_profile"]);
    w.line(&format!(
        "resource \"keycloak_realm_user_profile\" \"{addr}\" {{"
    ));
    w.indent();
    w.attr_raw("realm_id", realm_id_ref);
    if let Some(policy) = &up.unmanaged_attribute_policy {
        w.attr_str("unmanaged_attribute_policy", policy);
    }
    for attr in &up.attributes {
        w.blank();
        w.line("attribute {");
        w.indent();
        w.attr_str("name", &attr.name);
        if let Some(dn) = &attr.display_name {
            w.attr_str("display_name", dn);
        }
        w.attr_bool("multi_valued", attr.multivalued);
        if !attr.required_for.is_empty() {
            w.attr_str_list("required_for_roles", &attr.required_for);
        }
        w.line("permissions {");
        w.indent();
        w.attr_str_list("view", &attr.view_by);
        w.attr_str_list("edit", &attr.edit_by);
        w.dedent();
        w.line("}");
        w.dedent();
        w.line("}");
    }
    w.dedent();
    w.line("}");
    w.blank();
}
