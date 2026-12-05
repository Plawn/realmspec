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

    emit_realm_resource(&mut w, realm, &r_addr);
    emit_builtin_lookups(&mut w, realm, &realm_id_ref);
    emit_roles_and_defaults(&mut w, realm, &realm_id_ref);

    w.section_for("Client scopes", realm.client_scopes.values(), |w, scope| {
        emit_client_scope(w, realm, &realm_id_ref, scope);
    });
    w.section_for("OIDC clients", realm.clients.values(), |w, client| {
        emit_client(w, realm, &realm_id_ref, client);
    });

    emit_groups(&mut w, realm, &realm_id_ref);

    w.section_for("Authentication flows", realm.flows.values(), |w, flow| {
        emit_flow(w, &realm.name, &realm_id_ref, flow);
    });

    emit_flow_bindings(&mut w, realm, &realm_id_ref);
    emit_required_actions(&mut w, realm, &realm_id_ref);
    emit_events(&mut w, realm, &realm_id_ref);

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

    w.section_for("SAML clients", realm.saml_clients.values(), |w, sc| {
        emit_saml_client(w, &realm.name, &realm_id_ref, sc);
    });

    if let Some(up) = &realm.user_profile {
        w.blank();
        w.section("User profile");
        emit_user_profile(&mut w, &realm.name, &realm_id_ref, up);
    }

    emit_localization(&mut w, realm, &realm_id_ref);
    emit_organizations(&mut w, realm, &realm_id_ref);

    w.section_for(
        "LDAP user federation",
        realm.ldap_providers.values(),
        |w, ldap| emit_ldap(w, &realm.name, &realm_id_ref, ldap),
    );
    w.section_for("Users", realm.users.values(), |w, user| {
        emit_user(
            w,
            &realm.name,
            &realm_id_ref,
            realm.user_profile.is_some(),
            user,
        );
    });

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

fn emit_realm_resource(w: &mut HclWriter, realm: &Realm, r_addr: &TfAddr) {
    w.section(&format!("Realm `{}`", realm.name));
    w.resource("keycloak_realm", r_addr, |w| {
        w.attr_str("realm", &realm.name);
        w.attr_bool("enabled", realm.enabled);
        w.opt_str("display_name", realm.display_name.as_deref());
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
            w.opt_str(
                "access_token_lifespan",
                realm.access_token_lifespan.as_deref(),
            );
            w.opt_str(
                "sso_session_idle_timeout",
                realm.sso_session_idle_timeout.as_deref(),
            );
            w.opt_str(
                "sso_session_max_lifespan",
                realm.sso_session_max_lifespan.as_deref(),
            );
        }

        if let Some(sig) = &realm.default_signature_algorithm {
            w.blank();
            w.attr_str("default_signature_algorithm", sig);
        }

        if realm.login_theme.is_some()
            || realm.account_theme.is_some()
            || realm.email_theme.is_some()
        {
            w.blank();
            w.opt_str("login_theme", realm.login_theme.as_deref());
            w.opt_str("account_theme", realm.account_theme.as_deref());
            w.opt_str("email_theme", realm.email_theme.as_deref());
        }

        if let Some(pp) = &realm.password_policy {
            w.blank();
            w.attr_str("password_policy", pp);
        }

        w.opt_block("smtp_server", realm.smtp.as_ref(), emit_smtp_fields);
        w.opt_block("otp_policy", realm.otp_policy.as_ref(), emit_otp_fields);
        w.opt_block(
            "security_defenses",
            realm.brute_force.as_ref(),
            emit_brute_force_fields,
        );
        w.opt_block(
            "web_authn_policy",
            realm.webauthn.as_ref(),
            emit_webauthn_fields,
        );
        w.opt_block(
            "web_authn_passwordless_policy",
            realm.webauthn_passwordless.as_ref(),
            emit_webauthn_fields,
        );
        w.opt_block(
            "internationalization",
            realm.localization.as_ref(),
            |w, loc| {
                w.attr_str_list("supported_locales", &loc.supported_locales);
                w.attr_str("default_locale", &loc.default_locale);
            },
        );

        if !realm.organizations.is_empty() {
            w.blank();
            w.attr_bool("organizations_enabled", true);
        }

        w.hcl_snippets(&realm.hcl_blocks);
    });
}

fn emit_smtp_fields(w: &mut HclWriter, smtp: &SmtpConfig) {
    w.attr_expr("host", &smtp.host);
    w.opt_expr("port", smtp.port.as_ref());
    w.attr_expr("from", &smtp.from);
    w.opt_expr("from_display_name", smtp.from_display_name.as_ref());
    w.opt_expr("reply_to", smtp.reply_to.as_ref());
    if smtp.ssl {
        w.attr_bool("ssl", true);
    }
    if smtp.starttls {
        w.attr_bool("starttls", true);
    }
    if let (Some(u), Some(p)) = (&smtp.username, &smtp.password) {
        w.block("auth", |w| {
            w.attr_expr("username", u);
            w.attr_expr("password", p);
        });
    }
}

fn emit_otp_fields(w: &mut HclWriter, otp: &OtpPolicy) {
    w.attr_str("type", &otp.otp_type);
    w.attr_str("algorithm", &otp.algorithm);
    w.attr_int("digits", otp.digits);
    w.attr_int("period", otp.period);
    w.attr_int("look_ahead_window", otp.look_ahead_window);
    w.attr_int("initial_counter", otp.initial_counter);
}

fn emit_brute_force_fields(w: &mut HclWriter, bf: &BruteForcePolicy) {
    w.block("brute_force_detection", |w| {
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
    });
}

fn emit_webauthn_fields(w: &mut HclWriter, wa: &WebAuthnPolicy) {
    w.attr_str("relying_party_entity_name", &wa.rp_entity_name);
    w.opt_str("relying_party_id", wa.rp_id.as_deref());
    w.non_empty_str_list("signature_algorithms", &wa.signature_algorithms);
    w.opt_str(
        "attestation_conveyance_preference",
        wa.attestation_conveyance_preference.as_deref(),
    );
    w.opt_str(
        "authenticator_attachment",
        wa.authenticator_attachment.as_deref(),
    );
    w.opt_str("require_resident_key", wa.require_resident_key.as_deref());
    w.opt_str(
        "user_verification_requirement",
        wa.user_verification_requirement.as_deref(),
    );
}

fn emit_builtin_lookups(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str) {
    if realm.builtin_roles.is_empty() {
        return;
    }
    w.blank();
    w.section("Built-in Keycloak lookups");
    let builtin_clients: BTreeSet<&str> = realm
        .builtin_roles
        .iter()
        .map(|(cid, _)| cid.as_str())
        .collect();
    for cid in builtin_clients {
        let d_addr = tf_ident(&[&realm.name, "builtin", cid]);
        w.data("keycloak_openid_client", &d_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_str("client_id", cid);
        });
    }
    for (cid, rname) in &realm.builtin_roles {
        let c_addr = tf_ident(&[&realm.name, "builtin", cid]);
        let r_d_addr = tf_ident(&[&realm.name, "builtin", cid, rname]);
        w.data("keycloak_role", &r_d_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_raw(
                "client_id",
                &format!("data.keycloak_openid_client.{c_addr}.id"),
            );
            w.attr_str("name", rname);
        });
    }
}

fn emit_roles_and_defaults(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str) {
    w.section_for("Realm roles", realm.roles.values(), |w, role| {
        let addr = realm_role_addr(&realm.name, &role.name);
        w.resource("keycloak_role", &addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_str("name", &role.name);
            w.opt_str("description", role.description.as_deref());
            let refs: Vec<String> = role.composite_roles.iter().map(role_ref_to_hcl).collect();
            w.non_empty_raw_list("composite_roles", &refs);
        });
    });

    if !realm.default_roles.is_empty() {
        w.blank();
        w.section("Default roles");
        let addr = tf_ident(&[&realm.name, "default_roles"]);
        w.resource("keycloak_default_roles", &addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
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
            w.non_empty_raw_list("depends_on", &deps);
        });
    }

    if !realm.default_groups.is_empty() {
        w.blank();
        w.section("Default groups");
        let addr = tf_ident(&[&realm.name, "default_groups"]);
        w.resource("keycloak_default_groups", &addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            let gids: Vec<String> = realm
                .default_groups
                .iter()
                .map(|gp| format!("keycloak_group.{}.id", group_addr(&realm.name, gp)))
                .collect();
            w.attr_raw_list("group_ids", &gids);
        });
    }
}

fn emit_groups(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str) {
    if realm.groups.is_empty() {
        return;
    }
    w.blank();
    w.section("Groups");
    let mut sorted_groups: Vec<&Group> = realm.groups.values().collect();
    sorted_groups.sort_by_key(|g| (g.path.depth(), g.path.as_str()));

    for group in sorted_groups {
        let g_addr = group_addr(&realm.name, &group.path);
        w.resource("keycloak_group", &g_addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            if let Some(parent) = &group.parent_path {
                let p_addr = group_addr(&realm.name, parent);
                w.attr_raw("parent_id", &format!("keycloak_group.{p_addr}.id"));
            }
            w.attr_str("name", &group.name);
            w.opt_str("description", group.description.as_deref());
            w.hcl_snippets(&group.hcl_blocks);
        });

        if !group.roles.is_empty() {
            w.resource("keycloak_group_roles", &g_addr, |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw("group_id", &format!("keycloak_group.{g_addr}.id"));
                let role_refs: Vec<String> = group.roles.iter().map(role_ref_to_hcl).collect();
                w.attr_raw_list("role_ids", &role_refs);
            });
        }
    }
}

fn emit_flow_bindings(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str) {
    let Some(fb) = &realm.flow_bindings else {
        return;
    };
    w.blank();
    w.section("Authentication bindings");
    let addr = tf_ident(&[&realm.name, "auth_bindings"]);
    w.resource("keycloak_authentication_bindings", &addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        let bindings = [
            ("browser_flow", &fb.browser_flow),
            ("registration_flow", &fb.registration_flow),
            ("direct_grant_flow", &fb.direct_grant_flow),
            ("reset_credentials_flow", &fb.reset_credentials_flow),
            ("client_authentication_flow", &fb.client_authentication_flow),
            ("docker_authentication_flow", &fb.docker_authentication_flow),
            ("first_broker_login_flow", &fb.first_broker_login_flow),
        ];
        for (attr, target) in bindings {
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
        }
    });
}

fn emit_required_actions(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str) {
    w.section_for(
        "Required actions",
        realm.required_actions.values(),
        |w, ra| {
            let addr = tf_ident(&[&realm.name, "req_action", &ra.alias]);
            w.resource("keycloak_required_action", &addr, |w| {
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_str("alias", &ra.alias);
                w.attr_str("name", &ra.name);
                w.attr_bool("enabled", ra.enabled);
                w.attr_bool("default_action", ra.default_action);
                w.opt_int("priority", ra.priority);
                w.map_attr("config", &ra.config);
            });
        },
    );
}

fn emit_events(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str) {
    let Some(ev) = &realm.events else {
        return;
    };
    w.blank();
    w.section("Realm events");
    let addr = tf_ident(&[&realm.name, "events"]);
    w.resource("keycloak_realm_events", &addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_bool("events_enabled", ev.events_enabled);
        w.opt_int("events_expiration", ev.events_expiration);
        w.attr_bool("admin_events_enabled", ev.admin_events_enabled);
        w.attr_bool(
            "admin_events_details_enabled",
            ev.admin_events_details_enabled,
        );
        w.non_empty_str_list("events_listeners", &ev.events_listeners);
        w.non_empty_str_list("enabled_event_types", &ev.enabled_event_types);
    });
}

fn emit_localization(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str) {
    let Some(loc) = &realm.localization else {
        return;
    };
    let non_empty = loc.messages.iter().filter(|(_, m)| !m.is_empty());
    w.section_for("Localization", non_empty, |w, (locale, msgs)| {
        let addr = tf_ident(&[&realm.name, "locale", locale]);
        w.resource("keycloak_realm_localization", &addr, |w| {
            w.attr_raw("realm_id", realm_id_ref);
            w.attr_str("locale", locale);
            w.map_attr("texts", msgs);
        });
    });
}

fn emit_organizations(w: &mut HclWriter, realm: &Realm, realm_id_ref: &str) {
    w.section_for("Organizations", realm.organizations.values(), |w, org| {
        let addr = tf_ident(&[&realm.name, "org", &org.name]);
        w.resource("keycloak_organization", &addr, |w| {
            w.attr_raw("realm", realm_id_ref);
            w.attr_str("name", &org.name);
            w.attr_str("alias", &org.alias);
            w.attr_bool("enabled", org.enabled);
            w.opt_str("description", org.description.as_deref());
            for dom in &org.domains {
                w.block("domain", |w| w.attr_str("name", dom));
            }
        });
    });
}

fn emit_user_profile(w: &mut HclWriter, realm_name: &str, realm_id_ref: &str, up: &UserProfile) {
    let addr = tf_ident(&[realm_name, "user_profile"]);
    w.resource("keycloak_realm_user_profile", &addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.opt_str(
            "unmanaged_attribute_policy",
            up.unmanaged_attribute_policy.as_deref(),
        );
        for attr in &up.attributes {
            w.blank();
            w.block("attribute", |w| {
                w.attr_str("name", &attr.name);
                w.opt_str("display_name", attr.display_name.as_deref());
                w.attr_bool("multi_valued", attr.multivalued);
                w.non_empty_str_list("required_for_roles", &attr.required_for);
                w.block("permissions", |w| {
                    w.attr_str_list("view", &attr.view_by);
                    w.attr_str_list("edit", &attr.edit_by);
                });
            });
        }
    });
}
