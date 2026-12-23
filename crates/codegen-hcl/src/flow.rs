use realmspec_hir::*;

use crate::writer::*;

pub(crate) fn emit_flow(w: &mut HclWriter, realm_name: &str, realm_id_ref: &str, flow: &Flow) {
    let f_addr = flow_addr(realm_name, &flow.alias);
    w.resource("keycloak_authentication_flow", &f_addr, |w| {
        w.attr_raw("realm_id", realm_id_ref);
        w.attr_str("alias", &flow.alias);
        w.opt_str("description", flow.description.as_deref());
    });

    let parent_ref = format!("keycloak_authentication_flow.{f_addr}.alias");
    let mut counter = 0usize;
    emit_flow_steps(
        w,
        realm_name,
        realm_id_ref,
        &f_addr,
        &parent_ref,
        &flow.steps,
        &mut counter,
    );
}

fn emit_flow_steps(
    w: &mut HclWriter,
    realm_name: &str,
    realm_id_ref: &str,
    flow_addr_prefix: &str,
    parent_alias_ref: &str,
    steps: &[HirFlowStep],
    counter: &mut usize,
) {
    for (idx, step) in steps.iter().enumerate() {
        let priority = ((idx + 1) * 10) as i64;
        *counter += 1;
        let step_num = *counter;

        match step {
            HirFlowStep::Subflow {
                requirement,
                alias,
                condition,
                steps: children,
            } => {
                let sf_addr = tf_ident(&[flow_addr_prefix, "sf", &step_num.to_string()]);
                w.resource("keycloak_authentication_subflow", &sf_addr, |w| {
                    w.attr_raw("realm_id", realm_id_ref);
                    w.attr_raw("parent_flow_alias", parent_alias_ref);
                    w.attr_str("alias", alias);
                    match condition {
                        Some(cond) => w.attr_raw(
                            "requirement",
                            &format!(
                                "{} ? \"{}\" : \"{}\"",
                                format_hcl_expr(cond),
                                requirement.as_keycloak_str(),
                                Requirement::Disabled.as_keycloak_str()
                            ),
                        ),
                        None => w.attr_str("requirement", requirement.as_keycloak_str()),
                    }
                    w.attr_int("priority", priority);
                });

                let child_parent = format!("keycloak_authentication_subflow.{sf_addr}.alias");
                emit_flow_steps(
                    w,
                    realm_name,
                    realm_id_ref,
                    flow_addr_prefix,
                    &child_parent,
                    children,
                    counter,
                );
            }
            HirFlowStep::Execution {
                requirement,
                authenticator_id,
                config_alias,
                config,
                depends_on_client_roles,
            } => {
                let ex_addr = tf_ident(&[flow_addr_prefix, "ex", &step_num.to_string()]);
                w.resource("keycloak_authentication_execution", &ex_addr, |w| {
                    w.attr_raw("realm_id", realm_id_ref);
                    w.attr_raw("parent_flow_alias", parent_alias_ref);
                    w.attr_str("authenticator", authenticator_id);
                    w.attr_str("requirement", requirement.as_keycloak_str());
                    w.attr_int("priority", priority);
                });

                if !config.is_empty() {
                    let cfg_alias = config_alias
                        .clone()
                        .unwrap_or_else(|| format!("{ex_addr}-cfg"));
                    w.resource("keycloak_authentication_execution_config", &ex_addr, |w| {
                        w.attr_raw("realm_id", realm_id_ref);
                        w.attr_raw(
                            "execution_id",
                            &format!("keycloak_authentication_execution.{ex_addr}.id"),
                        );
                        w.attr_str("alias", &cfg_alias);
                        w.map_attr("config", config);
                        let deps: Vec<String> = depends_on_client_roles
                            .iter()
                            .map(|(cid, rname)| {
                                format!(
                                    "keycloak_role.{}",
                                    client_role_addr(realm_name, cid, rname)
                                )
                            })
                            .collect();
                        w.non_empty_raw_list("depends_on", &deps);
                    });
                }
            }
        }
    }
}
