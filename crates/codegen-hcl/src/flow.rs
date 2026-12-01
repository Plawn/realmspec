use realmspec_hir::*;

use crate::writer::*;

pub(crate) fn emit_flow(w: &mut HclWriter, realm_name: &str, realm_id_ref: &str, flow: &Flow) {
    let f_addr = flow_addr(realm_name, &flow.alias);
    w.line(&format!(
        "resource \"keycloak_authentication_flow\" \"{f_addr}\" {{"
    ));
    w.indent();
    w.attr_raw("realm_id", realm_id_ref);
    w.attr_str("alias", &flow.alias);
    if let Some(desc) = &flow.description {
        w.attr_str("description", desc);
    }
    w.dedent();
    w.line("}");
    w.blank();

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
        let priority = (idx + 1) * 10;
        *counter += 1;
        let step_num = *counter;

        match step {
            HirFlowStep::Subflow {
                requirement,
                alias,
                steps: children,
            } => {
                let sf_addr = tf_ident(&[flow_addr_prefix, "sf", &step_num.to_string()]);
                w.line(&format!(
                    "resource \"keycloak_authentication_subflow\" \"{sf_addr}\" {{"
                ));
                w.indent();
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw("parent_flow_alias", parent_alias_ref);
                w.attr_str("alias", alias);
                w.attr_str("requirement", requirement.as_keycloak_str());
                w.attr_int("priority", priority as i64);
                w.dedent();
                w.line("}");
                w.blank();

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
                w.line(&format!(
                    "resource \"keycloak_authentication_execution\" \"{ex_addr}\" {{"
                ));
                w.indent();
                w.attr_raw("realm_id", realm_id_ref);
                w.attr_raw("parent_flow_alias", parent_alias_ref);
                w.attr_str("authenticator", authenticator_id);
                w.attr_str("requirement", requirement.as_keycloak_str());
                w.attr_int("priority", priority as i64);
                w.dedent();
                w.line("}");
                w.blank();

                if !config.is_empty() {
                    let cfg_alias = config_alias
                        .clone()
                        .unwrap_or_else(|| format!("{ex_addr}-cfg"));
                    w.line(&format!(
                        "resource \"keycloak_authentication_execution_config\" \"{ex_addr}\" {{"
                    ));
                    w.indent();
                    w.attr_raw("realm_id", realm_id_ref);
                    w.attr_raw(
                        "execution_id",
                        &format!("keycloak_authentication_execution.{ex_addr}.id"),
                    );
                    w.attr_str("alias", &cfg_alias);
                    w.line("config = {");
                    w.indent();
                    for (k, v) in config {
                        w.attr_str(k, v);
                    }
                    w.dedent();
                    w.line("}");
                    if !depends_on_client_roles.is_empty() {
                        let deps: Vec<String> = depends_on_client_roles
                            .iter()
                            .map(|(cid, rname)| {
                                format!(
                                    "keycloak_role.{}",
                                    client_role_addr(realm_name, cid, rname)
                                )
                            })
                            .collect();
                        w.attr_raw_list("depends_on", &deps);
                    }
                    w.dedent();
                    w.line("}");
                    w.blank();
                }
            }
        }
    }
}
