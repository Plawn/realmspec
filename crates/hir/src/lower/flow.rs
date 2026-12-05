use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::{AccessGateAttr, GateOptionAttr};
use crate::catalogue::lookup_authenticator;
use crate::ids::*;
use crate::lower::{LowerCtx, interpolate};
use crate::model::*;

impl LowerCtx {
    pub(super) fn lower_flow(&mut self, realm_name: &str, decl: &FlowDecl) {
        let alias = decl.alias.value.clone();
        self.program.symbols.define(
            SymbolKind::Flow,
            format!("realm.{realm_name}.flow.{alias}"),
            decl.alias.span,
        );

        let steps = if let Some(call) = &decl.from_template {
            self.instantiate_flow_template(realm_name, &alias, call)
        } else {
            self.lower_flow_steps(realm_name, &alias, &decl.steps, &HashMap::new())
        };

        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.flows.insert(
                FlowAlias::from(alias.clone()),
                Flow {
                    alias: FlowAlias::from(alias),
                    description: decl.doc.clone(),
                    steps,
                    span: decl.span,
                },
            );
        }
    }

    fn instantiate_flow_template(
        &mut self,
        realm_name: &str,
        flow_alias: &str,
        call: &FlowTemplateCall,
    ) -> Vec<HirFlowStep> {
        let Some(tpl) = self.flow_templates.get(&call.template.value).cloned() else {
            self.diags.push(Diagnostic::error(
                "E101",
                format!("unknown flow template `{}`", call.template.value),
                call.template.span,
            ));
            return Vec::new();
        };
        self.program.symbols.record_ref(
            &format!("template.flow.{}", call.template.value),
            call.template.span,
        );

        let mut env: HashMap<String, String> = HashMap::new();
        for (idx, arg) in call.args.iter().enumerate() {
            let param_name = if let Some(n) = &arg.name {
                n.value.clone()
            } else if let Some(p) = tpl.params.get(idx) {
                p.value.clone()
            } else {
                self.diags.push(Diagnostic::error(
                    "E109",
                    format!("too many arguments for flow template `{}`", tpl.name.value),
                    arg.span,
                ));
                continue;
            };
            if let Expr::Path(p) = &arg.value.value
                && p.segments.len() >= 2
                && p.first() == Some("idp")
            {
                let alias = p.segments[1..]
                    .iter()
                    .map(|s| s.value.as_str())
                    .collect::<Vec<_>>()
                    .join(".");
                self.program
                    .symbols
                    .record_ref(&format!("realm.{realm_name}.idp.{alias}"), p.span);
                self.pending_flow_idp_refs.push((
                    RealmName::from(realm_name),
                    Spanned::new(alias.clone(), p.span),
                ));
                env.insert(param_name, format!("idp.{alias}"));
            } else if let Some(s) = self.eval_template_arg_str(&arg.value, &HashMap::new()) {
                env.insert(param_name, s);
            }
        }
        let param_names: Vec<String> = tpl.params.iter().map(|p| p.value.clone()).collect();
        let expanded_steps = self.expand_flow_steps_for_realm(realm_name, &tpl.steps, &param_names);
        self.lower_flow_steps(realm_name, flow_alias, &expanded_steps, &env)
    }

    fn lower_flow_steps(
        &mut self,
        realm_name: &str,
        flow_prefix: &str,
        steps: &[FlowStep],
        env: &HashMap<String, String>,
    ) -> Vec<HirFlowStep> {
        let mut out = Vec::new();
        for (idx, step) in steps.iter().enumerate() {
            match step {
                FlowStep::Subflow {
                    requirement,
                    name,
                    steps: children,
                    ..
                } => {
                    let sub_alias = format!("{flow_prefix} {}", interpolate(&name.value, env));
                    let lowered_children =
                        self.lower_flow_steps(realm_name, flow_prefix, children, env);
                    out.push(HirFlowStep::Subflow {
                        requirement: requirement.value,
                        alias: sub_alias,
                        steps: lowered_children,
                    });
                }
                FlowStep::Execution {
                    requirement,
                    authenticator,
                    args,
                    ..
                } => {
                    let dsl_path = authenticator.as_dotted();
                    let (auth_id, spec) = if let Some(raw_id) = dsl_path.strip_prefix("raw.") {
                        (raw_id.to_string(), None)
                    } else if let Some(spec) = lookup_authenticator(&dsl_path) {
                        (spec.keycloak_id.to_string(), Some(spec))
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E104",
                            format!("unknown authenticator `{dsl_path}`"),
                            authenticator.span,
                        )
                        .with_help("use a known authenticator (`auth.cookie`, `auth.idp_redirector`, `auth.username_password`, `auth.otp_form`, `auth.deny`, `cond.user_configured`, `cond.user_role`, `cond.user_attribute`) or `raw.<keycloak-id>`"));
                        continue;
                    };

                    let mut config = BTreeMap::new();
                    let mut depends_on_client_roles = Vec::new();
                    for arg in args {
                        let Some(arg_name) = &arg.name else {
                            self.diags.push(Diagnostic::error(
                                "E110",
                                "authenticator arguments must be named (`key = value`)",
                                arg.span,
                            ));
                            continue;
                        };

                        if let Some(spec) = spec {
                            if let Some(param) =
                                spec.params.iter().find(|p| p.dsl_name == arg_name.value)
                            {
                                if param.is_idp_ref {
                                    if let Some(alias) =
                                        self.resolve_flow_idp_ref(realm_name, &arg.value, env)
                                    {
                                        config.insert(param.keycloak_key.to_string(), alias);
                                    }
                                    continue;
                                }
                                let val_str = self
                                    .eval_template_arg_str(&arg.value, env)
                                    .unwrap_or_default();
                                if param.is_role_ref {
                                    if let Some((cid, rname)) = val_str.split_once('.') {
                                        depends_on_client_roles
                                            .push((ClientId::from(cid), RoleName::from(rname)));
                                    }
                                }
                                config.insert(param.keycloak_key.to_string(), val_str);
                            } else {
                                self.diags.push(Diagnostic::error(
                                    "E104",
                                    format!(
                                        "unknown parameter `{}` for authenticator `{}`",
                                        arg_name.value, spec.dsl_path
                                    ),
                                    arg_name.span,
                                ));
                            }
                        } else {
                            let val_str = self
                                .eval_template_arg_str(&arg.value, env)
                                .unwrap_or_default();
                            config.insert(arg_name.value.clone(), val_str);
                        }
                    }

                    let config_alias = if config.is_empty() {
                        None
                    } else {
                        Some(format!("{flow_prefix}-{}-{}", auth_id, idx + 1))
                    };

                    out.push(HirFlowStep::Execution {
                        requirement: requirement.value,
                        authenticator_id: auth_id,
                        config_alias,
                        config,
                        depends_on_client_roles,
                    });
                }
            }
        }
        out
    }

    fn resolve_flow_idp_ref(
        &mut self,
        realm_name: &str,
        expr: &Spanned<Expr>,
        env: &HashMap<String, String>,
    ) -> Option<String> {
        match &expr.value {
            Expr::Path(p) if p.segments.len() >= 2 && p.first() == Some("idp") => {
                let alias = p.segments[1..]
                    .iter()
                    .map(|s| s.value.as_str())
                    .collect::<Vec<_>>()
                    .join(".");
                self.program
                    .symbols
                    .record_ref(&format!("realm.{realm_name}.idp.{alias}"), p.span);
                self.pending_flow_idp_refs.push((
                    RealmName::from(realm_name),
                    Spanned::new(alias.clone(), p.span),
                ));
                Some(alias)
            }
            Expr::Path(p) if p.segments.len() == 1 => {
                let name = &p.segments[0].value;
                if let Some(bound) = env.get(name) {
                    if let Some(alias) = bound.strip_prefix("idp.") {
                        return Some(alias.to_string());
                    }
                    self.diags.push(
                        Diagnostic::error(
                            "E105",
                            format!(
                                "flow template parameter `{name}` passed to `default_provider` must be an IdP reference (`idp.<alias>`), got `{bound}`"
                            ),
                            p.span,
                        )
                        .with_help("pass `idp.<alias>` when instantiating the flow template"),
                    );
                    return None;
                }
                self.diags.push(
                    Diagnostic::error(
                        "E105",
                        format!("`default_provider` must use the `idp.` prefix (`idp.{name}`)"),
                        p.span,
                    )
                    .with_help(format!("write `default_provider = idp.{name}`")),
                );
                None
            }
            Expr::String(s) => {
                self.diags.push(
                    Diagnostic::error(
                        "E105",
                        format!(
                            "`default_provider` must be a typed IdP reference (`idp.{s}`), not a string literal"
                        ),
                        expr.span,
                    )
                    .with_help(format!(
                        "write `default_provider = idp.{s}` referencing an `idp` declared in realm `{realm_name}`"
                    )),
                );
                None
            }
            _ => {
                self.diags.push(
                    Diagnostic::error(
                        "E105",
                        "expected an IdP reference (`idp.<alias>`) for `default_provider`",
                        expr.span,
                    )
                    .with_help("write `default_provider = idp.<alias>`"),
                );
                None
            }
        }
    }

    pub(super) fn resolve_pending_flow_idp_refs(&mut self) {
        let pending = std::mem::take(&mut self.pending_flow_idp_refs);
        for (realm_name, alias) in pending {
            let exists = self.program.realms.get(&realm_name).is_some_and(|r| {
                r.idps.contains_key(alias.value.as_str())
                    || r.saml_idps.contains_key(alias.value.as_str())
            });
            if !exists {
                self.diags.push(
                    Diagnostic::error(
                        "E103",
                        format!(
                            "unknown Identity Provider `{}` in realm `{realm_name}`",
                            alias.value
                        ),
                        alias.span,
                    )
                    .with_help(format!(
                        "declare an `idp from ...` with alias `{}` inside `realm \"{realm_name}\"`",
                        alias.value
                    )),
                );
            }
        }
    }

    pub(super) fn lower_access_gates(&mut self, files: &[FileAst]) {
        for file in files {
            for item in &file.items {
                if let TopItem::Realm(realm_decl) = &item.value {
                    let realm_name = &realm_decl.name.value;
                    for ritem in &realm_decl.items {
                        if let RealmItem::AccessGate(gate_decl) = ritem {
                            self.lower_access_gate(realm_name, gate_decl);
                        }
                    }
                }
            }
        }
    }

    fn lower_access_gate(&mut self, realm_name: &str, decl: &AccessGateDecl) {
        let mut enforced_expr: Option<HclExpr> = None;
        let mut group_prefix = "apps".to_string();
        let mut all_group = Some("all".to_string());
        let mut flow_template_name: Option<String> = None;

        for attr in &decl.attrs {
            match AccessGateAttr::from_path(&attr.path) {
                Some(AccessGateAttr::Enforced) => {
                    self.check_bool_var_expr(&attr.value, "`access_gate.enforced`");
                    enforced_expr = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()));
                }
                Some(AccessGateAttr::GroupPrefix) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        group_prefix = s;
                    }
                }
                Some(AccessGateAttr::AllGroup) => {
                    all_group = match &attr.value.value {
                        Expr::None => None,
                        _ => self.expect_string_val(&attr.value),
                    };
                }
                Some(AccessGateAttr::FlowTemplate) => {
                    if let Some(tpl_name) =
                        self.expect_ident_val(&attr.value, "`flow_template` name")
                    {
                        if self.flow_templates.contains_key(&tpl_name) {
                            self.program
                                .symbols
                                .record_ref(&format!("template.flow.{tpl_name}"), attr.value.span);
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E101",
                                format!("unknown flow template `{tpl_name}`"),
                                attr.value.span,
                            ));
                        }
                        flow_template_name = Some(tpl_name);
                    }
                }
                None => self.warn_unknown_attr(&attr.path, "access_gate", AccessGateAttr::SPECS),
            }
        }

        // Ensure parent `apps` group exists
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm
                .groups
                .entry(GroupPath::from(group_prefix.clone()))
                .or_insert_with(|| Group {
                    path: GroupPath::from(group_prefix.clone()),
                    name: group_prefix.clone(),
                    description: None,
                    parent_path: None,
                    roles: Vec::new(),
                    hcl_blocks: Vec::new(),
                    span: decl.span,
                });
        }

        let mut all_grouped_roles: Vec<RoleRef> = Vec::new();

        for entry in &decl.entries {
            let client_id =
                if entry.client.segments.len() == 2 && entry.client.first() == Some("client") {
                    entry.client.segments[1].value.clone()
                } else {
                    entry.client.as_dotted()
                };

            let client_exists = self
                .program
                .realms
                .get(realm_name)
                .is_some_and(|r| r.clients.contains_key(client_id.as_str()));
            if !client_exists {
                self.diags.push(Diagnostic::error(
                    "E103",
                    format!("`access_gate` references unknown client `{client_id}` in realm `{realm_name}`"),
                    entry.client.span,
                ));
                continue;
            }
            self.program.symbols.record_ref(
                &format!("realm.{realm_name}.client.{client_id}"),
                entry.client.span,
            );

            let app_key = entry.app_key.value.clone();
            let default_label = self
                .program
                .realms
                .get(realm_name)
                .and_then(|r| r.clients.get(client_id.as_str()))
                .and_then(|c| c.name.clone())
                .unwrap_or_else(|| app_key.clone());
            let label = entry
                .label
                .as_ref()
                .map(|l| l.value.clone())
                .unwrap_or(default_label);

            let mut always = false;
            let mut grouped = true;
            for opt in &entry.options {
                match GateOptionAttr::from_path(&opt.path) {
                    Some(GateOptionAttr::Always) => {
                        if let Some(b) = self.expect_bool_val(&opt.value) {
                            always = b;
                        }
                    }
                    Some(GateOptionAttr::Grouped) => {
                        if let Some(b) = self.expect_bool_val(&opt.value) {
                            grouped = b;
                        }
                    }
                    None => self.warn_unknown_attr(&opt.path, "gate", GateOptionAttr::SPECS),
                }
            }

            let flow_alias = format!("gated-{app_key}");
            let access_role = RoleName::from("access");
            let client_id_nt = ClientId::from(client_id.clone());
            let required_role = client_id_nt.role_expr(&access_role);

            // 1. Add client role `access` (override description if previously auto-generated by a broker IdP)
            if let Some(realm) = self.program.realms.get_mut(realm_name) {
                if let Some(client) = realm.clients.get_mut(&client_id_nt) {
                    let gate_desc = Some(format!("Allowed to sign in to {label}"));
                    client
                        .roles
                        .entry(access_role.clone())
                        .and_modify(|existing| {
                            if existing.auto_generated {
                                existing.description = gate_desc.clone();
                            }
                        })
                        .or_insert_with(|| Role {
                            name: access_role.clone(),
                            description: gate_desc,
                            composite_roles: Vec::new(),
                            auto_generated: true,
                            span: entry.span,
                        });
                    client.browser_flow_override = Some(FlowOverride {
                        flow_alias: FlowAlias::from(flow_alias.clone()),
                        condition: if always { None } else { enforced_expr.clone() },
                    });
                }
            }

            // 2. Add group `apps/<app>` if grouped
            let prefix_group = GroupPath::from(group_prefix.clone());
            if grouped {
                let role_ref = RoleRef::ClientRole {
                    realm: RealmName::from(realm_name),
                    client_id: client_id_nt.clone(),
                    name: access_role.clone(),
                };
                all_grouped_roles.push(role_ref.clone());
                let gpath = prefix_group.child(&app_key);
                if let Some(realm) = self.program.realms.get_mut(realm_name) {
                    let grp = realm.groups.entry(gpath.clone()).or_insert_with(|| Group {
                        path: gpath,
                        name: app_key.clone(),
                        description: None,
                        parent_path: Some(prefix_group.clone()),
                        roles: Vec::new(),
                        hcl_blocks: Vec::new(),
                        span: entry.span,
                    });
                    if !grp.roles.contains(&role_ref) {
                        grp.roles.push(role_ref);
                    }
                }
            }

            // 3. Emit flow `gated-<app>` using specified flow_template or default gated flow
            let steps = if let Some(tpl_name) = &flow_template_name {
                if let Some(tpl) = self.flow_templates.get(tpl_name).cloned() {
                    let mut env = HashMap::new();
                    if let Some(p0) = tpl.params.first() {
                        env.insert(p0.value.clone(), required_role.clone());
                    }
                    if let Some(p1) = tpl.params.get(1) {
                        env.insert(p1.value.clone(), label.clone());
                    }
                    let param_names: Vec<String> =
                        tpl.params.iter().map(|p| p.value.clone()).collect();
                    let expanded_steps =
                        self.expand_flow_steps_for_realm(realm_name, &tpl.steps, &param_names);
                    self.lower_flow_steps(realm_name, &flow_alias, &expanded_steps, &env)
                } else {
                    self.diags.push(Diagnostic::error(
                        "E101",
                        format!("unknown flow template `{tpl_name}` in `access_gate`"),
                        decl.span,
                    ));
                    Vec::new()
                }
            } else {
                default_gated_flow_steps(&flow_alias, &client_id_nt, &label)
            };

            if let Some(realm) = self.program.realms.get_mut(realm_name) {
                realm.flows.insert(
                    FlowAlias::from(flow_alias.clone()),
                    Flow {
                        alias: FlowAlias::from(flow_alias),
                        description: Some(format!(
                            "Browser login restricted to role {required_role} (managed by realmspec)"
                        )),
                        steps,
                        span: entry.span,
                    },
                );
            }
        }

        // 4. Add `apps/all` group holding all grouped access roles
        if let Some(all_name) = all_group {
            if !all_grouped_roles.is_empty() {
                let parent_group = GroupPath::from(group_prefix);
                let gpath = parent_group.child(&all_name);
                if let Some(realm) = self.program.realms.get_mut(realm_name) {
                    realm.groups.insert(
                        gpath.clone(),
                        Group {
                            path: gpath,
                            name: all_name,
                            description: None,
                            parent_path: Some(parent_group),
                            roles: all_grouped_roles,
                            hcl_blocks: Vec::new(),
                            span: decl.span,
                        },
                    );
                }
            }
        }
    }
}

fn default_gated_flow_steps(
    flow_alias: &str,
    client_id: &ClientId,
    label: &str,
) -> Vec<HirFlowStep> {
    let access_role = RoleName::from("access");
    let mut role_cfg = BTreeMap::new();
    role_cfg.insert(
        "condUserRole".to_string(),
        client_id.role_expr(&access_role),
    );
    role_cfg.insert("negate".to_string(), "true".to_string());

    let mut deny_cfg = BTreeMap::new();
    deny_cfg.insert(
        "denyErrorMessage".to_string(),
        format!(
            "Your account does not have access to {label}. Please request access from your administrator."
        ),
    );

    vec![
        HirFlowStep::Subflow {
            requirement: Requirement::Required,
            alias: format!("{flow_alias} auth"),
            steps: vec![
                HirFlowStep::Execution {
                    requirement: Requirement::Alternative,
                    authenticator_id: "auth-cookie".to_string(),
                    config_alias: None,
                    config: BTreeMap::new(),
                    depends_on_client_roles: Vec::new(),
                },
                HirFlowStep::Execution {
                    requirement: Requirement::Alternative,
                    authenticator_id: "identity-provider-redirector".to_string(),
                    config_alias: None,
                    config: BTreeMap::new(),
                    depends_on_client_roles: Vec::new(),
                },
                HirFlowStep::Subflow {
                    requirement: Requirement::Alternative,
                    alias: format!("{flow_alias} forms"),
                    steps: vec![
                        HirFlowStep::Execution {
                            requirement: Requirement::Required,
                            authenticator_id: "auth-username-password-form".to_string(),
                            config_alias: None,
                            config: BTreeMap::new(),
                            depends_on_client_roles: Vec::new(),
                        },
                        HirFlowStep::Subflow {
                            requirement: Requirement::Conditional,
                            alias: format!("{flow_alias} otp"),
                            steps: vec![
                                HirFlowStep::Execution {
                                    requirement: Requirement::Required,
                                    authenticator_id: "conditional-user-configured".to_string(),
                                    config_alias: None,
                                    config: BTreeMap::new(),
                                    depends_on_client_roles: Vec::new(),
                                },
                                HirFlowStep::Execution {
                                    requirement: Requirement::Required,
                                    authenticator_id: "auth-otp-form".to_string(),
                                    config_alias: None,
                                    config: BTreeMap::new(),
                                    depends_on_client_roles: Vec::new(),
                                },
                            ],
                        },
                    ],
                },
            ],
        },
        HirFlowStep::Subflow {
            requirement: Requirement::Conditional,
            alias: format!("{flow_alias} gate"),
            steps: vec![
                HirFlowStep::Execution {
                    requirement: Requirement::Required,
                    authenticator_id: "conditional-user-role".to_string(),
                    config_alias: Some(format!("{flow_alias}-lacks-access")),
                    config: role_cfg,
                    depends_on_client_roles: vec![(client_id.clone(), access_role)],
                },
                HirFlowStep::Execution {
                    requirement: Requirement::Required,
                    authenticator_id: "deny-access-authenticator".to_string(),
                    config_alias: Some(format!("{flow_alias}-deny")),
                    config: deny_cfg,
                    depends_on_client_roles: Vec::new(),
                },
            ],
        },
    ]
}
