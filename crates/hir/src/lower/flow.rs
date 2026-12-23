use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, Spanned};
use realmspec_syntax::ast::*;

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

    pub(super) fn lower_flow_steps(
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
                        condition: None,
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
}
