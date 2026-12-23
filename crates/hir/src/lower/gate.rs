//! `access_gate`: who may sign in to which client of a realm.
//!
//! A gate is declared with its realm (groups and roles exist before references to them are
//! resolved) and completed after the IdPs, whose auto-generated broker clients can be gated too.

use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, Span};
use realmspec_syntax::ast::*;

use crate::attrs::{AccessGateAttr, GateOptionAttr};
use crate::ids::*;
use crate::lower::LowerCtx;
use crate::model::*;

/// Keycloak runs a client's browser flow only when the user has a session or logs in locally:
/// a login coming back from an IdP skips it. This flow carries the same gates for that path.
const POST_BROKER_FLOW: &str = "post-broker-gate";

/// Default scopes Keycloak gives a client that does not manage them.
const KEYCLOAK_DEFAULT_SCOPES: [&str; 6] =
    ["web-origins", "acr", "roles", "profile", "basic", "email"];

pub(super) struct AccessGate {
    realm: RealmName,
    enforced: Option<HclExpr>,
    group_prefix: GroupPath,
    all_group: Option<String>,
    flow_template: Option<FlowTemplateDecl>,
    entries: Vec<GatedClient>,
}

struct GatedClient {
    client_id: ClientId,
    client_span: Span,
    app_key: String,
    label: Option<String>,
    always: bool,
    grouped: bool,
    span: Span,
}

fn access_role() -> RoleName {
    RoleName::from("access")
}

fn new_group(path: GroupPath, name: String, parent: Option<GroupPath>, span: Span) -> Group {
    Group {
        path,
        name,
        description: None,
        parent_path: parent,
        roles: Vec::new(),
        hcl_blocks: Vec::new(),
        span,
    }
}

impl LowerCtx {
    /// Parse every `access_gate` and create the groups and `access` roles it brings.
    pub(super) fn declare_access_gates(&mut self, files: &[FileAst]) {
        for item in files.iter().flat_map(|f| &f.items) {
            let TopItem::Realm(realm_decl) = &item.value else {
                continue;
            };
            for ritem in &realm_decl.items {
                if let RealmItem::AccessGate(decl) = ritem {
                    let gate = self.parse_access_gate(&realm_decl.name.value, decl);
                    self.declare_gate_groups_and_roles(&gate, decl.span);
                    self.pending_access_gates.push(gate);
                }
            }
        }
    }

    fn parse_access_gate(&mut self, realm_name: &str, decl: &AccessGateDecl) -> AccessGate {
        let mut gate = AccessGate {
            realm: RealmName::from(realm_name),
            enforced: None,
            group_prefix: GroupPath::from("apps"),
            all_group: Some("all".to_string()),
            flow_template: None,
            entries: Vec::with_capacity(decl.entries.len()),
        };

        for attr in &decl.attrs {
            match AccessGateAttr::from_path(&attr.path) {
                Some(AccessGateAttr::Enforced) => {
                    self.check_bool_var_expr(&attr.value, "`access_gate.enforced`");
                    gate.enforced = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()));
                }
                Some(AccessGateAttr::GroupPrefix) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        gate.group_prefix = GroupPath::from(s);
                    }
                }
                Some(AccessGateAttr::AllGroup) => {
                    gate.all_group = match &attr.value.value {
                        Expr::None => None,
                        _ => self.expect_string_val(&attr.value),
                    };
                }
                Some(AccessGateAttr::FlowTemplate) => {
                    if let Some(name) = self.expect_ident_val(&attr.value, "`flow_template` name") {
                        gate.flow_template = self.flow_templates.get(&name).cloned();
                        if gate.flow_template.is_some() {
                            self.program
                                .symbols
                                .record_ref(&format!("template.flow.{name}"), attr.value.span);
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E101",
                                format!("unknown flow template `{name}` in `access_gate`"),
                                attr.value.span,
                            ));
                        }
                    }
                }
                None => self.warn_unknown_attr(&attr.path, "access_gate", AccessGateAttr::SPECS),
            }
        }

        for entry in &decl.entries {
            let gated = self.parse_gate_entry(entry);
            gate.entries.push(gated);
        }
        gate
    }

    fn parse_gate_entry(&mut self, entry: &GateEntry) -> GatedClient {
        let client_id =
            if entry.client.segments.len() == 2 && entry.client.first() == Some("client") {
                entry.client.segments[1].value.clone()
            } else {
                entry.client.as_dotted()
            };
        let mut gated = GatedClient {
            client_id: ClientId::from(client_id),
            client_span: entry.client.span,
            app_key: entry.app_key.value.clone(),
            label: entry.label.as_ref().map(|l| l.value.clone()),
            always: false,
            grouped: true,
            span: entry.span,
        };
        for opt in &entry.options {
            match GateOptionAttr::from_path(&opt.path) {
                Some(GateOptionAttr::Always) => self.set_bool(&mut gated.always, &opt.value),
                Some(GateOptionAttr::Grouped) => self.set_bool(&mut gated.grouped, &opt.value),
                None => self.warn_unknown_attr(&opt.path, "gate", GateOptionAttr::SPECS),
            }
        }
        gated
    }

    fn declare_gate_groups_and_roles(&mut self, gate: &AccessGate, span: Span) {
        let Some(realm) = self.program.realms.get_mut(&gate.realm) else {
            return;
        };
        let prefix = &gate.group_prefix;
        realm
            .groups
            .entry(prefix.clone())
            .or_insert_with(|| new_group(prefix.clone(), prefix.to_string(), None, span));

        let grouped = gate.entries.iter().filter(|e| e.grouped);
        let app_groups = grouped.clone().map(|e| (&e.app_key, e.span));
        let all_group = gate
            .all_group
            .iter()
            .filter(|_| grouped.clone().next().is_some())
            .map(|name| (name, span));
        for (name, span) in app_groups.chain(all_group) {
            let path = prefix.child(name);
            realm
                .groups
                .entry(path.clone())
                .or_insert_with(|| new_group(path, name.clone(), Some(prefix.clone()), span));
        }

        for entry in &gate.entries {
            if let Some(client) = realm.clients.get_mut(&entry.client_id) {
                client.roles.entry(access_role()).or_insert_with(|| Role {
                    name: access_role(),
                    description: None,
                    composite_roles: Vec::new(),
                    auto_generated: true,
                    span: entry.span,
                });
            }
        }
    }

    pub(super) fn lower_access_gates(&mut self) {
        for gate in std::mem::take(&mut self.pending_access_gates) {
            for entry in &gate.entries {
                self.lower_gate_entry(&gate, entry);
            }
        }
    }

    fn lower_gate_entry(&mut self, gate: &AccessGate, entry: &GatedClient) {
        let realm_name = &gate.realm;
        let client_id = &entry.client_id;
        let Some(client) = self
            .program
            .realms
            .get_mut(realm_name)
            .and_then(|r| r.clients.get_mut(client_id))
        else {
            self.diags.push(Diagnostic::error(
                "E103",
                format!(
                    "`access_gate` references unknown client `{client_id}` in realm `{realm_name}`"
                ),
                entry.client_span,
            ));
            return;
        };
        self.program.symbols.record_ref(
            &format!("realm.{realm_name}.client.{client_id}"),
            entry.client_span,
        );

        let label = entry
            .label
            .clone()
            .or_else(|| client.name.clone())
            .unwrap_or_else(|| entry.app_key.clone());
        let flow_alias = FlowAlias::from(format!("gated-{}", entry.app_key));
        let enforced = gate.enforced.clone().filter(|_| !entry.always);

        // The role may come from a broker IdP, whose description the gate overrides.
        let role = client.roles.entry(access_role()).or_insert_with(|| Role {
            name: access_role(),
            description: None,
            composite_roles: Vec::new(),
            auto_generated: true,
            span: entry.span,
        });
        if role.auto_generated {
            role.description = Some(format!("Allowed to sign in to {label}"));
        }
        client.browser_flow_override = Some(FlowOverride {
            flow_alias: flow_alias.clone(),
            condition: enforced.clone(),
        });

        if entry.grouped {
            self.grant_gate_role_to_groups(gate, entry);
        }

        let required_role = client_id.role_expr(&access_role());
        let steps = match &gate.flow_template {
            Some(tpl) => {
                let params: Vec<String> = tpl.params.iter().map(|p| p.value.clone()).collect();
                let env: HashMap<String, String> = params
                    .iter()
                    .cloned()
                    .zip([required_role.clone(), label.clone()])
                    .collect();
                let expanded = self.expand_flow_steps_for_realm(realm_name, &tpl.steps, &params);
                self.lower_flow_steps(realm_name, &flow_alias, &expanded, &env)
            }
            None => default_gated_flow_steps(&flow_alias, client_id, &label),
        };

        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.flows.insert(
                flow_alias.clone(),
                Flow {
                    alias: flow_alias,
                    description: Some(format!(
                        "Browser login restricted to role {required_role} (managed by realmspec)"
                    )),
                    steps,
                    span: entry.span,
                },
            );
            gate_idp_logins(realm, entry, &label, enforced);
        }
    }

    fn grant_gate_role_to_groups(&mut self, gate: &AccessGate, entry: &GatedClient) {
        let Some(realm) = self.program.realms.get_mut(&gate.realm) else {
            return;
        };
        let role = RoleRef::ClientRole {
            realm: gate.realm.clone(),
            client_id: entry.client_id.clone(),
            name: access_role(),
        };
        for name in std::iter::once(&entry.app_key).chain(&gate.all_group) {
            if let Some(group) = realm.groups.get_mut(&gate.group_prefix.child(name))
                && !group.roles.contains(&role)
            {
                group.roles.push(role.clone());
            }
        }
    }
}

/// Enforce the gate of `entry` after a login through any IdP of the realm.
///
/// The post-broker flow is shared by all clients: a `gate-<app>` client scope, attached to the
/// gated client only, tells which one the user is signing in to.
fn gate_idp_logins(
    realm: &mut Realm,
    entry: &GatedClient,
    label: &str,
    condition: Option<HclExpr>,
) {
    if realm.idps.is_empty() && realm.saml_idps.is_empty() {
        return;
    }
    let post_broker = FlowAlias::from(POST_BROKER_FLOW);
    let idps = realm.idps.values_mut();
    for flow in idps.map(|i| &mut i.post_broker_login_flow).chain(
        realm
            .saml_idps
            .values_mut()
            .map(|i| &mut i.post_broker_login_flow),
    ) {
        *flow = Some(post_broker.clone());
    }

    let scope = ScopeName::from(format!("gate-{}", entry.app_key));
    realm
        .client_scopes
        .entry(scope.clone())
        .or_insert_with(|| ClientScope {
            name: scope.clone(),
            description: Some(format!("Marks {label} in the IdP access gate")),
            consent_screen_text: None,
            include_in_token_scope: false,
            gui_order: None,
            audience_mappers: Vec::new(),
            realm_role_mappers: Vec::new(),
            client_role_mappers: Vec::new(),
            group_mappers: Vec::new(),
            user_attribute_mappers: Vec::new(),
            user_property_mappers: Vec::new(),
            hardcoded_claim_mappers: Vec::new(),
            hcl_blocks: Vec::new(),
            span: entry.span,
        });
    if let Some(client) = realm.clients.get_mut(&entry.client_id) {
        client
            .default_scopes
            .get_or_insert_with(|| KEYCLOAK_DEFAULT_SCOPES.map(ScopeName::from).to_vec())
            .push(scope.clone());
    }

    let alias = format!("{POST_BROKER_FLOW} {}", entry.app_key);
    let mut steps = vec![required_step(
        "conditional-client-scope",
        Some(format!("{alias} scope")),
        [("client_scope", scope.to_string())],
    )];
    steps.extend(deny_without_access(&alias, &entry.client_id, label));
    realm
        .flows
        .entry(post_broker.clone())
        .or_insert_with(|| Flow {
            alias: post_broker,
            description: Some(
                "Access gates after an identity provider login (managed by realmspec)".to_string(),
            ),
            // Keycloak fails a flow whose conditional subflows are all skipped.
            steps: vec![required_step("allow-access-authenticator", None, [])],
            span: entry.span,
        })
        .steps
        .push(HirFlowStep::Subflow {
            requirement: Requirement::Conditional,
            alias,
            condition: condition.filter(|c| !matches!(c, HclExpr::Bool(true))),
            steps,
        });
}

fn execution<const N: usize>(
    requirement: Requirement,
    authenticator_id: &str,
    config_alias: Option<String>,
    config: [(&str, String); N],
) -> HirFlowStep {
    HirFlowStep::Execution {
        requirement,
        authenticator_id: authenticator_id.to_string(),
        config_alias,
        config: config.map(|(k, v)| (k.to_string(), v)).into(),
        depends_on_client_roles: Vec::new(),
    }
}

fn required_step<const N: usize>(
    authenticator_id: &str,
    config_alias: Option<String>,
    config: [(&str, String); N],
) -> HirFlowStep {
    execution(
        Requirement::Required,
        authenticator_id,
        config_alias,
        config,
    )
}

/// Steps of a conditional subflow that turns away a user lacking `<client>.access`.
fn deny_without_access(prefix: &str, client_id: &ClientId, label: &str) -> [HirFlowStep; 2] {
    let role_config = [
        (
            "condUserRole".to_string(),
            client_id.role_expr(&access_role()),
        ),
        ("negate".to_string(), "true".to_string()),
    ];
    [
        HirFlowStep::Execution {
            requirement: Requirement::Required,
            authenticator_id: "conditional-user-role".to_string(),
            config_alias: Some(format!("{prefix}-lacks-access")),
            config: BTreeMap::from(role_config),
            depends_on_client_roles: vec![(client_id.clone(), access_role())],
        },
        required_step(
            "deny-access-authenticator",
            Some(format!("{prefix}-deny")),
            [(
                "denyErrorMessage",
                format!(
                    "Your account does not have access to {label}. Please request access from your administrator."
                ),
            )],
        ),
    ]
}

fn default_gated_flow_steps(
    flow_alias: &FlowAlias,
    client_id: &ClientId,
    label: &str,
) -> Vec<HirFlowStep> {
    let alternative = |id: &str| execution(Requirement::Alternative, id, None, []);
    let subflow = |requirement, name: &str, steps| HirFlowStep::Subflow {
        requirement,
        alias: format!("{flow_alias} {name}"),
        condition: None,
        steps,
    };
    let otp = subflow(
        Requirement::Conditional,
        "otp",
        vec![
            required_step("conditional-user-configured", None, []),
            required_step("auth-otp-form", None, []),
        ],
    );
    let forms = subflow(
        Requirement::Alternative,
        "forms",
        vec![required_step("auth-username-password-form", None, []), otp],
    );
    vec![
        subflow(
            Requirement::Required,
            "auth",
            vec![
                alternative("auth-cookie"),
                alternative("identity-provider-redirector"),
                forms,
            ],
        ),
        subflow(
            Requirement::Conditional,
            "gate",
            deny_without_access(flow_alias, client_id, label).into(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use realmspec_source::FileId;
    use realmspec_syntax::parse_source;

    use super::*;
    use crate::lower;

    fn lower_realm(enforced: &str, idp: &str) -> Realm {
        let src = format!(
            r#"
var corp_secret: secret
var on: bool = false
extern idp corp : oidc {{
  issuer = "https://sso.acme.example"
  client_id = "apps"
  secret = var.corp_secret
  group "family"
}}
realm "r" {{
  client "wiki" : spa {{ redirect = ["https://wiki.acme.example/cb"] }}
  client "admin" : spa {{ redirect = ["https://admin.acme.example/cb"] }}
  group "staff" {{ roles = [client.wiki.access] }}
  user "carol" {{ email = "carol@acme.example"  groups = [group.apps.wiki, group.apps.all] }}
  access_gate {{
    enforced = {enforced}
    gate client.wiki as "wiki"
    gate client.admin as "admin" {{ always = true }}
  }}
  {idp}
}}
"#
        );
        let parsed = parse_source(FileId(0), &src);
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let mut result = lower(&[parsed.ast]);
        assert!(
            !result.diagnostics.has_errors(),
            "{:?}",
            result.diagnostics.items()
        );
        result.program.realms.remove("r").expect("realm lowered")
    }

    const CORP: &str =
        "idp from extern.idp.corp { map extern.idp.corp.group.family -> group.apps.wiki }";

    fn post_broker_conditions(realm: &Realm) -> Vec<bool> {
        let steps = &realm.flows[POST_BROKER_FLOW].steps;
        assert!(matches!(
            &steps[0],
            HirFlowStep::Execution { authenticator_id, .. }
                if authenticator_id == "allow-access-authenticator"
        ));
        steps[1..]
            .iter()
            .map(|s| {
                matches!(
                    s,
                    HirFlowStep::Subflow {
                        condition: Some(_),
                        ..
                    }
                )
            })
            .collect()
    }

    #[test]
    fn gate_groups_and_roles_are_referenceable() {
        let realm = lower_realm("true", CORP);
        let user = &realm.users["carol"];
        assert_eq!(user.groups.len(), 2);
        assert_eq!(realm.groups["staff"].roles.len(), 1);
        assert_eq!(realm.groups["apps/wiki"].roles.len(), 1);
        assert_eq!(realm.groups["apps/all"].roles.len(), 2);
        assert_eq!(
            realm.clients["wiki"].roles["access"].description.as_deref(),
            Some("Allowed to sign in to wiki")
        );
    }

    #[test]
    fn an_idp_login_goes_through_the_gates() {
        let realm = lower_realm("true", CORP);
        let flow = realm.idps["corp"].post_broker_login_flow.as_ref();
        assert_eq!(flow.map(FlowAlias::as_str), Some(POST_BROKER_FLOW));
        assert_eq!(post_broker_conditions(&realm), [false, false]);
        for app in ["wiki", "admin"] {
            let scope = format!("gate-{app}");
            assert!(realm.client_scopes.contains_key(scope.as_str()));
            let scopes = realm.clients[app].default_scopes.as_ref().expect("scopes");
            assert!(scopes.iter().any(|s| s.as_str() == scope));
        }
    }

    #[test]
    fn enforcement_condition_spares_the_always_gates() {
        let realm = lower_realm("var.on", CORP);
        let mut by_app = post_broker_conditions(&realm);
        by_app.sort_unstable();
        assert_eq!(by_app, [false, true]);
    }

    #[test]
    fn a_realm_without_idp_has_no_post_broker_flow() {
        let realm = lower_realm("true", "");
        assert!(!realm.flows.contains_key(POST_BROKER_FLOW));
        assert!(realm.client_scopes.is_empty());
    }
}
