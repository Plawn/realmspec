use realmspec_source::Diagnostic;
use realmspec_syntax::ast::*;

use crate::attrs::{FlowBindingAttr, RealmAttr, ThemeAttr, TokenAttr};
use crate::ids::*;
use crate::lower::{LowerCtx, extract_group_path_from_ref};
use crate::model::*;

impl LowerCtx {
    pub(super) fn lower_realms(&mut self, files: &[FileAst]) {
        for file in files {
            for item in &file.items {
                if let TopItem::Realm(r) = &item.value {
                    self.lower_realm_decl(r);
                }
            }
        }
        // Gate groups and roles exist before any reference to them is resolved.
        self.declare_access_gates(files);

        // Resolve deferred group roles & client flow bindings
        let pending_roles = std::mem::take(&mut self.pending_group_roles);
        for (realm_name, group_path, role_expr) in pending_roles {
            if let Some(role_ref) = self.resolve_role_ref(&realm_name, &role_expr) {
                self.register_builtin_if_needed(&role_ref);
                if let Some(r) = self.program.realms.get_mut(&realm_name) {
                    if let Some(g) = r.groups.get_mut(&group_path) {
                        g.roles.push(role_ref);
                    }
                }
            }
        }

        // Resolve deferred composite roles, default roles/groups, service account roles, scope mappings
        let pending_composites = std::mem::take(&mut self.pending_composite_roles);
        for (realm_name, opt_cid, role_name, child_expr) in pending_composites {
            if let Some(role_ref) = self.resolve_role_ref(&realm_name, &child_expr) {
                self.register_builtin_if_needed(&role_ref);
                if let Some(r) = self.program.realms.get_mut(&realm_name) {
                    let target_role = match opt_cid {
                        Some(cid) => r
                            .clients
                            .get_mut(&cid)
                            .and_then(|c| c.roles.get_mut(&role_name)),
                        None => r.roles.get_mut(&role_name),
                    };
                    if let Some(role) = target_role {
                        role.composite_roles.push(role_ref);
                    }
                }
            }
        }

        let pending_def_roles = std::mem::take(&mut self.pending_default_roles);
        for (realm_name, role_expr) in pending_def_roles {
            if let Some(role_ref) = self.resolve_role_ref(&realm_name, &role_expr) {
                self.register_builtin_if_needed(&role_ref);
                if let Some(r) = self.program.realms.get_mut(&realm_name) {
                    r.default_roles.push(role_ref);
                }
            }
        }

        let pending_def_groups = std::mem::take(&mut self.pending_default_groups);
        for (realm_name, grp_expr) in pending_def_groups {
            if let Expr::Path(p) = &grp_expr.value {
                let gpath = extract_group_path_from_ref(p, &realm_name);
                let exists = self
                    .program
                    .realms
                    .get(&realm_name)
                    .is_some_and(|r| r.groups.contains_key(gpath.as_str()));
                if !exists {
                    self.diags.push(Diagnostic::error(
                        "E103",
                        format!(
                            "unknown group `{gpath}` in `default_groups` of realm `{realm_name}`"
                        ),
                        p.span,
                    ));
                } else {
                    self.program
                        .symbols
                        .record_ref(&format!("realm.{realm_name}.group.{gpath}"), p.span);
                    if let Some(r) = self.program.realms.get_mut(&realm_name) {
                        r.default_groups.push(GroupPath::from(gpath));
                    }
                }
            } else {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "`default_groups` entries must be group references (e.g. `group.users`)",
                    grp_expr.span,
                ));
            }
        }

        let pending_sa = std::mem::take(&mut self.pending_sa_roles);
        for (realm_name, client_id, role_expr) in pending_sa {
            if let Some(role_ref) = self.resolve_role_ref(&realm_name, &role_expr) {
                self.register_builtin_if_needed(&role_ref);
                if let Some(r) = self.program.realms.get_mut(&realm_name) {
                    if let Some(c) = r.clients.get_mut(&client_id) {
                        c.service_account_roles.push(role_ref);
                    }
                }
            }
        }

        let pending_sm = std::mem::take(&mut self.pending_scope_mappings);
        for (realm_name, client_id, role_expr) in pending_sm {
            if let Some(role_ref) = self.resolve_role_ref(&realm_name, &role_expr) {
                self.register_builtin_if_needed(&role_ref);
                if let Some(r) = self.program.realms.get_mut(&realm_name) {
                    if let Some(c) = r.clients.get_mut(&client_id) {
                        c.scope_mappings.push(role_ref);
                    }
                }
            }
        }

        let pending_flows = std::mem::take(&mut self.pending_client_flows);
        for (realm_name, client_id, flow_path) in pending_flows {
            let flow_alias = if flow_path.segments.len() == 2 && flow_path.first() == Some("flow") {
                flow_path.segments[1].value.clone()
            } else {
                flow_path.as_dotted()
            };
            let exists = self
                .program
                .realms
                .get(&realm_name)
                .is_some_and(|r| r.flows.contains_key(flow_alias.as_str()));
            if !exists {
                self.diags.push(Diagnostic::error(
                    "E103",
                    format!("unknown flow `{flow_alias}` in realm `{realm_name}`"),
                    flow_path.span,
                ));
            } else {
                self.program.symbols.record_ref(
                    &format!("realm.{realm_name}.flow.{flow_alias}"),
                    flow_path.span,
                );
                if let Some(r) = self.program.realms.get_mut(&realm_name) {
                    if let Some(c) = r.clients.get_mut(&client_id) {
                        c.browser_flow_override = Some(FlowOverride {
                            flow_alias: FlowAlias::from(flow_alias),
                            condition: None,
                        });
                    }
                }
            }
        }

        let pending_bindings = std::mem::take(&mut self.pending_realm_flow_bindings);
        for (realm_name, slot, expr) in pending_bindings {
            let target = match &expr.value {
                Expr::String(s) => FlowBindingTarget::BuiltinAlias(s.clone()),
                Expr::Path(p) => {
                    let alias = if p.segments.len() == 2 && p.first() == Some("flow") {
                        p.segments[1].value.clone()
                    } else {
                        p.as_dotted()
                    };
                    let exists = self
                        .program
                        .realms
                        .get(&realm_name)
                        .is_some_and(|r| r.flows.contains_key(alias.as_str()));
                    if !exists {
                        self.diags.push(Diagnostic::error(
                            "E103",
                            format!(
                                "unknown flow `{alias}` in `flow_bindings` of realm `{realm_name}`"
                            ),
                            p.span,
                        ));
                        continue;
                    }
                    self.program
                        .symbols
                        .record_ref(&format!("realm.{realm_name}.flow.{alias}"), p.span);
                    FlowBindingTarget::DeclaredFlow(FlowAlias::from(alias))
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        "flow binding must be `flow.<alias>` or a built-in flow alias string",
                        expr.span,
                    ));
                    continue;
                }
            };
            if let Some(r) = self.program.realms.get_mut(&realm_name) {
                let fb = r.flow_bindings.get_or_insert_with(FlowBindings::default);
                match slot {
                    FlowBindingAttr::Browser => fb.browser_flow = Some(target),
                    FlowBindingAttr::Registration => fb.registration_flow = Some(target),
                    FlowBindingAttr::DirectGrant => fb.direct_grant_flow = Some(target),
                    FlowBindingAttr::ResetCredentials => fb.reset_credentials_flow = Some(target),
                    FlowBindingAttr::ClientAuth => fb.client_authentication_flow = Some(target),
                    FlowBindingAttr::DockerAuth => fb.docker_authentication_flow = Some(target),
                    FlowBindingAttr::FirstBrokerLogin => fb.first_broker_login_flow = Some(target),
                }
            }
        }
        let pending_user_roles = std::mem::take(&mut self.pending_user_roles);
        for (realm_name, username, role_expr) in pending_user_roles {
            if let Some(role_ref) = self.resolve_role_ref(&realm_name, &role_expr) {
                self.register_builtin_if_needed(&role_ref);
                if let Some(u) = self
                    .program
                    .realms
                    .get_mut(&realm_name)
                    .and_then(|r| r.users.get_mut(&username))
                {
                    u.roles.push(role_ref);
                }
            }
        }

        let pending_user_groups = std::mem::take(&mut self.pending_user_groups);
        for (realm_name, username, grp_expr) in pending_user_groups {
            if let Expr::Path(p) = &grp_expr.value {
                let gpath = extract_group_path_from_ref(p, &realm_name);
                let exists = self
                    .program
                    .realms
                    .get(&realm_name)
                    .is_some_and(|r| r.groups.contains_key(gpath.as_str()));
                if !exists {
                    self.diags.push(Diagnostic::error(
                        "E103",
                        format!(
                            "unknown group `{gpath}` on user `{username}` in realm `{realm_name}`"
                        ),
                        p.span,
                    ));
                } else {
                    self.program
                        .symbols
                        .record_ref(&format!("realm.{realm_name}.group.{gpath}"), p.span);
                    if let Some(u) = self
                        .program
                        .realms
                        .get_mut(&realm_name)
                        .and_then(|r| r.users.get_mut(&username))
                    {
                        u.groups.push(GroupPath::from(gpath));
                    }
                }
            } else {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "user `groups` entries must be group references (e.g. `group.admins`)",
                    grp_expr.span,
                ));
            }
        }

        let pending_authz = std::mem::take(&mut self.pending_authz_policy_roles);
        for (realm_name, client_id, pol_idx, role_expr) in pending_authz {
            if let Some(role_ref) = self.resolve_role_ref(&realm_name, &role_expr) {
                self.register_builtin_if_needed(&role_ref);
                if let Some(pol) = self
                    .program
                    .realms
                    .get_mut(&realm_name)
                    .and_then(|r| r.clients.get_mut(&client_id))
                    .and_then(|c| c.authorization.as_mut())
                    .and_then(|a| a.role_policies.get_mut(pol_idx))
                {
                    pol.roles.push(role_ref);
                }
            }
        }

        // Apply realm-level `client_secrets = var.<map>` convention to all user-declared
        // confidential OIDC clients that did not specify an explicit `secret` (before auto-brokers
        // are generated in `lower_cross_realm_idps`).
        self.apply_realm_client_secrets();
    }

    fn apply_realm_client_secrets(&mut self) {
        let realm_vars: Vec<(RealmName, VarName)> = self
            .program
            .realms
            .iter()
            .filter_map(|(rn, r)| {
                r.client_secrets_var
                    .as_ref()
                    .map(|vn| (rn.clone(), vn.clone()))
            })
            .collect();

        for (realm_name, var_name) in realm_vars {
            let mut assigned_ids: Vec<String> = Vec::new();
            if let Some(realm) = self.program.realms.get_mut(&realm_name) {
                for client in realm.clients.values_mut() {
                    if !client.public
                        && !client.is_broker
                        && client.secret.is_none()
                        && (client.standard_flow || client.service_accounts)
                    {
                        client.secret = Some(HclExpr::VarIndex {
                            var: var_name.clone(),
                            index: Box::new(HclExpr::String(client.id.to_string())),
                        });
                        assigned_ids.push(client.id.to_string());
                    }
                }
            }
            if let Some(tf_var) = self.program.variables.get_mut(&var_name) {
                for cid in assigned_ids {
                    tf_var.required_keys.insert(cid);
                }
            }
        }
    }

    fn lower_realm_decl(&mut self, decl: &RealmDecl) {
        let name = decl.name.value.clone();
        let is_new = !self.program.realms.contains_key(name.as_str());
        if is_new {
            self.program
                .symbols
                .define(SymbolKind::Realm, format!("realm.{name}"), decl.name.span);
            let mut realm = Realm::new(name.clone(), decl.span);
            if let Some(local_lets) = self.realm_local_lets.get(&name) {
                realm.lets = local_lets.clone();
            }
            self.program
                .realms
                .insert(RealmName::from(name.clone()), realm);
        }

        // Apply templates first (recursively supporting `template realm foo : bar`)
        for tpl_ref in &decl.templates {
            let mut visited = Vec::new();
            self.apply_realm_template(&name, tpl_ref, &mut visited);
        }

        for item in &decl.items {
            self.apply_realm_item(&name, item);
        }
    }

    fn apply_realm_template(
        &mut self,
        realm_name: &str,
        tpl_ref: &realmspec_source::Spanned<String>,
        visited: &mut Vec<String>,
    ) {
        if visited.contains(&tpl_ref.value) {
            self.diags.push(Diagnostic::error(
                "E112",
                format!(
                    "cyclic realm template inheritance involving `{}`",
                    tpl_ref.value
                ),
                tpl_ref.span,
            ));
            return;
        }
        let Some(tpl) = self.realm_templates.get(&tpl_ref.value).cloned() else {
            self.diags.push(Diagnostic::error(
                "E101",
                format!("unknown realm template `{}`", tpl_ref.value),
                tpl_ref.span,
            ));
            return;
        };
        self.program
            .symbols
            .record_ref(&format!("template.realm.{}", tpl_ref.value), tpl_ref.span);
        visited.push(tpl_ref.value.clone());
        for base in &tpl.bases {
            self.apply_realm_template(realm_name, base, visited);
        }
        let expanded_items = self.expand_realm_items_for_realm(realm_name, &tpl.items);
        for item in &expanded_items {
            self.apply_realm_item(realm_name, item);
        }
        visited.pop();
    }

    fn apply_realm_item(&mut self, realm_name: &str, item: &RealmItem) {
        match item {
            RealmItem::Let(_) => {}
            RealmItem::Attr(attr) => self.apply_realm_attr(realm_name, attr),
            RealmItem::Section { kind, block } => {
                self.lower_realm_section(realm_name, *kind, block)
            }
            RealmItem::Roles(block) => {
                for r in &block.roles {
                    let role_name = r.name.value.clone();
                    self.program.symbols.define_with_doc(
                        SymbolKind::RealmRole,
                        format!("realm.{realm_name}.role.{role_name}"),
                        r.name.span,
                        r.description.as_ref().map(|d| d.value.clone()),
                    );
                    if let Some(realm) = self.program.realms.get_mut(realm_name) {
                        let rname = RoleName::from(role_name.clone());
                        let new_desc = r.description.as_ref().map(|d| d.value.clone());
                        realm
                            .roles
                            .entry(rname.clone())
                            .and_modify(|existing| {
                                if let Some(desc) = &new_desc {
                                    existing.description = Some(desc.clone());
                                }
                                existing.auto_generated = false;
                                existing.span = r.span;
                            })
                            .or_insert_with(|| Role {
                                name: rname,
                                description: new_desc,
                                composite_roles: Vec::new(),
                                auto_generated: false,
                                span: r.span,
                            });
                    }
                    for comp in &r.composite {
                        self.pending_composite_roles.push((
                            RealmName::from(realm_name),
                            None,
                            RoleName::from(role_name.clone()),
                            comp.clone(),
                        ));
                    }
                }
            }
            RealmItem::Group(group) => self.lower_group(realm_name, None, group),
            RealmItem::Client(client) => self.lower_client(realm_name, client),
            RealmItem::ClientScope(scope) => self.lower_client_scope(realm_name, scope),
            RealmItem::Flow(flow) => self.lower_flow(realm_name, flow),
            RealmItem::RequiredAction(ra) => self.lower_required_action(realm_name, ra),
            RealmItem::UserProfile(up) => self.lower_user_profile(realm_name, up),
            RealmItem::Localization(loc) => self.lower_localization(realm_name, loc),
            RealmItem::Organization(org) => self.lower_organization(realm_name, org),
            RealmItem::Ldap(ldap) => self.lower_ldap(realm_name, ldap),
            RealmItem::User(u) => self.lower_user(realm_name, u),
            // AccessGate and Idp are lowered in second pass after all realms/clients/groups exist
            RealmItem::AccessGate(_) | RealmItem::Idp(_) => {}
            RealmItem::Moved(m) => {
                if let Some(mb) = self.lower_moved_block(m) {
                    if let Some(realm) = self.program.realms.get_mut(realm_name) {
                        realm.moved_blocks.push(mb);
                    }
                }
            }
            RealmItem::Import(m) => {
                if let Some(ib) = self.lower_import_block(m) {
                    if let Some(realm) = self.program.realms.get_mut(realm_name) {
                        realm.import_blocks.push(ib);
                    }
                }
            }
            RealmItem::Hcl(snippet) => {
                if let Some(realm) = self.program.realms.get_mut(realm_name) {
                    realm.hcl_blocks.push(snippet.value.clone());
                }
            }
            RealmItem::HclResource(body) => {
                if let Some(realm) = self.program.realms.get_mut(realm_name) {
                    realm.hcl_resources.push(body.value.clone());
                }
            }
        }
    }

    fn lower_realm_section(
        &mut self,
        realm_name: &str,
        kind: RealmSectionKind,
        block: &BlockAttrs,
    ) {
        match kind {
            RealmSectionKind::Tokens => {
                for attr in &block.attrs {
                    match TokenAttr::from_path(&attr.path) {
                        Some(key) => {
                            if let (Some(d), Some(realm)) = (
                                self.expect_duration_str(&attr.value),
                                self.program.realms.get_mut(realm_name),
                            ) {
                                match key {
                                    TokenAttr::Access => realm.access_token_lifespan = Some(d),
                                    TokenAttr::SessionIdle => {
                                        realm.sso_session_idle_timeout = Some(d)
                                    }
                                    TokenAttr::SessionMax => {
                                        realm.sso_session_max_lifespan = Some(d)
                                    }
                                }
                            }
                        }
                        None => self.warn_unknown_attr(&attr.path, "tokens", TokenAttr::SPECS),
                    }
                }
            }
            RealmSectionKind::Themes => {
                for attr in &block.attrs {
                    match ThemeAttr::from_path(&attr.path) {
                        Some(key) => {
                            let val = match &attr.value.value {
                                Expr::None => None,
                                _ => self.expect_string_val(&attr.value),
                            };
                            if let Some(realm) = self.program.realms.get_mut(realm_name) {
                                match key {
                                    ThemeAttr::Login => realm.login_theme = val,
                                    ThemeAttr::Account => realm.account_theme = val,
                                    ThemeAttr::Email => realm.email_theme = val,
                                }
                            }
                        }
                        None => self.warn_unknown_attr(&attr.path, "themes", ThemeAttr::SPECS),
                    }
                }
            }
            RealmSectionKind::FlowBindings => {
                for attr in &block.attrs {
                    match FlowBindingAttr::from_path(&attr.path) {
                        Some(slot) => self.pending_realm_flow_bindings.push((
                            RealmName::from(realm_name),
                            slot,
                            attr.value.clone(),
                        )),
                        None => self.warn_unknown_attr(
                            &attr.path,
                            "flow_bindings",
                            FlowBindingAttr::SPECS,
                        ),
                    }
                }
            }
            RealmSectionKind::Smtp => self.lower_smtp(realm_name, block),
            RealmSectionKind::PasswordPolicy => self.lower_password_policy(realm_name, block),
            RealmSectionKind::OtpPolicy => self.lower_otp_policy(realm_name, block),
            RealmSectionKind::BruteForce => self.lower_brute_force(realm_name, block),
            RealmSectionKind::WebAuthn => self.lower_webauthn(realm_name, false, block),
            RealmSectionKind::WebAuthnPasswordless => self.lower_webauthn(realm_name, true, block),
            RealmSectionKind::Events => self.lower_events(realm_name, block),
        }
    }

    fn set_realm_bool(
        &mut self,
        realm_name: &str,
        expr: &realmspec_source::Spanned<Expr>,
        apply: impl FnOnce(&mut Realm, bool),
    ) {
        if let Some(b) = self.expect_bool_val(expr) {
            if let Some(r) = self.program.realms.get_mut(realm_name) {
                apply(r, b);
            }
        }
    }

    fn apply_realm_attr(&mut self, realm_name: &str, attr: &Attr) {
        match RealmAttr::from_path(&attr.path) {
            Some(RealmAttr::DisplayName) => {
                if let Some(s) = self.expect_string_val(&attr.value) {
                    if let Some(r) = self.program.realms.get_mut(realm_name) {
                        r.display_name = Some(s);
                    }
                }
            }
            Some(RealmAttr::Enabled) => {
                self.set_realm_bool(realm_name, &attr.value, |r, b| r.enabled = b)
            }
            Some(RealmAttr::Registration) => {
                self.set_realm_bool(realm_name, &attr.value, |r, b| r.registration_allowed = b)
            }
            Some(RealmAttr::ResetPassword) => {
                self.set_realm_bool(realm_name, &attr.value, |r, b| r.reset_password_allowed = b)
            }
            Some(RealmAttr::LoginWithEmail) => {
                self.set_realm_bool(realm_name, &attr.value, |r, b| {
                    r.login_with_email_allowed = b
                })
            }
            Some(RealmAttr::DuplicateEmails) => {
                self.set_realm_bool(realm_name, &attr.value, |r, b| {
                    r.duplicate_emails_allowed = b
                })
            }
            Some(RealmAttr::RememberMe) => {
                self.set_realm_bool(realm_name, &attr.value, |r, b| r.remember_me = b)
            }
            Some(RealmAttr::VerifyEmail) => {
                self.set_realm_bool(realm_name, &attr.value, |r, b| r.verify_email = b)
            }
            Some(RealmAttr::EditUsername) => {
                self.set_realm_bool(realm_name, &attr.value, |r, b| r.edit_username_allowed = b)
            }
            Some(RealmAttr::Ssl) => {
                if let Some(s) =
                    self.expect_enum_val(&attr.value, "ssl", &["external", "all", "none"])
                    && let Some(r) = self.program.realms.get_mut(realm_name)
                {
                    r.ssl_required = s;
                }
            }
            Some(RealmAttr::Signature) => {
                if let Some(s) = self.expect_ident_val(&attr.value, "`signature` (e.g. `RS256`)") {
                    if let Some(r) = self.program.realms.get_mut(realm_name) {
                        r.default_signature_algorithm = Some(s);
                    }
                }
            }
            Some(RealmAttr::Theme) => {
                let theme = match &attr.value.value {
                    Expr::None => None,
                    _ => self.expect_string_val(&attr.value),
                };
                if let Some(r) = self.program.realms.get_mut(realm_name) {
                    r.login_theme = theme.clone();
                    r.account_theme = theme.clone();
                    r.email_theme = theme;
                }
            }
            Some(RealmAttr::DefaultRoles) => {
                if let Expr::List(items) = &attr.value.value {
                    for it in items {
                        self.pending_default_roles
                            .push((RealmName::from(realm_name), it.clone()));
                    }
                } else {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        "`default_roles` must be a list of role references",
                        attr.value.span,
                    ));
                }
            }
            Some(RealmAttr::DefaultGroups) => {
                if let Expr::List(items) = &attr.value.value {
                    for it in items {
                        self.pending_default_groups
                            .push((RealmName::from(realm_name), it.clone()));
                    }
                } else {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        "`default_groups` must be a list of group references",
                        attr.value.span,
                    ));
                }
            }
            Some(RealmAttr::ClientSecrets) => {
                if let Expr::Path(p) = &attr.value.value
                    && p.segments.len() == 2
                    && p.first() == Some("var")
                {
                    let vname = &p.segments[1].value;
                    if let Some(tf_var) = self.program.variables.get(vname.as_str()) {
                        self.program
                            .symbols
                            .record_ref(&format!("var.{vname}"), p.span);
                        let is_secret_map = matches!(
                            &tf_var.var_type,
                            VarType::Map(inner) if matches!(inner.as_ref(), VarType::Secret | VarType::Any)
                        ) || matches!(tf_var.var_type, VarType::Any);
                        if !is_secret_map {
                            self.diags.push(
                                Diagnostic::error(
                                    "E105",
                                    format!(
                                        "`client_secrets` requires a `map(secret)` variable, but `var.{vname}` has type `{}`",
                                        tf_var.var_type
                                    ),
                                    attr.value.span,
                                )
                                .with_help(format!("declare `var {vname}: map(secret)`")),
                            );
                        } else if let Some(r) = self.program.realms.get_mut(realm_name) {
                            r.client_secrets_var = Some(VarName::from(vname.clone()));
                        }
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E103",
                            format!("undeclared variable `var.{vname}`"),
                            p.span,
                        ));
                    }
                } else {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        "`client_secrets` must reference a `map(secret)` variable (e.g. `client_secrets = var.client_secrets`)",
                        attr.value.span,
                    ));
                }
            }
            None => self.warn_unknown_attr(
                &attr.path,
                &format!("realm `{realm_name}`"),
                RealmAttr::SPECS,
            ),
        }
    }

    fn lower_group(&mut self, realm_name: &str, parent_path: Option<&GroupPath>, decl: &GroupDecl) {
        let path = match parent_path {
            Some(p) => p.child(&decl.name.value),
            None => GroupPath::from(decl.name.value.clone()),
        };
        let mut description = None;
        if let Some(desc_expr) = &decl.description {
            if let Some(s) = self.expect_string_val(desc_expr) {
                description = Some(s);
            }
        }
        let symbol_doc = description.clone().or_else(|| decl.doc.clone());
        self.program.symbols.define_with_doc(
            SymbolKind::Group,
            format!("realm.{realm_name}.group.{path}"),
            decl.name.span,
            symbol_doc,
        );
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            let extra_hcl: Vec<String> = decl.hcl_blocks.iter().map(|s| s.value.clone()).collect();
            realm
                .groups
                .entry(path.clone())
                .and_modify(|existing| {
                    if let Some(d) = &description {
                        existing.description = Some(d.clone());
                    }
                    existing.hcl_blocks.extend(extra_hcl.clone());
                    existing.span = decl.span;
                })
                .or_insert_with(|| Group {
                    path: path.clone(),
                    name: decl.name.value.clone(),
                    description,
                    parent_path: parent_path.cloned(),
                    roles: Vec::new(),
                    hcl_blocks: extra_hcl,
                    span: decl.span,
                });
        }
        for role_expr in &decl.roles {
            self.pending_group_roles.push((
                RealmName::from(realm_name),
                path.clone(),
                role_expr.clone(),
            ));
        }
        for child in &decl.children {
            self.lower_group(realm_name, Some(&path), child);
        }
    }
}
