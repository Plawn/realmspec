use std::collections::HashMap;

use realmspec_source::Diagnostic;
use realmspec_syntax::ast::*;

use crate::attrs::{ClientAttr, ClientScopeAttr};
use crate::catalogue::extract_origin;
use crate::ids::*;
use crate::lower::LowerCtx;
use crate::model::*;

impl LowerCtx {
    pub(super) fn lower_client(&mut self, realm_name: &str, decl: &ClientDecl) {
        if decl.bases.iter().any(|b| b.value == "saml") {
            self.lower_saml_client(realm_name, decl);
            return;
        }
        let client_id = decl.id.value.clone();
        self.program.symbols.define(
            SymbolKind::Client,
            format!("realm.{realm_name}.client.{client_id}"),
            decl.id.span,
        );

        let mut client = Client::new(client_id.clone(), decl.span);

        // Apply built-in archetypes and user-defined `template client` bases in order
        for base in &decl.bases {
            let mut visited = Vec::new();
            self.apply_client_base(realm_name, &mut client, base, &mut visited);
        }

        // A `///` doc comment on the client overrides any template `description`,
        // and an explicit `description = "..."` inside `decl.items` overrides both.
        if let Some(doc) = &decl.doc {
            client.description = Some(doc.clone());
        }

        for item in &decl.items {
            self.apply_client_item(realm_name, &mut client, item);
        }

        // Auto-derive web_origins from redirect_uris if not explicitly overwritten
        if !client.web_origins_explicit {
            let mut derived = Vec::new();
            for uri in &client.redirect_uris {
                if let Some(orig) = extract_origin(uri) {
                    if !derived.contains(&orig) {
                        derived.push(orig);
                    }
                }
            }
            for orig in &client.web_origins {
                if !derived.contains(orig) {
                    derived.push(orig.clone());
                }
            }
            client.web_origins = derived;
        }

        let client_doc = format!(
            "{} OIDC client `{}`{}",
            if client.public {
                "Public"
            } else {
                "Confidential"
            },
            client.id,
            client
                .name
                .as_deref()
                .filter(|n| !n.is_empty())
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        );
        self.program.symbols.set_doc(
            &format!("realm.{realm_name}.client.{client_id}"),
            client_doc,
        );

        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.clients.insert(ClientId::from(client_id), client);
        }
    }

    pub(super) fn lower_client_scope(&mut self, realm_name: &str, decl: &ClientScopeDecl) {
        let name = decl.name.value.clone();
        let mut scope = ClientScope {
            name: ScopeName::from(name.clone()),
            description: decl.doc.clone(),
            consent_screen_text: None,
            include_in_token_scope: true,
            gui_order: None,
            audience_mappers: Vec::new(),
            realm_role_mappers: Vec::new(),
            client_role_mappers: Vec::new(),
            group_mappers: Vec::new(),
            user_attribute_mappers: Vec::new(),
            user_property_mappers: Vec::new(),
            hardcoded_claim_mappers: Vec::new(),
            hcl_blocks: Vec::new(),
            span: decl.span,
        };

        for item in &decl.items {
            match item {
                ClientItem::Attr(attr) => match ClientScopeAttr::from_path(&attr.path) {
                    Some(ClientScopeAttr::Description) => {
                        scope.description = self.expect_string_val(&attr.value)
                    }
                    Some(ClientScopeAttr::ConsentScreenText) => {
                        scope.consent_screen_text = self.expect_string_val(&attr.value)
                    }
                    Some(ClientScopeAttr::IncludeInTokenScope) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            scope.include_in_token_scope = b;
                        }
                    }
                    Some(ClientScopeAttr::GuiOrder) => {
                        if let Expr::Int(i) = attr.value.value {
                            scope.gui_order = Some(i);
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                "`gui_order` must be an integer",
                                attr.value.span,
                            ));
                        }
                    }
                    Some(ClientScopeAttr::Audience) => match &attr.value.value {
                        Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("client") => {
                            let target = p.segments[1].value.clone();
                            scope.audience_mappers.push(AudienceMapper {
                                name: format!("{target}-audience"),
                                included_client_audience: Some(ClientId::from(target)),
                                included_custom_audience: None,
                                add_to_access_token: true,
                                add_to_id_token: false,
                            });
                        }
                        Expr::String(custom) => {
                            scope.audience_mappers.push(AudienceMapper {
                                name: format!("{name}-audience"),
                                included_client_audience: None,
                                included_custom_audience: Some(custom.clone()),
                                add_to_access_token: true,
                                add_to_id_token: false,
                            });
                        }
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E108",
                                "`audience` in a `client_scope` must be `client.<id>` or a custom audience string",
                                attr.value.span,
                            ));
                        }
                    },
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("client_scope `{name}`"),
                        ClientScopeAttr::SPECS,
                    ),
                },
                ClientItem::Map(m) => {
                    self.lower_protocol_mapper(
                        realm_name,
                        m,
                        &mut scope.realm_role_mappers,
                        &mut scope.client_role_mappers,
                        &mut scope.group_mappers,
                        &mut scope.user_attribute_mappers,
                        &mut scope.user_property_mappers,
                        &mut scope.hardcoded_claim_mappers,
                    );
                }
                ClientItem::Hcl(snippet) => scope.hcl_blocks.push(snippet.value.clone()),
                ClientItem::Roles(r) => {
                    self.diags.push(Diagnostic::error(
                        "E106",
                        "`roles` blocks are not supported inside `client_scope`",
                        r.span,
                    ));
                }
                ClientItem::Authorization(a) => {
                    self.diags.push(Diagnostic::error(
                        "E106",
                        "`authorization` blocks are not supported inside `client_scope`",
                        a.span,
                    ));
                }
            }
        }

        self.program.symbols.define_with_doc(
            SymbolKind::ClientScope,
            format!("realm.{realm_name}.client_scope.{name}"),
            decl.name.span,
            scope.description.clone(),
        );
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.client_scopes.insert(ScopeName::from(name), scope);
        }
    }

    fn apply_client_base(
        &mut self,
        realm_name: &str,
        client: &mut Client,
        base: &realmspec_source::Spanned<String>,
        visited: &mut Vec<String>,
    ) {
        match base.value.as_str() {
            "web" => {
                client.public = false;
                client.standard_flow = true;
                client.post_logout_redirect_uris = vec!["+".to_string()];
                client.default_scopes = Some(vec![
                    "web-origins".into(),
                    "acr".into(),
                    "roles".into(),
                    "profile".into(),
                    "basic".into(),
                    "email".into(),
                ]);
            }
            "spa" => {
                client.public = true;
                client.pkce = Some("S256".to_string());
                client.standard_flow = true;
                client.post_logout_redirect_uris = vec!["+".to_string()];
                client.default_scopes = Some(vec![
                    "web-origins".into(),
                    "acr".into(),
                    "roles".into(),
                    "profile".into(),
                    "basic".into(),
                    "email".into(),
                ]);
            }
            "service" => {
                client.public = false;
                client.standard_flow = false;
                client.service_accounts = true;
                client.frontchannel_logout = true;
                client.default_scopes = Some(vec![
                    "web-origins".into(),
                    "service_account".into(),
                    "acr".into(),
                    "roles".into(),
                    "profile".into(),
                    "basic".into(),
                    "email".into(),
                ]);
            }
            "broker" => {
                client.is_broker = true;
                client.public = false;
                client.standard_flow = true;
                client.implicit_flow = false;
                client.direct_access_grants = false;
                client.web_origins_explicit = true;
            }
            tpl_name => {
                if visited.contains(&base.value) {
                    self.diags.push(Diagnostic::error(
                        "E112",
                        format!("cyclic client template inheritance involving `{tpl_name}`"),
                        base.span,
                    ));
                    return;
                }
                if let Some(tpl) = self.client_templates.get(tpl_name).cloned() {
                    self.program
                        .symbols
                        .record_ref(&format!("template.client.{tpl_name}"), base.span);
                    visited.push(base.value.clone());
                    for parent in &tpl.bases {
                        self.apply_client_base(realm_name, client, parent, visited);
                    }
                    let expanded_items = self.expand_client_items_for_realm(realm_name, &tpl.items);
                    for item in &expanded_items {
                        self.apply_client_item(realm_name, client, item);
                    }
                    visited.pop();
                } else {
                    self.diags.push(Diagnostic::error(
                        "E101",
                        format!(
                            "unknown client archetype or template `{tpl_name}` (built-ins: `web`, `spa`, `service`, `broker`, `saml`)"
                        ),
                        base.span,
                    ));
                }
            }
        }
    }

    fn apply_client_item(&mut self, realm_name: &str, client: &mut Client, item: &ClientItem) {
        match item {
            ClientItem::Attr(attr) => self.apply_client_attr(realm_name, client, attr),
            ClientItem::Roles(block) => {
                for r in &block.roles {
                    self.program.symbols.define_with_doc(
                        SymbolKind::ClientRole,
                        format!(
                            "realm.{realm_name}.client.{}.role.{}",
                            client.id, r.name.value
                        ),
                        r.name.span,
                        r.description.as_ref().map(|d| d.value.clone()),
                    );
                    let rname = RoleName::from(r.name.value.clone());
                    let new_desc = r.description.as_ref().map(|d| d.value.clone());
                    client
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
                    for comp in &r.composite {
                        self.pending_composite_roles.push((
                            RealmName::from(realm_name),
                            Some(client.id.clone()),
                            RoleName::from(r.name.value.clone()),
                            comp.clone(),
                        ));
                    }
                }
            }
            ClientItem::Map(m) => {
                self.lower_protocol_mapper(
                    realm_name,
                    m,
                    &mut client.realm_role_mappers,
                    &mut client.client_role_mappers,
                    &mut client.group_mappers,
                    &mut client.user_attribute_mappers,
                    &mut client.user_property_mappers,
                    &mut client.hardcoded_claim_mappers,
                );
            }
            ClientItem::Hcl(snippet) => {
                client.hcl_blocks.push(snippet.value.clone());
            }
            ClientItem::Authorization(authz) => {
                self.lower_client_authorization(realm_name, client, authz);
            }
        }
    }

    fn apply_client_attr(&mut self, realm_name: &str, client: &mut Client, attr: &Attr) {
        match ClientAttr::from_path(&attr.path) {
            Some(ClientAttr::Name) => client.name = self.expect_string_val(&attr.value),
            Some(ClientAttr::Description) => {
                client.description = self.expect_string_val(&attr.value)
            }
            Some(ClientAttr::Enabled) => self.set_bool(&mut client.enabled, &attr.value),
            Some(ClientAttr::Public) => self.set_bool(&mut client.public, &attr.value),
            Some(ClientAttr::Secret) => {
                client.secret = match &attr.value.value {
                    Expr::None => None,
                    _ => {
                        self.check_secret_var_expr(
                            &attr.value,
                            &format!("`client \"{}\".secret`", client.id),
                        );
                        Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                    }
                };
            }
            Some(ClientAttr::Pkce) => {
                if let Some(val) = self.expect_enum_val(&attr.value, "pkce", &["S256", "none"]) {
                    client.pkce = if val == "none" { None } else { Some(val) };
                }
            }
            Some(ClientAttr::StandardFlow) => self.set_bool(&mut client.standard_flow, &attr.value),
            Some(ClientAttr::ImplicitFlow) => self.set_bool(&mut client.implicit_flow, &attr.value),
            Some(ClientAttr::DirectAccessGrants) => {
                self.set_bool(&mut client.direct_access_grants, &attr.value)
            }
            Some(ClientAttr::ServiceAccounts) => {
                self.set_bool(&mut client.service_accounts, &attr.value)
            }
            Some(ClientAttr::FullScopeAllowed) => {
                self.set_bool(&mut client.full_scope_allowed, &attr.value)
            }
            Some(ClientAttr::FrontchannelLogout) => {
                self.set_bool(&mut client.frontchannel_logout, &attr.value)
            }
            Some(ClientAttr::BackchannelLogoutSession) => {
                self.set_bool(&mut client.backchannel_logout_session, &attr.value)
            }
            Some(ClientAttr::RootUrl) => client.root_url = self.expect_string_val(&attr.value),
            Some(ClientAttr::BaseUrl) => client.base_url = self.expect_string_val(&attr.value),
            Some(ClientAttr::AdminUrl) => client.admin_url = self.expect_string_val(&attr.value),
            Some(ClientAttr::Redirect) => {
                if let Some(list) = self.expect_string_list(&attr.value) {
                    match attr.op {
                        AssignOp::Set => client.redirect_uris = list,
                        AssignOp::Append => {
                            for s in list {
                                if !client.redirect_uris.contains(&s) {
                                    client.redirect_uris.push(s);
                                }
                            }
                        }
                        AssignOp::Remove => {
                            client.redirect_uris.retain(|s| !list.contains(s));
                        }
                    }
                }
            }
            Some(ClientAttr::Origins) => {
                if let Some(list) = self.expect_string_list(&attr.value) {
                    match attr.op {
                        AssignOp::Set => {
                            client.web_origins = list;
                            client.web_origins_explicit = true;
                        }
                        AssignOp::Append => {
                            for s in list {
                                if !client.web_origins.contains(&s) {
                                    client.web_origins.push(s);
                                }
                            }
                        }
                        AssignOp::Remove => {
                            client.web_origins.retain(|s| !list.contains(s));
                        }
                    }
                }
            }
            Some(ClientAttr::PostLogout) => {
                if let Some(list) = self.expect_string_list(&attr.value) {
                    match attr.op {
                        AssignOp::Set => client.post_logout_redirect_uris = list,
                        AssignOp::Append => {
                            for s in list {
                                if !client.post_logout_redirect_uris.contains(&s) {
                                    client.post_logout_redirect_uris.push(s);
                                }
                            }
                        }
                        AssignOp::Remove => {
                            client
                                .post_logout_redirect_uris
                                .retain(|s| !list.contains(s));
                        }
                    }
                }
            }
            Some(ClientAttr::DefaultScopes) => {
                if let Some(scopes) = self.resolve_scope_list(realm_name, &attr.value) {
                    match attr.op {
                        AssignOp::Set => client.default_scopes = Some(scopes),
                        AssignOp::Append => {
                            let target = client.default_scopes.get_or_insert_with(Vec::new);
                            for s in scopes {
                                if !target.contains(&s) {
                                    target.push(s);
                                }
                            }
                        }
                        AssignOp::Remove => {
                            if let Some(target) = client.default_scopes.as_mut() {
                                target.retain(|s| !scopes.contains(s));
                            }
                        }
                    }
                }
            }
            Some(ClientAttr::OptionalScopes) => {
                if let Some(scopes) = self.resolve_scope_list(realm_name, &attr.value) {
                    match attr.op {
                        AssignOp::Set => client.optional_scopes = Some(scopes),
                        AssignOp::Append => {
                            let target = client.optional_scopes.get_or_insert_with(Vec::new);
                            for s in scopes {
                                if !target.contains(&s) {
                                    target.push(s);
                                }
                            }
                        }
                        AssignOp::Remove => {
                            if let Some(target) = client.optional_scopes.as_mut() {
                                target.retain(|s| !scopes.contains(s));
                            }
                        }
                    }
                }
            }
            Some(ClientAttr::Audience) => match &attr.value.value {
                Expr::SelfRef => {
                    client.audience_mappers.push(AudienceMapper {
                        name: format!("{}-audience", client.id),
                        included_client_audience: Some(client.id.clone()),
                        included_custom_audience: None,
                        add_to_access_token: true,
                        add_to_id_token: false,
                    });
                }
                Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("client") => {
                    let target = p.segments[1].value.clone();
                    self.program
                        .symbols
                        .record_ref(&format!("realm.{realm_name}.client.{target}"), p.span);
                    client.audience_mappers.push(AudienceMapper {
                        name: format!("{target}-audience"),
                        included_client_audience: Some(ClientId::from(target)),
                        included_custom_audience: None,
                        add_to_access_token: true,
                        add_to_id_token: false,
                    });
                }
                Expr::String(custom) => {
                    client.audience_mappers.push(AudienceMapper {
                        name: format!("{}-audience", client.id),
                        included_client_audience: None,
                        included_custom_audience: Some(custom.clone()),
                        add_to_access_token: true,
                        add_to_id_token: false,
                    });
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E108",
                        "`audience` must be `self`, `client.<id>`, or a custom audience string",
                        attr.value.span,
                    ));
                }
            },
            Some(ClientAttr::ServiceAccountRoles) => {
                if let Expr::List(items) = &attr.value.value {
                    for it in items {
                        self.pending_sa_roles.push((
                            RealmName::from(realm_name),
                            client.id.clone(),
                            it.clone(),
                        ));
                    }
                } else {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        "`service_account_roles` must be a list of role references",
                        attr.value.span,
                    ));
                }
            }
            Some(ClientAttr::ScopeMappings) => {
                if let Expr::List(items) = &attr.value.value {
                    for it in items {
                        self.pending_scope_mappings.push((
                            RealmName::from(realm_name),
                            client.id.clone(),
                            it.clone(),
                        ));
                    }
                } else {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        "`scope_mappings` must be a list of role references",
                        attr.value.span,
                    ));
                }
            }
            Some(ClientAttr::BrowserFlow) => match &attr.value.value {
                Expr::Path(p) => {
                    self.pending_client_flows.push((
                        RealmName::from(realm_name),
                        client.id.clone(),
                        p.clone(),
                    ));
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E108",
                        "`browser_flow` must be a flow reference (e.g. `flow.my-flow`)",
                        attr.value.span,
                    ));
                }
            },
            None => self.warn_unknown_attr(
                &attr.path,
                &format!("client `{}`", client.id),
                ClientAttr::SPECS,
            ),
        }
    }
}
