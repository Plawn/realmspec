use std::collections::HashMap;

use realmspec_source::Diagnostic;
use realmspec_syntax::ast::*;

use crate::attrs::{ClientAttr, ClientScopeAttr};
use crate::catalogue::{extract_origin, is_builtin_scope};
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

        // Apply built-in archetypes and user-defined mixins in order
        for base in &decl.bases {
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
                    client.redirect_uris = vec!["/*".to_string()];
                    client.web_origins = vec!["/*".to_string()];
                    client.web_origins_explicit = true;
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
                    client.public = false;
                    client.standard_flow = true;
                    client.implicit_flow = false;
                    client.direct_access_grants = false;
                    client.web_origins_explicit = true;
                }
                mixin_name => {
                    if let Some(mixin) = self.client_mixins.get(mixin_name).cloned() {
                        self.program
                            .symbols
                            .record_ref(&format!("mixin.client.{mixin_name}"), base.span);
                        for item in &mixin.items {
                            self.apply_client_item(realm_name, &mut client, item);
                        }
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E101",
                            format!(
                                "unknown client archetype or mixin `{mixin_name}` (built-ins: `web`, `spa`, `service`, `broker`)"
                            ),
                            base.span,
                        ));
                    }
                }
            }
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
            description: None,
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
                    client.roles.insert(
                        RoleName::from(r.name.value.clone()),
                        Role {
                            name: RoleName::from(r.name.value.clone()),
                            description: r.description.as_ref().map(|d| d.value.clone()),
                            composite_roles: Vec::new(),
                            span: r.span,
                        },
                    );
                    for comp in &r.composite {
                        self.pending_composite_roles.push((
                            realm_name.to_string(),
                            Some(client.id.as_str().to_string()),
                            r.name.value.clone(),
                            comp.clone(),
                        ));
                    }
                }
            }
            ClientItem::Map(m) => {
                self.lower_protocol_mapper(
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
            Some(ClientAttr::Enabled) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.enabled = b;
                }
            }
            Some(ClientAttr::Public) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.public = b;
                }
            }
            Some(ClientAttr::Secret) => {
                client.secret = match &attr.value.value {
                    Expr::None => None,
                    _ => Some(self.lower_hcl_expr(&attr.value, &HashMap::new())),
                };
            }
            Some(ClientAttr::Pkce) => {
                client.pkce = match &attr.value.value {
                    Expr::None => None,
                    _ => self.expect_ident_or_string_val(&attr.value),
                };
            }
            Some(ClientAttr::StandardFlow) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.standard_flow = b;
                }
            }
            Some(ClientAttr::ImplicitFlow) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.implicit_flow = b;
                }
            }
            Some(ClientAttr::DirectAccessGrants) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.direct_access_grants = b;
                }
            }
            Some(ClientAttr::ServiceAccounts) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.service_accounts = b;
                }
            }
            Some(ClientAttr::FullScopeAllowed) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.full_scope_allowed = b;
                }
            }
            Some(ClientAttr::FrontchannelLogout) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.frontchannel_logout = b;
                }
            }
            Some(ClientAttr::BackchannelLogoutSession) => {
                if let Some(b) = self.expect_bool_val(&attr.value) {
                    client.backchannel_logout_session = b;
                }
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
                    }
                }
            }
            Some(ClientAttr::DefaultScopes) => {
                if let Some(list) = self.expect_string_list(&attr.value) {
                    if let Expr::List(items) = &attr.value.value {
                        for it in items {
                            if let Expr::String(s) = &it.value {
                                if !is_builtin_scope(s) {
                                    self.program.symbols.record_ref(
                                        &format!("realm.{realm_name}.client_scope.{s}"),
                                        it.span,
                                    );
                                }
                            }
                        }
                    }
                    let scopes: Vec<ScopeName> = list.into_iter().map(ScopeName::from).collect();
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
                    }
                }
            }
            Some(ClientAttr::OptionalScopes) => {
                if let Some(list) = self.expect_string_list(&attr.value) {
                    if let Expr::List(items) = &attr.value.value {
                        for it in items {
                            if let Expr::String(s) = &it.value {
                                if !is_builtin_scope(s) {
                                    self.program.symbols.record_ref(
                                        &format!("realm.{realm_name}.client_scope.{s}"),
                                        it.span,
                                    );
                                }
                            }
                        }
                    }
                    let scopes: Vec<ScopeName> = list.into_iter().map(ScopeName::from).collect();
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
                            realm_name.to_string(),
                            client.id.as_str().to_string(),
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
                            realm_name.to_string(),
                            client.id.as_str().to_string(),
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
                        realm_name.to_string(),
                        client.id.as_str().to_string(),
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
