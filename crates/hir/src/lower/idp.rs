use std::collections::{BTreeMap, HashMap};

use realmspec_source::Diagnostic;
use realmspec_syntax::ast::*;

use crate::attrs::{IdpAttr, SamlIdpAttr};
use crate::ids::*;
use crate::lower::{LowerCtx, extract_group_path_from_ref};
use crate::model::*;

impl LowerCtx {
    pub(super) fn lower_cross_realm_idps(&mut self, files: &[FileAst]) {
        for file in files {
            for item in &file.items {
                if let TopItem::Realm(realm_decl) = &item.value {
                    let realm_name = &realm_decl.name.value;
                    for ritem in &realm_decl.items {
                        if let RealmItem::Idp(idp_decl) = ritem {
                            self.lower_idp(realm_name, idp_decl);
                        }
                    }
                }
            }
        }
    }

    fn lower_idp(&mut self, realm_name: &str, decl: &IdpDecl) {
        if matches!(&decl.origin, IdpOrigin::ProviderKind(k) if k.value == "saml") {
            self.lower_saml_idp(realm_name, decl);
            return;
        }
        let alias = decl.alias.value.clone();
        self.program.symbols.define(
            SymbolKind::Idp,
            format!("realm.{realm_name}.idp.{alias}"),
            decl.alias.span,
        );

        let mut display_name: Option<String> = None;
        let mut enabled = true;
        let mut when: Option<HclExpr> = None;
        let mut broker_client_id = format!("{realm_name}-broker");
        let mut broker_client_span = decl.alias.span;
        let mut broker_client_name = Some(format!("Realm {realm_name} (broker)"));
        let mut issuer: Option<String> = None;
        let mut ext_client_id: Option<HclExpr> = None;
        let mut ext_secret: Option<HclExpr> = None;
        let mut default_scopes = "openid profile email".to_string();
        let mut validate_signature = true;
        let mut backchannel_supported = true;
        let mut trust_email = true;
        let mut store_token = false;
        let mut sync_mode = "IMPORT".to_string();
        let mut first_broker_login_flow: Option<String> = None;
        let mut pkce_enabled = true;
        let mut pkce_method = Some("S256".to_string());
        let mut allow_admin_explicit: Option<bool> = None;
        let mut allow_from_source_groups: Vec<Path> = Vec::new();
        let mut extra_config = BTreeMap::new();
        let mut hcl_blocks = Vec::new();
        let mut mappers = Vec::new();
        let mut role_mappers = Vec::new();
        let mut needs_groups_claim_on_broker = false;
        let mut mapped_target_groups: Vec<String> = Vec::new();

        for item in &decl.items {
            match item {
                IdpItem::Attr(attr) => match IdpAttr::from_path(&attr.path) {
                    Some(IdpAttr::DisplayName) => {
                        display_name = self.expect_string_val(&attr.value)
                    }
                    Some(IdpAttr::Enabled) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            enabled = b;
                        }
                    }
                    Some(IdpAttr::When) => {
                        when = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                    }
                    Some(IdpAttr::BrokerClient) => {
                        if let Some(s) = self.expect_string_val(&attr.value) {
                            broker_client_id = s;
                            broker_client_span = attr.value.span;
                        }
                    }
                    Some(IdpAttr::BrokerName) => {
                        broker_client_name = self.expect_string_val(&attr.value)
                    }
                    Some(IdpAttr::Issuer) => issuer = self.expect_string_val(&attr.value),
                    Some(IdpAttr::ClientId) => {
                        ext_client_id = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                    }
                    Some(IdpAttr::Secret) => {
                        ext_secret = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                    }
                    Some(IdpAttr::DefaultScopes) => {
                        if let Some(s) = self.expect_string_val(&attr.value) {
                            default_scopes = s;
                        }
                    }
                    Some(IdpAttr::ValidateSignature) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            validate_signature = b;
                        }
                    }
                    Some(IdpAttr::BackchannelSupported) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            backchannel_supported = b;
                        }
                    }
                    Some(IdpAttr::TrustEmail) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            trust_email = b;
                        }
                    }
                    Some(IdpAttr::StoreToken) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            store_token = b;
                        }
                    }
                    Some(IdpAttr::SyncMode) => {
                        if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                            sync_mode = s.to_uppercase();
                        }
                    }
                    Some(IdpAttr::FirstBrokerLoginFlow) => {
                        first_broker_login_flow = match &attr.value.value {
                            Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("flow") => {
                                Some(p.segments[1].value.clone())
                            }
                            _ => self.expect_ident_or_string_val(&attr.value),
                        };
                    }
                    Some(IdpAttr::Pkce) => match &attr.value.value {
                        Expr::None | Expr::Bool(false) => {
                            pkce_enabled = false;
                            pkce_method = None;
                        }
                        _ => {
                            pkce_enabled = true;
                            pkce_method = self.expect_ident_or_string_val(&attr.value);
                        }
                    },
                    Some(IdpAttr::AllowAdminRoleMapping) => match &attr.value.value {
                        Expr::Bool(b) => allow_admin_explicit = Some(*b),
                        Expr::Path(p) if p.as_dotted() == "auto" => allow_admin_explicit = None,
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                "`allow_admin_role_mapping` must be `true`, `false`, or `auto`",
                                attr.value.span,
                            ));
                        }
                    },
                    Some(IdpAttr::AllowFromSourceGroups) => match &attr.value.value {
                        Expr::List(items) => {
                            for it in items {
                                if let Expr::Path(p) = &it.value {
                                    allow_from_source_groups.push(p.clone());
                                } else {
                                    self.diags.push(Diagnostic::error(
                                        "E105",
                                        "`allow_from_source_groups` entries must be group paths (e.g. `realm.core.group.ledger-admin`)",
                                        it.span,
                                    ));
                                }
                            }
                        }
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                "`allow_from_source_groups` must be a list",
                                attr.value.span,
                            ));
                        }
                    },
                    Some(IdpAttr::ExtraConfig) => {
                        if let Expr::Map(entries) = &attr.value.value {
                            for (k, v) in entries {
                                if let Some(vs) = self.expect_string_val(v) {
                                    extra_config.insert(k.value.clone(), vs);
                                }
                            }
                        }
                    }
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("idp `{alias}`"),
                        IdpAttr::SPECS,
                    ),
                },
                IdpItem::MapClaim(m) => {
                    let expected_val = match &m.expected.value {
                        Expr::String(s) => s.clone(),
                        Expr::Path(p) => {
                            if p.segments.len() >= 4
                                && p.first() == Some("realm")
                                && p.segments[2].value == "group"
                            {
                                let r = &p.segments[1].value;
                                let gp = p.segments[3..]
                                    .iter()
                                    .map(|s| s.value.as_str())
                                    .collect::<Vec<_>>()
                                    .join("/");
                                self.program
                                    .symbols
                                    .record_ref(&format!("realm.{r}.group.{gp}"), p.span);
                            }
                            // Allow `realm.core.group.ledger-admin` -> group leaf name `"ledger-admin"`
                            p.segments
                                .last()
                                .map(|s| s.value.clone())
                                .unwrap_or_default()
                        }
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E105",
                                "expected string or group reference after `==` in IdP claim mapper",
                                m.expected.span,
                            ));
                            continue;
                        }
                    };
                    if m.claim.value == "groups" {
                        needs_groups_claim_on_broker = true;
                    }

                    // Support `-> role.<name>` (oidc-role-idp-mapper) as well as `-> group.<path>`
                    if m.target_group.segments.len() == 2 && m.target_group.first() == Some("role")
                    {
                        let role_name = m.target_group.segments[1].value.clone();
                        let mut mapper_sync = "FORCE".to_string();
                        let mut mapper_name = format!("{expected_val} → role.{role_name}");
                        for opt in &m.options {
                            if let MapperOption::Named { key, value } = opt {
                                match key.value.as_str() {
                                    "sync" | "sync_mode" => {
                                        if let Some(s) = self.expect_ident_or_string_val(value) {
                                            mapper_sync = s.to_uppercase();
                                        }
                                    }
                                    "name" => {
                                        if let Some(s) = self.expect_string_val(value) {
                                            mapper_name = s;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        if !self
                            .program
                            .realms
                            .get(realm_name)
                            .is_some_and(|r| r.roles.contains_key(role_name.as_str()))
                        {
                            self.diags.push(Diagnostic::error(
                                "E103",
                                format!(
                                    "unknown target role `{role_name}` in realm `{realm_name}`"
                                ),
                                m.target_group.span,
                            ));
                        } else {
                            self.program.symbols.record_ref(
                                &format!("realm.{realm_name}.role.{role_name}"),
                                m.target_group.span,
                            );
                        }
                        role_mappers.push(IdpClaimRoleMapper {
                            name: mapper_name,
                            claim: m.claim.value.clone(),
                            expected_value: expected_val,
                            target_role: RoleName::from(role_name),
                            sync_mode: mapper_sync,
                        });
                        continue;
                    }

                    let target_group = if m.target_group.segments.len() >= 2
                        && m.target_group.first() == Some("group")
                    {
                        m.target_group.segments[1..]
                            .iter()
                            .map(|s| s.value.as_str())
                            .collect::<Vec<_>>()
                            .join("/")
                    } else {
                        m.target_group.as_dotted()
                    };

                    if !self
                        .program
                        .realms
                        .get(realm_name)
                        .is_some_and(|r| r.groups.contains_key(target_group.as_str()))
                    {
                        self.diags.push(Diagnostic::error(
                            "E103",
                            format!(
                                "unknown target group `{target_group}` in realm `{realm_name}`"
                            ),
                            m.target_group.span,
                        ));
                    } else {
                        self.program.symbols.record_ref(
                            &format!("realm.{realm_name}.group.{target_group}"),
                            m.target_group.span,
                        );
                        mapped_target_groups.push(target_group.clone());
                    }

                    let mut mapper_sync = "FORCE".to_string();
                    let mut regex = false;
                    let mut mapper_name = format!("{expected_val} → {target_group}");
                    for opt in &m.options {
                        if let MapperOption::Named { key, value } = opt {
                            match key.value.as_str() {
                                "sync" | "sync_mode" => {
                                    if let Some(s) = self.expect_ident_or_string_val(value) {
                                        mapper_sync = s.to_uppercase();
                                    }
                                }
                                "regex" => {
                                    if let Some(b) = self.expect_bool_val(value) {
                                        regex = b;
                                    }
                                }
                                "name" => {
                                    if let Some(s) = self.expect_string_val(value) {
                                        mapper_name = s;
                                    }
                                }
                                other => {
                                    self.diags.push(Diagnostic::warning(
                                        "W102",
                                        format!("unknown IdP mapper option `{other}`"),
                                        key.span,
                                    ));
                                }
                            }
                        }
                    }

                    mappers.push(IdpClaimGroupMapper {
                        name: mapper_name,
                        claim: m.claim.value.clone(),
                        expected_value: expected_val,
                        target_group_path: format!("/{target_group}"),
                        sync_mode: mapper_sync,
                        regex,
                    });
                }
                IdpItem::Hcl(snippet) => {
                    hcl_blocks.push(snippet.value.clone());
                }
            }
        }

        // Auto-detect allowAdminRoleMapping if any mapped target group holds a `realm-management.*` role
        let grants_admin_role = self.program.realms.get(realm_name).is_some_and(|r| {
            mapped_target_groups.iter().any(|gp| {
                r.groups.get(gp.as_str()).is_some_and(|g| {
                    g.roles.iter().any(|rr| match rr {
                        RoleRef::BuiltinClientRole { client_id, .. }
                        | RoleRef::ClientRole { client_id, .. } => client_id == "realm-management",
                        _ => false,
                    })
                })
            })
        });

        let allow_admin_role_mapping = match allow_admin_explicit {
            Some(false) if grants_admin_role => {
                self.diags.push(
                    Diagnostic::warning(
                        "W204",
                        format!(
                            "IdP `{realm_name}/{alias}` maps users into a group holding `realm-management.*` admin roles, but `allow_admin_role_mapping = false`"
                        ),
                        decl.span,
                    )
                    .with_help("Keycloak 26+ silently drops `realm-management.*` admin role mappings from IdPs unless `allow_admin_role_mapping = true` (or omitted for auto)"),
                );
                false
            }
            Some(b) => b,
            None => {
                if grants_admin_role {
                    self.diags.push(
                        Diagnostic::info(
                            "I204",
                            format!(
                                "IdP `{realm_name}/{alias}` grants `realm-management.*` admin roles via a mapped group — RealmSpec automatically enabled `extra_config.allowAdminRoleMapping = \"true\"` (Keycloak 26+ otherwise blocks admin role mapping from IdPs)"
                            ),
                            decl.alias.span,
                        )
                        .with_help("add `allow_admin_role_mapping = true` in this `idp` block to acknowledge explicitly, or `false` to disable"),
                    );
                    true
                } else {
                    false
                }
            }
        };

        let (origin, provider_id) = match &decl.origin {
            IdpOrigin::Realm(path) => {
                let source_realm = if path.segments.len() == 2 && path.first() == Some("realm") {
                    path.segments[1].value.clone()
                } else {
                    path.as_dotted()
                };
                if !self.program.realms.contains_key(source_realm.as_str()) {
                    self.diags.push(Diagnostic::error(
                        "E203",
                        format!("IdP `{alias}` references unknown source realm `{source_realm}`"),
                        path.span,
                    ));
                    return;
                }
                self.program
                    .symbols
                    .record_ref(&format!("realm.{source_realm}"), path.span);

                // Ensure broker client exists in `source_realm`
                let broker_redirect =
                    format!("${{var.keycloak_url}}/realms/{realm_name}/broker/{alias}/endpoint");
                if let Some(src) = self.program.realms.get_mut(source_realm.as_str()) {
                    let broker = src
                        .clients
                        .entry(ClientId::from(broker_client_id.clone()))
                        .or_insert_with(|| {
                            let mut c = Client::new(broker_client_id.clone(), decl.span);
                            c.name = broker_client_name.clone();
                            c.public = false;
                            c.standard_flow = true;
                            c.implicit_flow = false;
                            c.direct_access_grants = false;
                            c.web_origins_explicit = true;
                            c
                        });
                    if !broker.redirect_uris.contains(&broker_redirect) {
                        broker.redirect_uris.push(broker_redirect);
                    }
                    if needs_groups_claim_on_broker
                        && !broker
                            .group_mappers
                            .iter()
                            .any(|m| m.claim_name == "groups")
                    {
                        broker.group_mappers.push(GroupMapper {
                            name: "groups".to_string(),
                            claim_name: "groups".to_string(),
                            full_path: false,
                            add_to_id_token: true,
                            add_to_access_token: true,
                            add_to_userinfo: true,
                        });
                    }
                    if !allow_from_source_groups.is_empty() {
                        broker
                            .roles
                            .entry(RoleName::from("access"))
                            .or_insert_with(|| Role {
                                name: RoleName::from("access"),
                                description: Some(format!(
                                    "Autorisé à se connecter à {realm_name} (broker)"
                                )),
                                composite_roles: Vec::new(),
                                span: decl.span,
                            });
                    }
                }

                // Register the auto-created broker client symbol so `Ctrl+Click` on
                // `client.<broker>` (e.g. in `access_gate`) jumps straight to `broker_client`
                let broker_qn = format!("realm.{source_realm}.client.{broker_client_id}");
                if self.program.symbols.lookup(&broker_qn).is_none() {
                    self.program.symbols.define_with_doc(
                        SymbolKind::Client,
                        broker_qn,
                        broker_client_span,
                        Some(format!(
                            "Auto-created broker client in `{source_realm}` for cross-realm IdP `{realm_name}/{alias}`"
                        )),
                    );
                }

                // Wire `allow_from_source_groups` in source realm (grant `<broker>.access`)
                for gpath in &allow_from_source_groups {
                    let gname = extract_group_path_from_ref(gpath, &source_realm);
                    let gqn = format!("realm.{source_realm}.group.{gname}");
                    if self.program.symbols.lookup(&gqn).is_none() {
                        self.program.symbols.define_with_doc(
                            SymbolKind::Group,
                            gqn,
                            gpath.span,
                            Some(format!(
                                "Source group in `{source_realm}` granted `{broker_client_id}.access`"
                            )),
                        );
                    } else {
                        self.program.symbols.record_ref(&gqn, gpath.span);
                    }
                    let gp = GroupPath::from(gname);
                    if let Some(src) = self.program.realms.get_mut(source_realm.as_str()) {
                        let grp = src.groups.entry(gp.clone()).or_insert_with(|| Group {
                            name: gp.leaf().to_string(),
                            parent_path: gp.parent(),
                            path: gp,
                            roles: Vec::new(),
                            hcl_blocks: Vec::new(),
                            span: gpath.span,
                        });
                        let rref = RoleRef::ClientRole {
                            realm: RealmName::from(source_realm.clone()),
                            client_id: ClientId::from(broker_client_id.clone()),
                            name: RoleName::from("access"),
                        };
                        if !grp.roles.contains(&rref) {
                            grp.roles.push(rref);
                        }
                    }
                }

                (
                    HirIdpOrigin::SameInstanceRealm {
                        source_realm: RealmName::from(source_realm),
                        broker_client_id: ClientId::from(broker_client_id),
                    },
                    "keycloak-oidc".to_string(),
                )
            }
            IdpOrigin::ProviderKind(kind) => {
                let social = match kind.value.as_str() {
                    "github" => Some((SocialIdpKind::GitHub, "github")),
                    "google" => Some((SocialIdpKind::Google, "google")),
                    "gitlab" => Some((SocialIdpKind::GitLab, "gitlab")),
                    "microsoft" => Some((SocialIdpKind::Microsoft, "microsoft")),
                    _ => None,
                };
                if let Some((skind, pid)) = social {
                    let Some(cid) = ext_client_id else {
                        self.diags.push(Diagnostic::error(
                            "E111",
                            format!("social IdP `{alias}` requires `client_id = ...`"),
                            decl.span,
                        ));
                        return;
                    };
                    let Some(sec) = ext_secret else {
                        self.diags.push(Diagnostic::error(
                            "E111",
                            format!("social IdP `{alias}` requires `secret = ...`"),
                            decl.span,
                        ));
                        return;
                    };
                    (
                        HirIdpOrigin::Social {
                            kind: skind,
                            client_id: cid,
                            client_secret: sec,
                        },
                        pid.to_string(),
                    )
                } else {
                    let provider_id = match kind.value.as_str() {
                        "keycloak_oidc" | "keycloak-oidc" => "keycloak-oidc".to_string(),
                        "oidc" => "oidc".to_string(),
                        other => other.to_string(),
                    };
                    let Some(iss) = issuer else {
                        self.diags.push(Diagnostic::error(
                            "E111",
                            format!("external IdP `{alias}` requires `issuer = \"...\"`"),
                            decl.span,
                        ));
                        return;
                    };
                    let Some(cid) = ext_client_id else {
                        self.diags.push(Diagnostic::error(
                            "E111",
                            format!("external IdP `{alias}` requires `client_id = ...`"),
                            decl.span,
                        ));
                        return;
                    };
                    let Some(sec) = ext_secret else {
                        self.diags.push(Diagnostic::error(
                            "E111",
                            format!("external IdP `{alias}` requires `secret = ...`"),
                            decl.span,
                        ));
                        return;
                    };
                    (
                        HirIdpOrigin::ExternalIssuer {
                            issuer: iss,
                            client_id: cid,
                            client_secret: sec,
                        },
                        provider_id,
                    )
                }
            }
        };

        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.idps.insert(
                IdpAlias::from(alias.clone()),
                Idp {
                    alias: IdpAlias::from(alias),
                    display_name,
                    provider_id,
                    enabled,
                    when,
                    origin,
                    default_scopes,
                    validate_signature,
                    backchannel_supported,
                    trust_email,
                    store_token,
                    sync_mode,
                    first_broker_login_flow,
                    pkce_enabled,
                    pkce_method,
                    allow_admin_role_mapping,
                    extra_config,
                    mappers,
                    role_mappers,
                    hcl_blocks,
                    span: decl.span,
                },
            );
        }
    }

    fn lower_saml_idp(&mut self, realm_name: &str, decl: &IdpDecl) {
        let alias = decl.alias.value.clone();
        self.program.symbols.define(
            SymbolKind::Idp,
            format!("realm.{realm_name}.idp.{alias}"),
            decl.alias.span,
        );
        let mut saml = SamlIdp {
            alias: IdpAlias::from(alias.clone()),
            display_name: None,
            enabled: true,
            when: None,
            entity_id: String::new(),
            sso_url: String::new(),
            slo_url: None,
            signing_certificate: None,
            name_id_policy_format: None,
            sync_mode: "IMPORT".to_string(),
            trust_email: false,
            first_broker_login_flow: None,
            hcl_blocks: Vec::new(),
            span: decl.span,
        };
        for item in &decl.items {
            match item {
                IdpItem::Attr(attr) => match SamlIdpAttr::from_path(&attr.path) {
                    Some(SamlIdpAttr::DisplayName) => {
                        saml.display_name = self.expect_string_val(&attr.value)
                    }
                    Some(SamlIdpAttr::Enabled) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            saml.enabled = b;
                        }
                    }
                    Some(SamlIdpAttr::When) => {
                        saml.when = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                    }
                    Some(SamlIdpAttr::EntityId) => {
                        if let Some(s) = self.expect_string_val(&attr.value) {
                            saml.entity_id = s;
                        }
                    }
                    Some(SamlIdpAttr::SsoUrl) => {
                        if let Some(s) = self.expect_string_val(&attr.value) {
                            saml.sso_url = s;
                        }
                    }
                    Some(SamlIdpAttr::SloUrl) => saml.slo_url = self.expect_string_val(&attr.value),
                    Some(SamlIdpAttr::SigningCertificate) => {
                        saml.signing_certificate =
                            Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                    }
                    Some(SamlIdpAttr::NameIdPolicyFormat) => {
                        saml.name_id_policy_format = self.expect_string_val(&attr.value)
                    }
                    Some(SamlIdpAttr::SyncMode) => {
                        if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                            saml.sync_mode = s.to_uppercase();
                        }
                    }
                    Some(SamlIdpAttr::TrustEmail) => {
                        if let Some(b) = self.expect_bool_val(&attr.value) {
                            saml.trust_email = b;
                        }
                    }
                    Some(SamlIdpAttr::FirstBrokerLoginFlow) => {
                        saml.first_broker_login_flow = self.expect_ident_or_string_val(&attr.value)
                    }
                    None => self.warn_unknown_attr(
                        &attr.path,
                        &format!("saml idp `{alias}`"),
                        SamlIdpAttr::SPECS,
                    ),
                },
                IdpItem::Hcl(s) => saml.hcl_blocks.push(s.value.clone()),
                _ => {}
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.saml_idps.insert(IdpAlias::from(alias), saml);
        }
    }
}
