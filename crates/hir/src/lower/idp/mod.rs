mod broker;
mod mappers;

use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, Span, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::{IdpAttr, SamlIdpAttr};
use crate::ids::*;
use crate::lower::LowerCtx;
use crate::model::*;

pub(super) struct IdpDraft {
    pub(super) display_name: Option<String>,
    pub(super) enabled: bool,
    pub(super) when: Option<HclExpr>,
    /// Explicit `broker_client = realm.<src>.client.<id>` reference when provided.
    pub(super) broker_client_ref: Option<(String, ClientId, Span)>,
    pub(super) broker_client_id: ClientId,
    pub(super) broker_client_span: Span,
    pub(super) broker_client_name: Option<String>,
    pub(super) issuer: Option<String>,
    pub(super) ext_client_id: Option<HclExpr>,
    pub(super) ext_secret: Option<HclExpr>,
    pub(super) default_scopes: String,
    pub(super) validate_signature: bool,
    pub(super) backchannel_supported: bool,
    pub(super) trust_email: bool,
    pub(super) store_token: bool,
    pub(super) sync_mode: SyncMode,
    pub(super) first_broker_login_flow: Option<String>,
    pub(super) pkce_enabled: bool,
    pub(super) pkce_method: Option<String>,
    pub(super) allow_admin_explicit: Option<bool>,
    pub(super) allow_from_source_groups: Vec<Path>,
    pub(super) extra_config: BTreeMap<String, String>,
    pub(super) hcl_blocks: Vec<String>,
    pub(super) mappers: Vec<IdpClaimGroupMapper>,
    pub(super) role_mappers: Vec<IdpClaimRoleMapper>,
    pub(super) needs_groups_claim_on_broker: bool,
    pub(super) mapped_target_groups: Vec<GroupPath>,
}

impl IdpDraft {
    fn new(realm_name: &str, alias_span: Span) -> Self {
        Self {
            display_name: None,
            enabled: true,
            when: None,
            broker_client_ref: None,
            broker_client_id: ClientId::from(format!("{realm_name}-broker")),
            broker_client_span: alias_span,
            broker_client_name: Some(format!("Realm {realm_name} (broker)")),
            issuer: None,
            ext_client_id: None,
            ext_secret: None,
            default_scopes: "openid profile email".to_string(),
            validate_signature: true,
            backchannel_supported: true,
            trust_email: true,
            store_token: false,
            sync_mode: SyncMode::Import,
            first_broker_login_flow: None,
            pkce_enabled: true,
            pkce_method: Some("S256".to_string()),
            allow_admin_explicit: None,
            allow_from_source_groups: Vec::new(),
            extra_config: BTreeMap::new(),
            hcl_blocks: Vec::new(),
            mappers: Vec::new(),
            role_mappers: Vec::new(),
            needs_groups_claim_on_broker: false,
            mapped_target_groups: Vec::new(),
        }
    }
}

impl LowerCtx {
    pub(in crate::lower) fn lower_cross_realm_idps(&mut self, files: &[FileAst]) {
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
        let extern_decl: Option<ExternIdpDecl> = match &decl.origin {
            IdpOrigin::ExternIdp(ext_name) => {
                if let Some(d) = self.extern_idp_decls.get(&ext_name.value).cloned() {
                    self.program
                        .symbols
                        .record_ref(&format!("extern.idp.{}", ext_name.value), ext_name.span);
                    Some(d)
                } else {
                    self.diags.push(
                        Diagnostic::error(
                            "E103",
                            format!("unknown `extern idp` `{}`", ext_name.value),
                            ext_name.span,
                        )
                        .with_help(format!(
                            "declare `extern idp {} : oidc {{ issuer = \"...\" }}` at top level, or use `from realm.<name>` for an intra-instance realm",
                            ext_name.value
                        )),
                    );
                    return;
                }
            }
            _ => None,
        };

        if extern_decl
            .as_ref()
            .is_some_and(|e| IdpKind::parse(&e.kind.value) == Some(IdpKind::Saml))
        {
            self.lower_saml_idp(realm_name, decl, extern_decl.as_ref());
            return;
        }
        let alias = decl.alias.value.clone();
        self.program.symbols.define(
            SymbolKind::Idp,
            format!("realm.{realm_name}.idp.{alias}"),
            decl.alias.span,
        );

        let is_intra_instance = matches!(decl.origin, IdpOrigin::Realm(_));
        let extern_idp_name = extern_decl.as_ref().map(|e| e.name.value.as_str());
        let mut draft = IdpDraft::new(realm_name, decl.alias.span);

        // Apply defaults declared on `extern idp <name> : <kind> { ... }` first
        if let Some(ext) = &extern_decl {
            for item in &ext.items {
                if let ExternIdpItem::Attr(attr) = item {
                    self.apply_idp_attr(realm_name, extern_idp_name, &alias, &mut draft, attr);
                }
            }
        }

        for item in &decl.items {
            match item {
                IdpItem::Attr(attr) => {
                    self.apply_idp_attr(realm_name, extern_idp_name, &alias, &mut draft, attr)
                }
                IdpItem::MapClaim(m) => self.lower_idp_claim_mapper(
                    realm_name,
                    is_intra_instance,
                    extern_idp_name,
                    &mut draft,
                    m,
                ),
                IdpItem::Hcl(snippet) => draft.hcl_blocks.push(snippet.value.clone()),
            }
        }

        let allow_admin_role_mapping =
            self.resolve_admin_role_mapping(realm_name, &alias, decl, &draft);

        let Some((origin, provider_id)) = (match &decl.origin {
            IdpOrigin::Realm(path) => {
                self.resolve_same_instance_idp(realm_name, &alias, decl.span, path, &draft)
            }
            IdpOrigin::ExternIdp(_) => {
                let kind = &extern_decl.as_ref().unwrap().kind;
                self.resolve_provider_idp(&alias, decl.span, kind, &mut draft)
            }
        }) else {
            return;
        };

        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.idps.insert(
                IdpAlias::from(alias.clone()),
                Idp {
                    alias: IdpAlias::from(alias),
                    display_name: draft.display_name,
                    provider_id,
                    enabled: draft.enabled,
                    when: draft.when,
                    origin,
                    default_scopes: draft.default_scopes,
                    validate_signature: draft.validate_signature,
                    backchannel_supported: draft.backchannel_supported,
                    trust_email: draft.trust_email,
                    store_token: draft.store_token,
                    sync_mode: draft.sync_mode,
                    first_broker_login_flow: draft.first_broker_login_flow,
                    post_broker_login_flow: None,
                    pkce_enabled: draft.pkce_enabled,
                    pkce_method: draft.pkce_method,
                    allow_admin_role_mapping,
                    extra_config: draft.extra_config,
                    mappers: draft.mappers,
                    role_mappers: draft.role_mappers,
                    hcl_blocks: draft.hcl_blocks,
                    span: decl.span,
                },
            );
        }
    }

    fn apply_idp_attr(
        &mut self,
        realm_name: &str,
        extern_idp: Option<&str>,
        alias: &str,
        draft: &mut IdpDraft,
        attr: &Attr,
    ) {
        match IdpAttr::from_path(&attr.path) {
            Some(IdpAttr::DisplayName) => draft.display_name = self.expect_string_val(&attr.value),
            Some(IdpAttr::Enabled) => self.set_bool(&mut draft.enabled, &attr.value),
            Some(IdpAttr::When) => {
                draft.when = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
            }
            Some(IdpAttr::BrokerClient) => match &attr.value.value {
                Expr::Path(p)
                    if p.segments.len() == 4
                        && p.segments[0].value == "realm"
                        && p.segments[2].value == "client" =>
                {
                    let ref_realm = p.segments[1].value.clone();
                    let ref_cid = ClientId::from(p.segments[3].value.clone());
                    draft.broker_client_id = ref_cid.clone();
                    draft.broker_client_span = p.span;
                    draft.broker_client_ref = Some((ref_realm, ref_cid, p.span));
                }
                Expr::String(s) => {
                    self.diags.push(
                        Diagnostic::error(
                            "E105",
                            format!(
                                "`broker_client` must be a client symbol (`realm.<src>.client.{s}`), not a string literal"
                            ),
                            attr.value.span,
                        )
                        .with_help(format!(
                            "declare `client \"{s}\" : broker {{}}` in the source realm and reference `broker_client = realm.<src>.client.{s}`"
                        )),
                    );
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        "`broker_client` must reference a declared `: broker` client in the source realm (e.g. `realm.core.client.ledger-broker`)",
                        attr.value.span,
                    ));
                }
            },
            Some(IdpAttr::BrokerName) => {
                draft.broker_client_name = self.expect_string_val(&attr.value)
            }
            Some(IdpAttr::Issuer) => draft.issuer = self.expect_string_val(&attr.value),
            Some(IdpAttr::ClientId) => {
                draft.ext_client_id = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
            }
            Some(IdpAttr::Secret) => {
                self.check_secret_var_expr(&attr.value, &format!("`idp \"{alias}\".secret`"));
                draft.ext_secret = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()));
            }
            Some(IdpAttr::DefaultScopes) => {
                if let Some(scopes) =
                    self.resolve_scope_list_in(realm_name, extern_idp, &attr.value)
                {
                    draft.default_scopes = scopes
                        .into_iter()
                        .map(|s| s.as_str().to_string())
                        .collect::<Vec<_>>()
                        .join(" ");
                }
            }
            Some(IdpAttr::ValidateSignature) => {
                self.set_bool(&mut draft.validate_signature, &attr.value)
            }
            Some(IdpAttr::BackchannelSupported) => {
                self.set_bool(&mut draft.backchannel_supported, &attr.value)
            }
            Some(IdpAttr::TrustEmail) => self.set_bool(&mut draft.trust_email, &attr.value),
            Some(IdpAttr::StoreToken) => self.set_bool(&mut draft.store_token, &attr.value),
            Some(IdpAttr::SyncMode) => {
                if let Some(mode) = self.expect_sync_mode(&attr.value) {
                    draft.sync_mode = mode;
                }
            }
            Some(IdpAttr::FirstBrokerLoginFlow) => {
                draft.first_broker_login_flow = self.parse_flow_ref(&attr.value);
            }
            Some(IdpAttr::Pkce) => {
                if let Some(val) = self.expect_enum_val(&attr.value, "pkce", &["S256", "none"]) {
                    if val == "none" {
                        draft.pkce_enabled = false;
                        draft.pkce_method = None;
                    } else {
                        draft.pkce_enabled = true;
                        draft.pkce_method = Some(val);
                    }
                }
            }
            Some(IdpAttr::AllowAdminRoleMapping) => match &attr.value.value {
                Expr::Bool(b) => draft.allow_admin_explicit = Some(*b),
                Expr::Path(p) if p.as_dotted() == "auto" => draft.allow_admin_explicit = None,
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
                            draft.allow_from_source_groups.push(p.clone());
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
                if let Some(map) = self.expect_string_map(&attr.value) {
                    draft.extra_config.extend(map);
                }
            }
            None => self.warn_unknown_attr(&attr.path, &format!("idp `{alias}`"), IdpAttr::SPECS),
        }
    }

    fn parse_flow_ref(&mut self, expr: &Spanned<Expr>) -> Option<String> {
        match &expr.value {
            Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("flow") => {
                Some(p.segments[1].value.clone())
            }
            _ => self.expect_string_val(expr),
        }
    }

    fn require_idp_field<T>(
        &mut self,
        value: Option<T>,
        kind_label: &str,
        alias: &str,
        field_spec: &str,
        span: Span,
    ) -> Option<T> {
        if value.is_none() {
            self.diags.push(Diagnostic::error(
                "E111",
                format!("{kind_label} IdP `{alias}` requires `{field_spec}`"),
                span,
            ));
        }
        value
    }

    pub(super) fn expect_sync_mode(&mut self, expr: &Spanned<Expr>) -> Option<SyncMode> {
        self.expect_enum_val(expr, "sync", SyncMode::DSL_VALUES)
            .and_then(|s| SyncMode::parse(&s))
    }

    fn resolve_provider_idp(
        &mut self,
        alias: &str,
        decl_span: Span,
        kind: &Spanned<String>,
        draft: &mut IdpDraft,
    ) -> Option<(HirIdpOrigin, String)> {
        let Some(idp_kind) = IdpKind::parse(&kind.value) else {
            self.diags.push(Diagnostic::error(
                "E107",
                format!(
                    "unknown IdP provider kind `{}`; expected `oidc`, `keycloak_oidc`, `saml`, `github`, `google`, `gitlab`, or `microsoft`",
                    kind.value
                ),
                kind.span,
            ));
            return None;
        };

        match idp_kind {
            IdpKind::Social(skind) => {
                let cid = self.require_idp_field(
                    draft.ext_client_id.take(),
                    "social",
                    alias,
                    "client_id = ...",
                    decl_span,
                )?;
                let sec = self.require_idp_field(
                    draft.ext_secret.take(),
                    "social",
                    alias,
                    "secret = ...",
                    decl_span,
                )?;
                Some((
                    HirIdpOrigin::Social {
                        kind: skind,
                        client_id: cid,
                        client_secret: sec,
                    },
                    skind.provider_id().to_string(),
                ))
            }
            IdpKind::KeycloakOidc | IdpKind::Oidc => {
                let provider_id = match idp_kind {
                    IdpKind::KeycloakOidc => "keycloak-oidc",
                    IdpKind::Oidc => "oidc",
                    _ => unreachable!(),
                };
                let iss = self.require_idp_field(
                    draft.issuer.take(),
                    "external",
                    alias,
                    "issuer = \"...\"",
                    decl_span,
                )?;
                let cid = self.require_idp_field(
                    draft.ext_client_id.take(),
                    "external",
                    alias,
                    "client_id = ...",
                    decl_span,
                )?;
                let sec = self.require_idp_field(
                    draft.ext_secret.take(),
                    "external",
                    alias,
                    "secret = ...",
                    decl_span,
                )?;
                Some((
                    HirIdpOrigin::ExternalIssuer {
                        issuer: iss,
                        client_id: cid,
                        client_secret: sec,
                    },
                    provider_id.to_string(),
                ))
            }
            IdpKind::Saml => None,
        }
    }

    fn lower_saml_idp(
        &mut self,
        realm_name: &str,
        decl: &IdpDecl,
        extern_decl: Option<&ExternIdpDecl>,
    ) {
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
            sync_mode: SyncMode::Import,
            trust_email: false,
            first_broker_login_flow: None,
            post_broker_login_flow: None,
            hcl_blocks: Vec::new(),
            span: decl.span,
        };
        let mut apply_saml_attr =
            |this: &mut Self, attr: &Attr| match SamlIdpAttr::from_path(&attr.path) {
                Some(SamlIdpAttr::DisplayName) => {
                    saml.display_name = this.expect_string_val(&attr.value)
                }
                Some(SamlIdpAttr::Enabled) => this.set_bool(&mut saml.enabled, &attr.value),
                Some(SamlIdpAttr::When) => {
                    saml.when = Some(this.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SamlIdpAttr::EntityId) => this.set_str(&mut saml.entity_id, &attr.value),
                Some(SamlIdpAttr::SsoUrl) => this.set_str(&mut saml.sso_url, &attr.value),
                Some(SamlIdpAttr::SloUrl) => saml.slo_url = this.expect_string_val(&attr.value),
                Some(SamlIdpAttr::SigningCertificate) => {
                    saml.signing_certificate =
                        Some(this.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(SamlIdpAttr::NameIdPolicyFormat) => {
                    saml.name_id_policy_format = this.expect_string_val(&attr.value)
                }
                Some(SamlIdpAttr::SyncMode) => {
                    if let Some(mode) = this.expect_sync_mode(&attr.value) {
                        saml.sync_mode = mode;
                    }
                }
                Some(SamlIdpAttr::TrustEmail) => this.set_bool(&mut saml.trust_email, &attr.value),
                Some(SamlIdpAttr::FirstBrokerLoginFlow) => {
                    saml.first_broker_login_flow = this.parse_flow_ref(&attr.value);
                }
                None => this.warn_unknown_attr(
                    &attr.path,
                    &format!("saml idp `{alias}`"),
                    SamlIdpAttr::SPECS,
                ),
            };
        if let Some(ext) = extern_decl {
            for item in &ext.items {
                if let ExternIdpItem::Attr(attr) = item {
                    apply_saml_attr(self, attr);
                }
            }
        }
        for item in &decl.items {
            match item {
                IdpItem::Attr(attr) => apply_saml_attr(self, attr),
                IdpItem::Hcl(s) => saml.hcl_blocks.push(s.value.clone()),
                IdpItem::MapClaim(m) => {
                    self.diags.push(Diagnostic::error(
                        "E106",
                        "OIDC `map claim` mappers are not supported inside SAML IdPs",
                        m.span,
                    ));
                }
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.saml_idps.insert(IdpAlias::from(alias), saml);
        }
    }
}
