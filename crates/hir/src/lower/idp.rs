use std::collections::{BTreeMap, HashMap};

use realmspec_source::{Diagnostic, DiagnosticFix, Span};
use realmspec_syntax::ast::*;

use crate::attrs::{IdpAttr, SamlIdpAttr};
use crate::ids::*;
use crate::lower::{LowerCtx, extract_group_path_from_ref};
use crate::model::*;

struct IdpDraft {
    display_name: Option<String>,
    enabled: bool,
    when: Option<HclExpr>,
    /// Explicit `broker_client = realm.<src>.client.<id>` reference when provided.
    broker_client_ref: Option<(String, ClientId, Span)>,
    broker_client_id: ClientId,
    broker_client_span: Span,
    broker_client_name: Option<String>,
    issuer: Option<String>,
    ext_client_id: Option<HclExpr>,
    ext_secret: Option<HclExpr>,
    default_scopes: String,
    validate_signature: bool,
    backchannel_supported: bool,
    trust_email: bool,
    store_token: bool,
    sync_mode: String,
    first_broker_login_flow: Option<String>,
    pkce_enabled: bool,
    pkce_method: Option<String>,
    allow_admin_explicit: Option<bool>,
    allow_from_source_groups: Vec<Path>,
    extra_config: BTreeMap<String, String>,
    hcl_blocks: Vec<String>,
    mappers: Vec<IdpClaimGroupMapper>,
    role_mappers: Vec<IdpClaimRoleMapper>,
    needs_groups_claim_on_broker: bool,
    mapped_target_groups: Vec<GroupPath>,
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
            sync_mode: "IMPORT".to_string(),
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

        let is_saml = extern_decl.as_ref().is_some_and(|e| e.kind.value == "saml");
        if is_saml {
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
                if let Some(s) =
                    self.expect_enum_val(&attr.value, "sync", &["import", "force", "legacy"])
                {
                    draft.sync_mode = s.to_uppercase();
                }
            }
            Some(IdpAttr::FirstBrokerLoginFlow) => {
                draft.first_broker_login_flow = match &attr.value.value {
                    Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("flow") => {
                        Some(p.segments[1].value.clone())
                    }
                    _ => self.expect_string_val(&attr.value),
                };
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

    fn lower_idp_claim_mapper(
        &mut self,
        realm_name: &str,
        is_intra_instance: bool,
        extern_idp: Option<&str>,
        draft: &mut IdpDraft,
        m: &IdpClaimMapperDecl,
    ) {
        let (claim_wire, expected_val, expected_label) = match &m.claim {
            Some(c) => {
                let claim_wire = self.resolve_claim_symbol_in(realm_name, extern_idp, c);
                let (val, label) = match &m.expected.value {
                    Expr::String(s) => (s.clone(), s.clone()),
                    Expr::Path(p)
                        if (p.segments.len() >= 4
                            && p.first() == Some("realm")
                            && p.segments[2].value == "group")
                            || (p.segments.len() >= 3 && p.segments[1].value == "group") =>
                    {
                        self.diags.push(
                            Diagnostic::error(
                                "E105",
                                format!(
                                    "use `map {} -> ...` directly for group mappings instead of `map claim {} == ...`",
                                    p.as_dotted(),
                                    c.value
                                ),
                                m.span,
                            ),
                        );
                        return;
                    }
                    Expr::Path(p) if p.segments.len() == 2 => {
                        let claim_alias = &p.segments[0].value;
                        let variant = &p.segments[1].value;
                        let Some((prefix, ext)) =
                            self.lookup_extern_claim(realm_name, extern_idp, claim_alias)
                        else {
                            self.diags.push(Diagnostic::error(
                                "E103",
                                format!(
                                    "unknown extern claim `{claim_alias}` in `{claim_alias}.{variant}`"
                                ),
                                p.span,
                            ));
                            return;
                        };
                        if claim_alias != &c.value {
                            self.diags.push(
                                Diagnostic::error(
                                    "E105",
                                    format!(
                                        "claim value `{claim_alias}.{variant}` belongs to `extern claim {claim_alias}`, expected a value of `{}`",
                                        c.value
                                    ),
                                    p.span,
                                )
                                .with_help(format!("use `{}.{variant}` or match `claim {claim_alias}`", c.value)),
                            );
                            return;
                        }
                        let Some(var_entry) = ext.values.get(variant.as_str()) else {
                            let known: Vec<&str> = ext.values.keys().map(String::as_str).collect();
                            let help = if known.is_empty() {
                                format!("add `{variant}` inside `claim {claim_alias} {{ ... }}`")
                            } else {
                                format!(
                                    "known values on claim `{claim_alias}`: {}",
                                    known.join(", ")
                                )
                            };
                            self.diags.push(
                                Diagnostic::error(
                                    "E103",
                                    format!(
                                        "unknown value `{variant}` on extern claim `{claim_alias}`"
                                    ),
                                    p.segments[1].span,
                                )
                                .with_help(help),
                            );
                            return;
                        };
                        let wire_value = var_entry.wire_value.clone();
                        let label = var_entry.name.clone();
                        self.program
                            .symbols
                            .record_ref(&format!("{prefix}.{variant}"), p.span);
                        (wire_value, label)
                    }
                    _ => {
                        self.diags.push(Diagnostic::error(
                            "E105",
                            "expected typed claim value (`<claim>.<variant>`) or string/regex literal after `==` in IdP claim mapper",
                            m.expected.span,
                        ));
                        return;
                    }
                };
                (claim_wire, val, label)
            }
            None => match &m.expected.value {
                // 1. Intra-instance source group `map realm.<src>.group.<g> -> group.<dst>`
                Expr::Path(p)
                    if p.segments.len() >= 4
                        && p.first() == Some("realm")
                        && p.segments[2].value == "group" =>
                {
                    if !is_intra_instance {
                        self.diags.push(Diagnostic::error(
                            "E105",
                            "group mapping `map realm.<src>.group.<g> -> <target>` is only valid on intra-instance IdPs (`idp from realm.<src>`)",
                            m.span,
                        ));
                        return;
                    }
                    let r = &p.segments[1].value;
                    let gp = p.segments[3..]
                        .iter()
                        .map(|s| s.value.as_str())
                        .collect::<Vec<_>>()
                        .join("/");
                    self.program
                        .symbols
                        .record_ref(&format!("realm.{r}.group.{gp}"), p.span);
                    let leaf = p
                        .segments
                        .last()
                        .map(|s| s.value.clone())
                        .unwrap_or_default();
                    ("groups".to_string(), leaf.clone(), leaf)
                }
                // 2. External IdP group `map extern.idp.<ext>.group.<g> -> group.<dst>`
                Expr::Path(p)
                    if p.segments.len() >= 5
                        && p.segments[0].value == "extern"
                        && p.segments[1].value == "idp"
                        && p.segments[3].value == "group" =>
                {
                    let ext_name = &p.segments[2].value;
                    let Some((val, label)) = self.resolve_extern_idp_group_ref(p) else {
                        return;
                    };
                    if extern_idp != Some(ext_name.as_str()) {
                        self.diags.push(Diagnostic::error(
                            "E105",
                            format!(
                                "group mapping `map extern.idp.{ext_name}.group.<g> -> <target>` is only valid inside `idp from extern.idp.{ext_name}`"
                            ),
                            m.span,
                        ));
                        return;
                    }
                    ("groups".to_string(), val, label)
                }
                Expr::Path(p) if p.segments.len() >= 3 && p.segments[1].value == "group" => {
                    let ext_name = &p.segments[0].value;
                    let gp = p.segments[2..]
                        .iter()
                        .map(|s| s.value.as_str())
                        .collect::<Vec<_>>()
                        .join(".");
                    self.diags.push(
                        Diagnostic::error(
                            "E105",
                            format!(
                                "external IdP group mapping `{}` must use the `extern.idp.` prefix",
                                p.as_dotted()
                            ),
                            p.span,
                        )
                        .with_help(format!(
                            "write `map extern.idp.{ext_name}.group.{gp} -> ...`"
                        )),
                    );
                    return;
                }
                Expr::Path(p) if p.segments.len() == 2 => {
                    let claim_alias = &p.segments[0].value;
                    let variant = &p.segments[1].value;
                    self.diags.push(
                        Diagnostic::error(
                            "E105",
                            format!(
                                "expected explicit `map claim {claim_alias} == {claim_alias}.{variant} -> ...`"
                            ),
                            m.span,
                        ),
                    );
                    return;
                }
                _ => {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        "expected `map realm.<src>.group.<g> -> ...`, `map extern.idp.<ext>.group.<g> -> ...`, or `map claim <name> == ... -> ...`",
                        m.expected.span,
                    ));
                    return;
                }
            },
        };
        if claim_wire == "groups" {
            draft.needs_groups_claim_on_broker = true;
        }

        // Support `-> role.<name>` (oidc-role-idp-mapper) as well as `-> group.<path>`
        if m.target_group.segments.len() == 2 && m.target_group.first() == Some("role") {
            let role_name = m.target_group.segments[1].value.clone();
            let mut mapper_sync = "FORCE".to_string();
            let mut mapper_name = format!("{expected_label} → role.{role_name}");
            for opt in &m.options {
                match opt {
                    MapperOption::Named { key, value } => match key.value.as_str() {
                        "sync" => {
                            if let Some(s) =
                                self.expect_enum_val(value, "sync", &["import", "force", "legacy"])
                            {
                                mapper_sync = s.to_uppercase();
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
                                format!("unknown IdP role mapper option `{other}`"),
                                key.span,
                            ));
                        }
                    },
                    MapperOption::Flag(f) => {
                        self.diags.push(Diagnostic::warning(
                            "W102",
                            format!("unknown IdP mapper flag `{}`", f.value),
                            f.span,
                        ));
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
                    format!("unknown target role `{role_name}` in realm `{realm_name}`"),
                    m.target_group.span,
                ));
            } else {
                self.program.symbols.record_ref(
                    &format!("realm.{realm_name}.role.{role_name}"),
                    m.target_group.span,
                );
            }
            draft.role_mappers.push(IdpClaimRoleMapper {
                name: mapper_name,
                claim: claim_wire,
                expected_value: expected_val,
                target_role: RoleName::from(role_name),
                sync_mode: mapper_sync,
            });
            return;
        }

        let target_group = GroupPath::from(
            if m.target_group.segments.len() >= 2 && m.target_group.first() == Some("group") {
                m.target_group.segments[1..]
                    .iter()
                    .map(|s| s.value.as_str())
                    .collect::<Vec<_>>()
                    .join("/")
            } else {
                m.target_group.as_dotted()
            },
        );

        if !self
            .program
            .realms
            .get(realm_name)
            .is_some_and(|r| r.groups.contains_key(&target_group))
        {
            self.diags.push(Diagnostic::error(
                "E103",
                format!("unknown target group `{target_group}` in realm `{realm_name}`"),
                m.target_group.span,
            ));
        } else {
            self.program.symbols.record_ref(
                &format!("realm.{realm_name}.group.{target_group}"),
                m.target_group.span,
            );
            draft.mapped_target_groups.push(target_group.clone());
        }

        let mut mapper_sync = "FORCE".to_string();
        let mut regex = false;
        let mut mapper_name = format!("{expected_label} → {target_group}");
        for opt in &m.options {
            match opt {
                MapperOption::Named { key, value } => match key.value.as_str() {
                    "sync" => {
                        if let Some(s) =
                            self.expect_enum_val(value, "sync", &["import", "force", "legacy"])
                        {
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
                },
                MapperOption::Flag(f) => {
                    self.diags.push(Diagnostic::warning(
                        "W102",
                        format!("unknown IdP mapper flag `{}`", f.value),
                        f.span,
                    ));
                }
            }
        }

        draft.mappers.push(IdpClaimGroupMapper {
            name: mapper_name,
            claim: claim_wire,
            expected_value: expected_val,
            target_group_path: target_group,
            sync_mode: mapper_sync,
            regex,
        });
    }

    fn resolve_admin_role_mapping(
        &mut self,
        realm_name: &str,
        alias: &str,
        decl: &IdpDecl,
        draft: &IdpDraft,
    ) -> bool {
        let grants_admin_role = self.program.realms.get(realm_name).is_some_and(|r| {
            draft.mapped_target_groups.iter().any(|gp| {
                r.groups.get(gp).is_some_and(|g| {
                    g.roles.iter().any(|rr| match rr {
                        RoleRef::BuiltinClientRole { client_id, .. }
                        | RoleRef::ClientRole { client_id, .. } => client_id == "realm-management",
                        _ => false,
                    })
                })
            })
        });

        match draft.allow_admin_explicit {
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
                                "IdP `{realm_name}/{alias}` grants `realm-management.*` admin roles via a mapped group — RealmSpec automatically enabled `allow_admin_role_mapping = true` (Keycloak 26+ otherwise blocks admin role mapping from IdPs)"
                            ),
                            decl.alias.span,
                        )
                        .with_help("add `allow_admin_role_mapping = true` in this `idp` block to acknowledge explicitly, or `false` to disable")
                        .with_fix(DiagnosticFix::InsertAfterLine {
                            title: "Explicitly acknowledge with `allow_admin_role_mapping = true`"
                                .to_string(),
                            text: "    allow_admin_role_mapping = true\n".to_string(),
                            preferred: true,
                        }),
                    );
                    true
                } else {
                    false
                }
            }
        }
    }

    fn resolve_same_instance_idp(
        &mut self,
        realm_name: &str,
        alias: &str,
        decl_span: Span,
        path: &Path,
        draft: &IdpDraft,
    ) -> Option<(HirIdpOrigin, String)> {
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
            return None;
        }
        self.program
            .symbols
            .record_ref(&format!("realm.{source_realm}"), path.span);

        let base_url = self.provider_base_url_template();
        let broker_redirect = format!("{base_url}/realms/{realm_name}/broker/{alias}/endpoint");

        let broker_client_id = if let Some((ref_realm, ref_cid, ref_span)) =
            &draft.broker_client_ref
        {
            if ref_realm != &source_realm {
                self.diags.push(Diagnostic::error(
                    "E108",
                    format!(
                        "`broker_client` references realm `{ref_realm}`, which does not match IdP source `from realm.{source_realm}`"
                    ),
                    *ref_span,
                ));
                return None;
            }
            let exists = self
                .program
                .realms
                .get(source_realm.as_str())
                .is_some_and(|r| r.clients.contains_key(ref_cid));
            if !exists {
                self.diags.push(
                    Diagnostic::error(
                        "E103",
                        format!("unknown broker client `realm.{source_realm}.client.{ref_cid}`"),
                        *ref_span,
                    )
                    .with_help(format!(
                        "declare `client \"{ref_cid}\" : broker {{}}` in realm `{source_realm}`"
                    )),
                );
                return None;
            }
            self.program
                .symbols
                .record_ref(&format!("realm.{source_realm}.client.{ref_cid}"), *ref_span);
            ref_cid.clone()
        } else {
            draft.broker_client_id.clone()
        };

        if let Some(src) = self.program.realms.get_mut(source_realm.as_str()) {
            let broker = src
                .clients
                .entry(broker_client_id.clone())
                .or_insert_with(|| {
                    let mut c = Client::new(broker_client_id.as_str(), decl_span);
                    c.is_broker = true;
                    c.name = draft.broker_client_name.clone();
                    c.public = false;
                    c.standard_flow = true;
                    c.implicit_flow = false;
                    c.direct_access_grants = false;
                    c.web_origins_explicit = true;
                    c
                });
            broker.is_broker = true;
            if broker.name.is_none() {
                broker.name = draft.broker_client_name.clone();
            }
            if !broker.redirect_uris.contains(&broker_redirect) {
                broker.redirect_uris.push(broker_redirect);
            }
            if draft.needs_groups_claim_on_broker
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
            if !draft.allow_from_source_groups.is_empty() {
                broker
                    .roles
                    .entry(RoleName::from("access"))
                    .or_insert_with(|| Role {
                        name: RoleName::from("access"),
                        description: Some(format!("Allowed to sign in to {realm_name} (broker)")),
                        composite_roles: Vec::new(),
                        auto_generated: true,
                        span: decl_span,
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
                draft.broker_client_span,
                Some(format!(
                    "Auto-created broker client in `{source_realm}` for cross-realm IdP `{realm_name}/{alias}`"
                )),
            );
        }

        // Wire `allow_from_source_groups` in source realm (grant `<broker>.access`)
        for gpath in &draft.allow_from_source_groups {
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
                    description: None,
                    parent_path: gp.parent(),
                    path: gp,
                    roles: Vec::new(),
                    hcl_blocks: Vec::new(),
                    span: gpath.span,
                });
                let rref = RoleRef::ClientRole {
                    realm: RealmName::from(source_realm.clone()),
                    client_id: broker_client_id.clone(),
                    name: RoleName::from("access"),
                };
                if !grp.roles.contains(&rref) {
                    grp.roles.push(rref);
                }
            }
        }

        Some((
            HirIdpOrigin::SameInstanceRealm {
                source_realm: RealmName::from(source_realm),
                broker_client_id,
                base_url,
            },
            "keycloak-oidc".to_string(),
        ))
    }

    fn resolve_provider_idp(
        &mut self,
        alias: &str,
        decl_span: Span,
        kind: &realmspec_source::Spanned<String>,
        draft: &mut IdpDraft,
    ) -> Option<(HirIdpOrigin, String)> {
        let social = match kind.value.as_str() {
            "github" => Some((SocialIdpKind::GitHub, "github")),
            "google" => Some((SocialIdpKind::Google, "google")),
            "gitlab" => Some((SocialIdpKind::GitLab, "gitlab")),
            "microsoft" => Some((SocialIdpKind::Microsoft, "microsoft")),
            _ => None,
        };
        if let Some((skind, pid)) = social {
            let Some(cid) = draft.ext_client_id.take() else {
                self.diags.push(Diagnostic::error(
                    "E111",
                    format!("social IdP `{alias}` requires `client_id = ...`"),
                    decl_span,
                ));
                return None;
            };
            let Some(sec) = draft.ext_secret.take() else {
                self.diags.push(Diagnostic::error(
                    "E111",
                    format!("social IdP `{alias}` requires `secret = ...`"),
                    decl_span,
                ));
                return None;
            };
            return Some((
                HirIdpOrigin::Social {
                    kind: skind,
                    client_id: cid,
                    client_secret: sec,
                },
                pid.to_string(),
            ));
        }

        let provider_id = match kind.value.as_str() {
            "keycloak_oidc" | "keycloak-oidc" => "keycloak-oidc".to_string(),
            "oidc" => "oidc".to_string(),
            other => {
                self.diags.push(Diagnostic::error(
                    "E107",
                    format!(
                        "unknown IdP provider kind `{other}`; expected `oidc`, `keycloak_oidc`, `saml`, `github`, `google`, `gitlab`, or `microsoft`"
                    ),
                    kind.span,
                ));
                return None;
            }
        };
        let Some(iss) = draft.issuer.take() else {
            self.diags.push(Diagnostic::error(
                "E111",
                format!("external IdP `{alias}` requires `issuer = \"...\"`"),
                decl_span,
            ));
            return None;
        };
        let Some(cid) = draft.ext_client_id.take() else {
            self.diags.push(Diagnostic::error(
                "E111",
                format!("external IdP `{alias}` requires `client_id = ...`"),
                decl_span,
            ));
            return None;
        };
        let Some(sec) = draft.ext_secret.take() else {
            self.diags.push(Diagnostic::error(
                "E111",
                format!("external IdP `{alias}` requires `secret = ...`"),
                decl_span,
            ));
            return None;
        };
        Some((
            HirIdpOrigin::ExternalIssuer {
                issuer: iss,
                client_id: cid,
                client_secret: sec,
            },
            provider_id,
        ))
    }

    fn resolve_extern_idp_group_ref(&mut self, p: &Path) -> Option<(String, String)> {
        let ext_name = &p.segments[2].value;
        let gp = p.segments[4..]
            .iter()
            .map(|s| s.value.as_str())
            .collect::<Vec<_>>()
            .join("/");
        let Some(ext) = self.program.extern_idps.get(ext_name.as_str()) else {
            self.diags.push(Diagnostic::error(
                "E103",
                format!("unknown `extern idp` `{ext_name}` in `{}`", p.as_dotted()),
                p.segments[2].span,
            ));
            return None;
        };
        if !ext.groups.contains_key(gp.as_str()) {
            self.diags.push(
                Diagnostic::error(
                    "E103",
                    format!("unknown group `{gp}` in `extern idp {ext_name}`"),
                    p.span,
                )
                .with_help(format!(
                    "declare `group \"{gp}\"` inside `extern idp {ext_name} {{ ... }}`"
                )),
            );
            return None;
        }
        self.program
            .symbols
            .record_ref(&format!("extern.idp.{ext_name}.group.{gp}"), p.span);
        let leaf = p
            .segments
            .last()
            .map(|s| s.value.clone())
            .unwrap_or_default();
        Some((leaf.clone(), leaf))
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
            sync_mode: "IMPORT".to_string(),
            trust_email: false,
            first_broker_login_flow: None,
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
                    if let Some(s) =
                        this.expect_enum_val(&attr.value, "sync", &["import", "force", "legacy"])
                    {
                        saml.sync_mode = s.to_uppercase();
                    }
                }
                Some(SamlIdpAttr::TrustEmail) => this.set_bool(&mut saml.trust_email, &attr.value),
                Some(SamlIdpAttr::FirstBrokerLoginFlow) => {
                    saml.first_broker_login_flow = match &attr.value.value {
                        Expr::Path(p) if p.segments.len() == 2 && p.first() == Some("flow") => {
                            Some(p.segments[1].value.clone())
                        }
                        _ => this.expect_string_val(&attr.value),
                    };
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
