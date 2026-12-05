use realmspec_source::{Diagnostic, DiagnosticFix, Span};
use realmspec_syntax::ast::*;

use crate::ids::*;
use crate::lower::{LowerCtx, extract_group_path_from_ref};
use crate::model::*;

use super::IdpDraft;

impl LowerCtx {
    pub(super) fn resolve_admin_role_mapping(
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
            None if grants_admin_role => {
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
            }
            None => false,
        }
    }

    pub(super) fn resolve_same_instance_idp(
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
}
