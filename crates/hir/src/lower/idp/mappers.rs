use realmspec_source::Diagnostic;
use realmspec_syntax::ast::*;

use crate::catalogue::IdpMapperOption;
use crate::ids::*;
use crate::lower::LowerCtx;
use crate::model::*;

use super::IdpDraft;

impl LowerCtx {
    pub(super) fn lower_idp_claim_mapper(
        &mut self,
        realm_name: &str,
        is_intra_instance: bool,
        extern_idp: Option<&str>,
        draft: &mut IdpDraft,
        m: &IdpClaimMapperDecl,
    ) {
        let Some((claim_wire, expected_val, expected_label)) =
            self.resolve_idp_mapper_source(realm_name, is_intra_instance, extern_idp, m)
        else {
            return;
        };
        if claim_wire == "groups" {
            draft.needs_groups_claim_on_broker = true;
        }

        // Support `-> role.<name>` (oidc-role-idp-mapper) as well as `-> group.<path>`
        if m.target_group.segments.len() == 2 && m.target_group.first() == Some("role") {
            let role_name = m.target_group.segments[1].value.clone();
            let (mapper_sync, mapper_name, _) = self.parse_idp_mapper_options(
                &m.options,
                format!("{expected_label} → role.{role_name}"),
                false,
                "IdP role mapper",
            );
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

        let (mapper_sync, mapper_name, regex) = self.parse_idp_mapper_options(
            &m.options,
            format!("{expected_label} → {target_group}"),
            true,
            "IdP mapper",
        );

        draft.mappers.push(IdpClaimGroupMapper {
            name: mapper_name,
            claim: claim_wire,
            expected_value: expected_val,
            target_group_path: target_group,
            sync_mode: mapper_sync,
            regex,
        });
    }

    fn resolve_idp_mapper_source(
        &mut self,
        realm_name: &str,
        is_intra_instance: bool,
        extern_idp: Option<&str>,
        m: &IdpClaimMapperDecl,
    ) -> Option<(String, String, String)> {
        if let Some(c) = &m.claim {
            let claim_wire = self.resolve_claim_symbol_in(realm_name, extern_idp, c);
            let (val, label) = match &m.expected.value {
                Expr::String(s) => (s.clone(), s.clone()),
                Expr::Path(p)
                    if (p.segments.len() >= 4
                        && p.first() == Some("realm")
                        && p.segments[2].value == "group")
                        || (p.segments.len() >= 3 && p.segments[1].value == "group") =>
                {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!(
                            "use `map {} -> ...` directly for group mappings instead of `map claim {} == ...`",
                            p.as_dotted(),
                            c.value
                        ),
                        m.span,
                    ));
                    return None;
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
                        return None;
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
                            .with_help(format!(
                                "use `{}.{variant}` or match `claim {claim_alias}`",
                                c.value
                            )),
                        );
                        return None;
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
                        return None;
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
                    return None;
                }
            };
            return Some((claim_wire, val, label));
        }

        match &m.expected.value {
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
                    return None;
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
                Some(("groups".to_string(), leaf.clone(), leaf))
            }
            // 2. External IdP group `map extern.idp.<ext>.group.<g> -> group.<dst>`
            Expr::Path(p)
                if p.segments.len() >= 5
                    && p.segments[0].value == "extern"
                    && p.segments[1].value == "idp"
                    && p.segments[3].value == "group" =>
            {
                let ext_name = &p.segments[2].value;
                let (val, label) = self.resolve_extern_idp_group_ref(p)?;
                if extern_idp != Some(ext_name.as_str()) {
                    self.diags.push(Diagnostic::error(
                        "E105",
                        format!(
                            "group mapping `map extern.idp.{ext_name}.group.<g> -> <target>` is only valid inside `idp from extern.idp.{ext_name}`"
                        ),
                        m.span,
                    ));
                    return None;
                }
                Some(("groups".to_string(), val, label))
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
                None
            }
            Expr::Path(p) if p.segments.len() == 2 => {
                let claim_alias = &p.segments[0].value;
                let variant = &p.segments[1].value;
                self.diags.push(Diagnostic::error(
                    "E105",
                    format!(
                        "expected explicit `map claim {claim_alias} == {claim_alias}.{variant} -> ...`"
                    ),
                    m.span,
                ));
                None
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E105",
                    "expected `map realm.<src>.group.<g> -> ...`, `map extern.idp.<ext>.group.<g> -> ...`, or `map claim <name> == ... -> ...`",
                    m.expected.span,
                ));
                None
            }
        }
    }

    fn parse_idp_mapper_options(
        &mut self,
        options: &[MapperOption],
        default_name: String,
        allow_regex: bool,
        kind_label: &str,
    ) -> (SyncMode, String, bool) {
        let mut sync_mode = SyncMode::Force;
        let mut name = default_name;
        let mut regex = false;
        for opt in options {
            match opt {
                MapperOption::Named { key, value } => match IdpMapperOption::parse(&key.value) {
                    Some(IdpMapperOption::Sync) => {
                        if let Some(mode) = self.expect_sync_mode(value) {
                            sync_mode = mode;
                        }
                    }
                    Some(IdpMapperOption::Name) => {
                        if let Some(s) = self.expect_string_val(value) {
                            name = s;
                        }
                    }
                    Some(IdpMapperOption::Regex) if allow_regex => {
                        if let Some(b) = self.expect_bool_val(value) {
                            regex = b;
                        }
                    }
                    _ => {
                        self.diags.push(Diagnostic::warning(
                            "W102",
                            format!("unknown {kind_label} option `{}`", key.value),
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
        (sync_mode, name, regex)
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
}
