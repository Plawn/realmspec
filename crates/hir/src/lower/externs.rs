//! Lowering for `extern idp`, `extern scope`, and `extern claim` declarations.

use std::collections::BTreeMap;

use realmspec_source::{Diagnostic, Span};
use realmspec_syntax::ast::*;

use crate::ids::{GroupPath, ScopeName};
use crate::lower::LowerCtx;
use crate::model::*;

fn format_extern_doc(
    label: &str,
    fallback_prefix: &str,
    name: &str,
    wire: Option<&str>,
    doc: Option<&str>,
    suffix: &str,
) -> Option<String> {
    Some(match (doc, wire) {
        (Some(d), Some(w)) => format!("{label} (`\"{w}\"`): {d}"),
        (Some(d), None) => format!("{label}: {d}"),
        (None, Some(w)) => format!("{fallback_prefix} `{name}` (`\"{w}\"`{suffix})"),
        (None, None) => format!("{fallback_prefix} `{name}`{suffix}"),
    })
}

impl LowerCtx {
    pub(super) fn lower_extern_idp(&mut self, decl: &ExternIdpDecl) {
        let name = decl.name.value.clone();
        if self.program.extern_idps.contains_key(&name) {
            self.diags.push(Diagnostic::error(
                "E102",
                format!("duplicate `extern idp {name}`"),
                decl.name.span,
            ));
            return;
        }
        let kind = match IdpKind::parse(&decl.kind.value) {
            Some(k) => k,
            None => {
                self.diags.push(Diagnostic::error(
                    "E107",
                    format!(
                        "unknown IdP provider kind `{}` on `extern idp {name}`; expected `oidc`, `keycloak_oidc`, `saml`, `github`, `google`, `gitlab`, or `microsoft`",
                        decl.kind.value
                    ),
                    decl.kind.span,
                ));
                IdpKind::Oidc
            }
        };

        let mut scopes = BTreeMap::new();
        let mut claims = BTreeMap::new();
        let mut groups = BTreeMap::new();

        for item in &decl.items {
            match item {
                ExternIdpItem::Attr(_) => {}
                ExternIdpItem::Scope(s) => {
                    let sname = s.name.value.clone();
                    if scopes.contains_key(sname.as_str()) {
                        self.diags.push(Diagnostic::error(
                            "E102",
                            format!("duplicate `scope {sname}` in `extern idp {name}`"),
                            s.name.span,
                        ));
                        continue;
                    }
                    let sym = self.build_extern_symbol(
                        s,
                        SymbolKind::ExternScope,
                        format!("extern.idp.{name}.scope.{sname}"),
                        format!("`{name}` scope `{sname}`"),
                        "External scope",
                        &format!(" on `{name}`"),
                        &format!("`scope {sname}` of `extern idp {name}`"),
                    );
                    scopes.insert(ScopeName::from(sname), sym);
                }
                ExternIdpItem::Claim(c) => {
                    let cname = c.name.value.clone();
                    if claims.contains_key(cname.as_str()) {
                        self.diags.push(Diagnostic::error(
                            "E102",
                            format!("duplicate `claim {cname}` in `extern idp {name}`"),
                            c.name.span,
                        ));
                        continue;
                    }
                    let sym = self.build_extern_symbol(
                        c,
                        SymbolKind::ExternClaim,
                        format!("extern.idp.{name}.claim.{cname}"),
                        format!("`{name}` claim `{cname}`"),
                        "External claim",
                        &format!(" on `{name}`"),
                        &format!("`claim {cname}` of `extern idp {name}`"),
                    );
                    claims.insert(cname, sym);
                }
                ExternIdpItem::Group(g) => {
                    self.collect_extern_idp_group(&name, None, g, &mut groups);
                }
            }
        }

        let idp_doc = Some(match &decl.doc {
            Some(d) => format!("`extern idp {name} : {}` — {d}", decl.kind.value),
            None => format!(
                "External Identity Provider `{name}` (`:{}`)",
                decl.kind.value
            ),
        });
        self.program.symbols.define_with_doc(
            SymbolKind::ExternIdp,
            format!("extern.idp.{name}"),
            decl.name.span,
            idp_doc.clone(),
        );
        self.program.extern_idps.insert(
            name.clone(),
            ExternIdp {
                name: name.clone(),
                kind,
                scopes,
                claims,
                groups,
                doc: idp_doc,
                span: decl.span,
            },
        );
        self.extern_idp_decls.insert(name, decl.clone());
    }

    fn collect_extern_idp_group(
        &mut self,
        idp_name: &str,
        parent: Option<&GroupPath>,
        decl: &ExternGroupDecl,
        out: &mut BTreeMap<GroupPath, Span>,
    ) {
        let gpath = match parent {
            Some(p) => p.child(&decl.name.value),
            None => GroupPath::from(decl.name.value.clone()),
        };
        if out.contains_key(&gpath) {
            self.diags.push(Diagnostic::error(
                "E102",
                format!("duplicate group `{gpath}` in `extern idp {idp_name}`"),
                decl.name.span,
            ));
            return;
        }
        let gdoc = Some(match &decl.doc {
            Some(d) => format!("External group `{idp_name}.group.{gpath}` — {d}"),
            None => format!("External group `{idp_name}.group.{gpath}`"),
        });
        self.program.symbols.define_with_doc(
            SymbolKind::Group,
            format!("extern.idp.{idp_name}.group.{gpath}"),
            decl.name.span,
            gdoc,
        );
        out.insert(gpath.clone(), decl.name.span);
        for child in &decl.children {
            self.collect_extern_idp_group(idp_name, Some(&gpath), child, out);
        }
    }

    pub(super) fn lower_extern_scope(&mut self, decl: &ExternDecl) {
        let name = decl.name.value.clone();
        if self.program.extern_scopes.contains_key(name.as_str()) {
            self.diags.push(Diagnostic::error(
                "E102",
                format!("duplicate `extern scope {name}`"),
                decl.name.span,
            ));
            return;
        }
        let sym = self.build_extern_symbol(
            decl,
            SymbolKind::ExternScope,
            format!("extern.scope.{name}"),
            format!("`extern scope {name}`"),
            "External OIDC scope",
            "",
            &format!("`extern scope {name}`"),
        );
        self.program
            .extern_scopes
            .insert(ScopeName::from(name), sym);
    }

    pub(super) fn lower_extern_claim(&mut self, decl: &ExternDecl) {
        let name = decl.name.value.clone();
        if self.program.extern_claims.contains_key(name.as_str()) {
            self.diags.push(Diagnostic::error(
                "E102",
                format!("duplicate `extern claim {name}`"),
                decl.name.span,
            ));
            return;
        }
        let sym = self.build_extern_symbol(
            decl,
            SymbolKind::ExternClaim,
            format!("extern.claim.{name}"),
            format!("`extern claim {name}`"),
            "External JWT claim",
            "",
            &format!("`extern claim {name}`"),
        );
        self.program.extern_claims.insert(name, sym);
    }

    #[allow(clippy::too_many_arguments)]
    fn build_extern_symbol(
        &mut self,
        decl: &ExternDecl,
        kind: SymbolKind,
        sym_prefix: String,
        doc_label: String,
        fallback_prefix: &str,
        fallback_suffix: &str,
        dup_ctx: &str,
    ) -> ExternSymbol {
        let name = decl.name.value.clone();
        let wire_name = decl
            .wire_name
            .as_ref()
            .map(|w| w.value.clone())
            .unwrap_or_else(|| name.clone());
        let doc = format_extern_doc(
            &doc_label,
            fallback_prefix,
            &name,
            decl.wire_name.as_ref().map(|w| w.value.as_str()),
            decl.doc.as_deref(),
            fallback_suffix,
        );

        let mut values = BTreeMap::new();
        for v in &decl.values {
            let vname = v.name.value.clone();
            if values.contains_key(&vname) {
                self.diags.push(Diagnostic::error(
                    "E102",
                    format!("duplicate value `{vname}` in {dup_ctx}"),
                    v.name.span,
                ));
                continue;
            }
            let wire_value = v
                .wire_value
                .as_ref()
                .map(|w| w.value.clone())
                .unwrap_or_else(|| vname.clone());
            let vdoc = Some(match &v.doc {
                Some(d) => format!("`{name}.{vname}` = `\"{wire_value}\"` — {d}"),
                None => format!("`{name}.{vname}` = `\"{wire_value}\"`"),
            });
            self.program.symbols.define_with_doc(
                SymbolKind::ExternClaimValue,
                format!("{sym_prefix}.{vname}"),
                v.name.span,
                vdoc.clone(),
            );
            values.insert(
                vname.clone(),
                ExternClaimVariant {
                    name: vname,
                    wire_value,
                    doc: vdoc,
                    span: v.span,
                },
            );
        }

        self.program
            .symbols
            .define_with_doc(kind, sym_prefix, decl.name.span, doc.clone());

        ExternSymbol {
            name,
            wire_name,
            values,
            doc,
            span: decl.span,
        }
    }
}
