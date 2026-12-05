use realmspec_source::{Diagnostic, Span, Spanned};

use crate::ast::*;
use crate::parser::Parser;
use crate::token::TokenKind;

impl Parser {
    pub(super) fn parse_realm_decl(&mut self) -> Option<RealmDecl> {
        let start = self.expect_kw("realm")?;
        let name = self.expect_string()?;
        let mut templates = Vec::new();
        if self.eat(&TokenKind::Colon).is_some() {
            while let Some(t) = self.expect_ident() {
                templates.push(t);
                if self.eat(&TokenKind::Comma).is_none() {
                    break;
                }
            }
        }
        let (items, end) = self.parse_realm_body()?;
        Some(RealmDecl {
            name,
            templates,
            items,
            span: start.merge(end),
        })
    }

    pub(super) fn parse_realm_body(&mut self) -> Option<(Vec<RealmItem>, Span)> {
        self.expect(&TokenKind::LBrace)?;
        let mut items = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let doc = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            let before = self.pos;
            if let Some(item) = self.parse_realm_item(doc) {
                items.push(item);
            } else {
                if self.pos == before {
                    self.recover_in_block();
                }
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some((items, end))
    }

    fn parse_realm_item(&mut self, doc: Option<String>) -> Option<RealmItem> {
        if self.at_kw("let") && matches!(self.peek(1).kind, TokenKind::Ident(_)) {
            return Some(RealmItem::Let(self.parse_let_decl(doc)?));
        }
        if self.at_kw("tokens") && self.peek(1).kind == TokenKind::LBrace {
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::Tokens(BlockAttrs {
                attrs,
                span: start.merge(end),
            }));
        }
        if self.at_kw("themes") && self.peek(1).kind == TokenKind::LBrace {
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::Themes(BlockAttrs {
                attrs,
                span: start.merge(end),
            }));
        }
        if self.at_kw("roles") && self.peek(1).kind == TokenKind::LBrace {
            return Some(RealmItem::Roles(self.parse_roles_block()?));
        }
        if self.at_kw("group") {
            return Some(RealmItem::Group(self.parse_group_decl(doc)?));
        }
        if self.at_kw("client") {
            return Some(RealmItem::Client(self.parse_client_decl(doc)?));
        }
        if self.at_kw("client_scope") {
            return Some(RealmItem::ClientScope(self.parse_client_scope_decl(doc)?));
        }
        if self.at_kw("extern") {
            let sp = self.cur().span;
            self.diags.push(Diagnostic::error(
                "E010",
                "`extern` declarations are only allowed at top level (or inside `extern idp { ... }`)",
                sp,
            ));
            return None;
        }
        if self.at_kw("flow") {
            return Some(RealmItem::Flow(self.parse_flow_decl(doc)?));
        }
        if self.at_kw("flow_bindings") && self.peek(1).kind == TokenKind::LBrace {
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::FlowBindings(BlockAttrs {
                attrs,
                span: start.merge(end),
            }));
        }
        if self.at_kw("required_action") {
            let start = self.bump().span;
            let alias = self.expect_string()?;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::RequiredAction(RequiredActionDecl {
                alias,
                attrs,
                span: start.merge(end),
            }));
        }
        if self.at_kw("smtp") && self.peek(1).kind == TokenKind::LBrace {
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::Smtp(BlockAttrs {
                attrs,
                span: start.merge(end),
            }));
        }
        if self.at_kw("password_policy") && self.peek(1).kind == TokenKind::LBrace {
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::PasswordPolicy(BlockAttrs {
                attrs,
                span: start.merge(end),
            }));
        }
        if self.at_kw("otp_policy") && self.peek(1).kind == TokenKind::LBrace {
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::OtpPolicy(BlockAttrs {
                attrs,
                span: start.merge(end),
            }));
        }
        if self.at_kw("brute_force") && self.peek(1).kind == TokenKind::LBrace {
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::BruteForce(BlockAttrs {
                attrs,
                span: start.merge(end),
            }));
        }
        if (self.at_kw("webauthn") || self.at_kw("webauthn_passwordless"))
            && self.peek(1).kind == TokenKind::LBrace
        {
            let passwordless = self.at_kw("webauthn_passwordless");
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::WebAuthn {
                passwordless,
                block: BlockAttrs {
                    attrs,
                    span: start.merge(end),
                },
            });
        }
        if self.at_kw("events") && self.peek(1).kind == TokenKind::LBrace {
            let start = self.bump().span;
            let (attrs, end) = self.parse_attr_block()?;
            return Some(RealmItem::Events(BlockAttrs {
                attrs,
                span: start.merge(end),
            }));
        }
        if self.at_kw("user_profile") && self.peek(1).kind == TokenKind::LBrace {
            return Some(RealmItem::UserProfile(self.parse_user_profile_decl()?));
        }
        if self.at_kw("localization") && self.peek(1).kind == TokenKind::LBrace {
            return Some(RealmItem::Localization(self.parse_localization_decl()?));
        }
        if self.at_kw("organization") {
            return Some(RealmItem::Organization(
                self.parse_named_block_decl("organization", doc)?,
            ));
        }
        if self.at_kw("ldap") {
            return Some(RealmItem::Ldap(self.parse_ldap_decl()?));
        }
        if self.at_kw("user") {
            return Some(RealmItem::User(self.parse_named_block_decl("user", doc)?));
        }
        if self.at_kw("access_gate") {
            return Some(RealmItem::AccessGate(self.parse_access_gate_decl()?));
        }
        if self.at_kw("idp") {
            return Some(RealmItem::Idp(self.parse_idp_decl()?));
        }
        if self.at_kw("moved") {
            return Some(RealmItem::Moved(self.parse_migration_block("moved")?));
        }
        if self.at_kw("import") {
            return Some(RealmItem::Import(self.parse_migration_block("import")?));
        }
        if self.at_kw("hcl") {
            let start = self.bump().span;
            let body = self.expect_raw_block()?;
            return Some(RealmItem::Hcl(Spanned::new(
                body.value,
                start.merge(body.span),
            )));
        }
        if self.at_kw("hcl_resource") {
            let start = self.bump().span;
            let body = self.expect_raw_block()?;
            return Some(RealmItem::HclResource(Spanned::new(
                body.value,
                start.merge(body.span),
            )));
        }
        Some(RealmItem::Attr(self.parse_attr()?))
    }

    pub(super) fn parse_named_block_decl(
        &mut self,
        kw: &str,
        doc: Option<String>,
    ) -> Option<NamedBlockDecl> {
        let start = self.expect_kw(kw)?;
        let name = self.expect_string()?;
        let (attrs, end) = self.parse_attr_block()?;
        Some(NamedBlockDecl {
            name,
            attrs,
            doc,
            span: start.merge(end),
        })
    }

    fn parse_user_profile_decl(&mut self) -> Option<UserProfileDecl> {
        let start = self.expect_kw("user_profile")?;
        self.expect(&TokenKind::LBrace)?;
        let mut attrs = Vec::new();
        let mut attributes = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let doc = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            if self.at_kw("attribute") {
                if let Some(a) = self.parse_named_block_decl("attribute", doc) {
                    attributes.push(a);
                } else {
                    self.recover_in_block();
                }
            } else if let Some(attr) = self.parse_attr() {
                attrs.push(attr);
            } else {
                self.recover_in_block();
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some(UserProfileDecl {
            attrs,
            attributes,
            span: start.merge(end),
        })
    }

    fn parse_localization_decl(&mut self) -> Option<LocalizationDecl> {
        let start = self.expect_kw("localization")?;
        self.expect(&TokenKind::LBrace)?;
        let mut attrs = Vec::new();
        let mut locales = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let doc = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            if self.at_kw("locale") {
                if let Some(l) = self.parse_named_block_decl("locale", doc) {
                    locales.push(l);
                } else {
                    self.recover_in_block();
                }
            } else if let Some(attr) = self.parse_attr() {
                attrs.push(attr);
            } else {
                self.recover_in_block();
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some(LocalizationDecl {
            attrs,
            locales,
            span: start.merge(end),
        })
    }

    fn parse_ldap_decl(&mut self) -> Option<LdapDecl> {
        let start = self.expect_kw("ldap")?;
        let name = self.expect_string()?;
        self.expect(&TokenKind::LBrace)?;
        let mut attrs = Vec::new();
        let mut attr_mappers = Vec::new();
        let mut sync_groups = None;
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let _ = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            if self.at_kw("map_attr") {
                let s = self.bump().span;
                let ldap_attr = self.expect_string()?;
                self.expect(&TokenKind::Arrow)?;
                let user_attr = self.expect_string()?;
                let sp = s.merge(user_attr.span);
                attr_mappers.push(LdapAttrMap {
                    ldap_attr,
                    user_attr,
                    span: sp,
                });
            } else if self.at_kw("sync_groups") && self.peek(1).kind == TokenKind::LBrace {
                let s = self.bump().span;
                let (gattrs, e) = self.parse_attr_block()?;
                sync_groups = Some(BlockAttrs {
                    attrs: gattrs,
                    span: s.merge(e),
                });
            } else if let Some(attr) = self.parse_attr() {
                attrs.push(attr);
            } else {
                self.recover_in_block();
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some(LdapDecl {
            name,
            attrs,
            attr_mappers,
            sync_groups,
            span: start.merge(end),
        })
    }

    pub(super) fn parse_roles_block(&mut self) -> Option<RolesBlock> {
        let start = self.expect_kw("roles")?;
        self.expect(&TokenKind::LBrace)?;
        let mut roles = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let _ = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            let Some(name) = self.expect_ident() else {
                self.recover_in_block();
                continue;
            };
            let description = if matches!(self.cur().kind, TokenKind::String(_)) {
                self.expect_string()
            } else {
                None
            };
            let mut end_span = description.as_ref().map(|d| d.span).unwrap_or(name.span);
            let mut composite = Vec::new();
            if self.at(&TokenKind::LBrace) {
                if let Some((attrs, block_end)) = self.parse_attr_block() {
                    end_span = block_end;
                    for attr in attrs {
                        if attr.path.as_dotted() == "composite" {
                            match attr.value.value {
                                Expr::List(list) => composite.extend(list),
                                Expr::Path(ref p) if p.first() == Some("let") => {
                                    composite.push(attr.value);
                                }
                                Expr::Index { .. } => {
                                    composite.push(attr.value);
                                }
                                _ => {
                                    self.diags.push(Diagnostic::error(
                                        "E015",
                                        "`composite` on a role must be a list of role references",
                                        attr.value.span,
                                    ));
                                }
                            }
                        } else {
                            self.diags.push(Diagnostic::error(
                                "E016",
                                format!(
                                    "unexpected attribute `{}` in role block (expected `composite`)",
                                    attr.path.as_dotted()
                                ),
                                attr.path.span,
                            ));
                        }
                    }
                }
            }
            let span = name.span.merge(end_span);
            roles.push(RoleEntry {
                name,
                description,
                composite,
                span,
            });
            self.eat(&TokenKind::Comma);
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some(RolesBlock {
            roles,
            span: start.merge(end),
        })
    }

    fn parse_group_decl(&mut self, doc: Option<String>) -> Option<GroupDecl> {
        let start = self.expect_kw("group")?;
        let name = self.expect_string()?;
        self.expect(&TokenKind::LBrace)?;
        let mut description = None;
        let mut roles = Vec::new();
        let mut children = Vec::new();
        let mut hcl_blocks = Vec::new();

        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let child_doc = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            if self.at_kw("group") {
                if let Some(child) = self.parse_group_decl(child_doc) {
                    children.push(child);
                } else {
                    self.recover_in_block();
                }
            } else if self.at_kw("hcl") {
                let s = self.bump().span;
                if let Some(body) = self.expect_raw_block() {
                    hcl_blocks.push(Spanned::new(body.value, s.merge(body.span)));
                }
            } else if self.at_kw("description") {
                if let Some(attr) = self.parse_attr() {
                    description = Some(attr.value);
                } else {
                    self.recover_in_block();
                }
            } else if self.at_kw("roles") {
                if let Some(attr) = self.parse_attr() {
                    match attr.value.value {
                        Expr::List(items) => roles.extend(items),
                        Expr::Path(ref p) if p.first() == Some("let") => roles.push(attr.value),
                        Expr::Index { .. } => roles.push(attr.value),
                        _ => {
                            self.diags.push(Diagnostic::error(
                                "E015",
                                "`roles` in a group must be a list",
                                attr.value.span,
                            ));
                        }
                    }
                } else {
                    self.recover_in_block();
                }
            } else {
                let cur = self.cur().clone();
                self.diags.push(Diagnostic::error(
                    "E016",
                    format!(
                        "unexpected token in `group` block: {}",
                        cur.kind.display_name()
                    ),
                    cur.span,
                ));
                self.recover_in_block();
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some(GroupDecl {
            name,
            description,
            doc,
            roles,
            children,
            hcl_blocks,
            span: start.merge(end),
        })
    }
}
