use realmspec_source::{Diagnostic, Span, Spanned};

use crate::ast::*;
use crate::parser::Parser;
use crate::token::TokenKind;

impl Parser {
    fn parse_authorization_decl(&mut self) -> Option<AuthorizationDecl> {
        let start = self.expect_kw("authorization")?;
        self.expect(&TokenKind::LBrace)?;
        let mut attrs = Vec::new();
        let mut resources = Vec::new();
        let mut role_policies = Vec::new();
        let mut permissions = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let doc = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            if self.at_kw("resource") {
                if let Some(r) = self.parse_named_block_decl("resource", doc) {
                    resources.push(r);
                } else {
                    self.recover_in_block();
                }
            } else if self.at_kw("role_policy") {
                if let Some(p) = self.parse_named_block_decl("role_policy", doc) {
                    role_policies.push(p);
                } else {
                    self.recover_in_block();
                }
            } else if self.at_kw("permission") {
                if let Some(p) = self.parse_named_block_decl("permission", doc) {
                    permissions.push(p);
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
        Some(AuthorizationDecl {
            attrs,
            resources,
            role_policies,
            permissions,
            span: start.merge(end),
        })
    }

    pub(super) fn parse_client_decl(&mut self, doc: Option<String>) -> Option<ClientDecl> {
        let start = self.expect_kw("client")?;
        let id = self.expect_string()?;
        let mut bases = Vec::new();
        if self.eat(&TokenKind::Colon).is_some() {
            while let Some(base) = self.expect_ident() {
                bases.push(base);
                if self.eat(&TokenKind::Comma).is_none() {
                    break;
                }
            }
        }
        let (items, end) = self.parse_client_body()?;
        Some(ClientDecl {
            id,
            bases,
            items,
            doc,
            span: start.merge(end),
        })
    }

    pub(super) fn parse_client_scope_decl(
        &mut self,
        doc: Option<String>,
    ) -> Option<ClientScopeDecl> {
        let start = self.expect_kw("client_scope")?;
        let name = self.expect_string()?;
        let (items, end) = self.parse_client_body()?;
        Some(ClientScopeDecl {
            name,
            items,
            doc,
            span: start.merge(end),
        })
    }

    pub(super) fn parse_client_body(&mut self) -> Option<(Vec<ClientItem>, Span)> {
        self.expect(&TokenKind::LBrace)?;
        let mut items = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let _ = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            let before = self.pos;
            if let Some(item) = self.parse_client_item() {
                items.push(item);
            } else if self.pos == before {
                self.recover_in_block();
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some((items, end))
    }

    fn parse_client_item(&mut self) -> Option<ClientItem> {
        if self.at_kw("roles") && self.peek(1).kind == TokenKind::LBrace {
            return Some(ClientItem::Roles(self.parse_roles_block()?));
        }
        if self.at_kw("map") {
            return Some(ClientItem::Map(self.parse_client_mapper()?));
        }
        if self.at_kw("authorization") && self.peek(1).kind == TokenKind::LBrace {
            return Some(ClientItem::Authorization(self.parse_authorization_decl()?));
        }
        if self.at_kw("hcl") {
            let start = self.bump().span;
            let body = self.expect_raw_block()?;
            return Some(ClientItem::Hcl(Spanned::new(
                body.value,
                start.merge(body.span),
            )));
        }
        Some(ClientItem::Attr(self.parse_attr()?))
    }

    fn expect_claim_symbol(&mut self) -> Option<Spanned<String>> {
        if matches!(self.cur().kind, TokenKind::String(_)) {
            let cur = self.bump();
            self.diags.push(Diagnostic::error(
                "E011",
                "expected claim symbol after `claim` (use a bare symbol like `claim roles`, or declare `extern claim alias = \"...\"` for non-identifier claim names)",
                cur.span,
            ));
            return None;
        }
        self.expect_ident()
    }

    fn parse_client_mapper(&mut self) -> Option<ClientMapperDecl> {
        let start = self.expect_kw("map")?;
        let src_ident = self.expect_ident()?;
        let source = match src_ident.value.as_str() {
            "realm_roles" => Spanned::new(ClientMapperSource::RealmRoles, src_ident.span),
            "client_roles" => Spanned::new(ClientMapperSource::ClientRoles, src_ident.span),
            "groups" => Spanned::new(ClientMapperSource::Groups, src_ident.span),
            "user_attribute" => {
                let arg = self.expect_string()?;
                let sp = src_ident.span.merge(arg.span);
                Spanned::new(ClientMapperSource::UserAttribute(arg), sp)
            }
            "user_property" => {
                let arg = self.expect_string()?;
                let sp = src_ident.span.merge(arg.span);
                Spanned::new(ClientMapperSource::UserProperty(arg), sp)
            }
            "hardcoded" => {
                let arg = self.expect_string()?;
                let sp = src_ident.span.merge(arg.span);
                Spanned::new(ClientMapperSource::Hardcoded(arg), sp)
            }
            other => {
                self.diags.push(Diagnostic::error(
                    "E017",
                    format!(
                        "unknown mapper source `{other}`; expected `realm_roles`, `client_roles`, `groups`, `user_attribute`, `user_property`, or `hardcoded`"
                    ),
                    src_ident.span,
                ));
                return None;
            }
        };
        self.expect(&TokenKind::Arrow)?;
        self.expect_kw("claim")?;
        let claim = self.expect_claim_symbol()?;
        let (options, end) = if self.at(&TokenKind::LParen) {
            self.parse_mapper_options()?
        } else {
            (Vec::new(), claim.span)
        };
        Some(ClientMapperDecl {
            source,
            claim,
            options,
            span: start.merge(end),
        })
    }

    fn parse_mapper_options(&mut self) -> Option<(Vec<MapperOption>, Span)> {
        self.expect(&TokenKind::LParen)?;
        let mut opts = Vec::new();
        while !self.at(&TokenKind::RParen) && !self.is_eof() {
            let key = self.expect_ident()?;
            if self.eat(&TokenKind::Eq).is_some() {
                let value = self.parse_expr()?;
                opts.push(MapperOption::Named { key, value });
            } else {
                opts.push(MapperOption::Flag(key));
            }
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        let end = self.expect(&TokenKind::RParen).unwrap_or(self.cur().span);
        Some((opts, end))
    }

    pub(super) fn parse_flow_decl(&mut self, doc: Option<String>) -> Option<FlowDecl> {
        let start = self.expect_kw("flow")?;
        let alias = self.expect_string()?;
        if self.eat_kw("from").is_some() {
            let template = self.expect_ident()?;
            let (args, end) = self.parse_call_args()?;
            let call_span = template.span.merge(end);
            return Some(FlowDecl {
                alias,
                from_template: Some(FlowTemplateCall {
                    template,
                    args,
                    span: call_span,
                }),
                steps: Vec::new(),
                doc,
                span: start.merge(end),
            });
        }
        let (steps, end) = self.parse_flow_steps_block()?;
        Some(FlowDecl {
            alias,
            from_template: None,
            steps,
            doc,
            span: start.merge(end),
        })
    }

    pub(super) fn parse_flow_steps_block(&mut self) -> Option<(Vec<FlowStep>, Span)> {
        self.expect(&TokenKind::LBrace)?;
        let mut steps = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let _ = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            let before = self.pos;
            if let Some(step) = self.parse_flow_step() {
                steps.push(step);
            } else if self.pos == before {
                self.recover_in_block();
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some((steps, end))
    }

    fn parse_flow_step(&mut self) -> Option<FlowStep> {
        let req_tok = self.expect_ident()?;
        let req_val = match req_tok.value.as_str() {
            "required" => Requirement::Required,
            "alternative" => Requirement::Alternative,
            "conditional" => Requirement::Conditional,
            "disabled" => Requirement::Disabled,
            other => {
                self.diags.push(Diagnostic::error(
                    "E018",
                    format!(
                        "expected flow requirement (`required`, `alternative`, `conditional`, `disabled`), found `{other}`"
                    ),
                    req_tok.span,
                ));
                return None;
            }
        };
        let requirement = Spanned::new(req_val, req_tok.span);

        if self.eat_kw("subflow").is_some() {
            let name = self.expect_string()?;
            let (steps, end) = self.parse_flow_steps_block()?;
            return Some(FlowStep::Subflow {
                requirement,
                name,
                steps,
                span: req_tok.span.merge(end),
            });
        }

        let authenticator = self.parse_path()?;
        let (args, end) = if self.at(&TokenKind::LParen) {
            self.parse_call_args()?
        } else {
            (Vec::new(), authenticator.span)
        };
        Some(FlowStep::Execution {
            requirement,
            authenticator,
            args,
            span: req_tok.span.merge(end),
        })
    }

    fn parse_call_args(&mut self) -> Option<(Vec<CallArg>, Span)> {
        self.expect(&TokenKind::LParen)?;
        let mut args = Vec::new();
        while !self.at(&TokenKind::RParen) && !self.is_eof() {
            // Lookahead for `ident = expr`
            let is_named = matches!(self.cur().kind, TokenKind::Ident(_))
                && self.peek(1).kind == TokenKind::Eq;
            if is_named {
                let name = self.expect_ident()?;
                self.expect(&TokenKind::Eq)?;
                let value = self.parse_expr()?;
                let span = name.span.merge(value.span);
                args.push(CallArg {
                    name: Some(name),
                    value,
                    span,
                });
            } else {
                let value = self.parse_expr()?;
                let span = value.span;
                args.push(CallArg {
                    name: None,
                    value,
                    span,
                });
            }
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        let end = self.expect(&TokenKind::RParen).unwrap_or(self.cur().span);
        Some((args, end))
    }

    pub(super) fn parse_access_gate_decl(&mut self) -> Option<AccessGateDecl> {
        let start = self.expect_kw("access_gate")?;
        self.expect(&TokenKind::LBrace)?;
        let mut attrs = Vec::new();
        let mut entries = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let _ = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            if self.at_kw("gate") {
                if let Some(entry) = self.parse_gate_entry() {
                    entries.push(entry);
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
        Some(AccessGateDecl {
            attrs,
            entries,
            span: start.merge(end),
        })
    }

    fn parse_gate_entry(&mut self) -> Option<GateEntry> {
        let start = self.expect_kw("gate")?;
        let client = self.parse_path()?;
        self.expect_kw("as")?;
        let app_key = self.expect_string()?;
        let mut end = app_key.span;
        let label = if self.eat_kw("label").is_some() {
            let l = self.expect_string()?;
            end = l.span;
            Some(l)
        } else {
            None
        };
        let options = if self.at(&TokenKind::LBrace) {
            let (opts, block_end) = self.parse_attr_block()?;
            end = block_end;
            opts
        } else {
            Vec::new()
        };
        Some(GateEntry {
            client,
            app_key,
            label,
            options,
            span: start.merge(end),
        })
    }

    pub(super) fn parse_idp_decl(&mut self) -> Option<IdpDecl> {
        let start = self.expect_kw("idp")?;
        if matches!(self.cur().kind, TokenKind::String(_)) {
            let cur = self.cur().clone();
            self.diags.push(Diagnostic::error(
                "E019",
                "unexpected string alias after `idp` — use `idp from realm.<name> [as \"<alias>\"]` or `idp from extern.idp.<name> [as \"<alias>\"]`",
                cur.span,
            ));
            return None;
        }
        if self.eat_kw("from").is_none() {
            let cur = self.cur().clone();
            self.diags.push(Diagnostic::error(
                "E019",
                "expected `from realm.<name>` or `from extern.idp.<name>` after `idp`",
                cur.span,
            ));
            return None;
        }
        let path = self.parse_path()?;
        let default_alias_name = path.segments.last()?.value.clone();
        let origin = if path.segments.len() == 3
            && path.segments[0].value == "extern"
            && path.segments[1].value == "idp"
        {
            IdpOrigin::ExternIdp(Spanned::new(path.segments[2].value.clone(), path.span))
        } else if path.segments.len() == 2 && path.segments[0].value == "realm" {
            IdpOrigin::Realm(path)
        } else if path.segments.len() == 1 {
            let name = &path.segments[0].value;
            self.diags.push(
                Diagnostic::error(
                    "E019",
                    format!(
                        "external IdP reference `{name}` must be prefixed as `extern.idp.{name}`"
                    ),
                    path.span,
                )
                .with_help(format!(
                    "write `idp from extern.idp.{name} {{ ... }}` (or `idp from realm.<name>` for an intra-instance realm)"
                )),
            );
            return None;
        } else if path.segments.len() == 2 && path.segments[0].value == "extern" {
            let name = &path.segments[1].value;
            self.diags.push(
                Diagnostic::error(
                    "E019",
                    format!(
                        "expected `extern.idp.{name}` instead of `extern.{name}` after `idp from`"
                    ),
                    path.span,
                )
                .with_help(format!("write `idp from extern.idp.{name} {{ ... }}`")),
            );
            return None;
        } else {
            self.diags.push(Diagnostic::error(
                "E019",
                format!(
                    "expected `from realm.<name>` or `from extern.idp.<name>` after `idp`, found `{}`",
                    path.as_dotted()
                ),
                path.span,
            ));
            return None;
        };
        let alias = if self.eat_kw("as").is_some() {
            self.expect_string()?
        } else {
            Spanned::new(default_alias_name, start)
        };

        self.expect(&TokenKind::LBrace)?;
        let mut items = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let _ = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            let before = self.pos;
            if self.at_kw("map") {
                if let Some(m) = self.parse_idp_claim_mapper() {
                    items.push(IdpItem::MapClaim(m));
                }
            } else if self.at_kw("hcl") {
                let s = self.bump().span;
                if let Some(body) = self.expect_raw_block() {
                    items.push(IdpItem::Hcl(Spanned::new(body.value, s.merge(body.span))));
                }
            } else if let Some(attr) = self.parse_attr() {
                items.push(IdpItem::Attr(attr));
            }
            if self.pos == before {
                self.recover_in_block();
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some(IdpDecl {
            alias,
            origin,
            items,
            span: start.merge(end),
        })
    }

    fn parse_idp_claim_mapper(&mut self) -> Option<IdpClaimMapperDecl> {
        let start = self.expect_kw("map")?;
        let (claim, expected) = if self.eat_kw("claim").is_some() {
            let c = self.expect_claim_symbol()?;
            self.expect(&TokenKind::EqEq)?;
            let exp = self.parse_expr()?;
            (Some(c), exp)
        } else {
            // Intra-instance group mapping shorthand: `map realm.<src>.group.<g> -> group.<dst>`
            let exp = self.parse_expr()?;
            (None, exp)
        };
        self.expect(&TokenKind::Arrow)?;
        let target_group = self.parse_path()?;
        let (options, end) = if self.at(&TokenKind::LParen) {
            self.parse_mapper_options()?
        } else {
            (Vec::new(), target_group.span)
        };
        Some(IdpClaimMapperDecl {
            claim,
            expected,
            target_group,
            options,
            span: start.merge(end),
        })
    }
}
