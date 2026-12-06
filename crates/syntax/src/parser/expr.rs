use realmspec_source::{Diagnostic, Span, Spanned};

use crate::ast::*;
use crate::parser::Parser;
use crate::token::TokenKind;

impl Parser {
    pub(super) fn parse_attr_block(&mut self) -> Option<(Vec<Attr>, Span)> {
        self.expect(&TokenKind::LBrace)?;
        let mut attrs = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let _ = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            let before = self.pos;
            if let Some(attr) = self.parse_attr() {
                attrs.push(attr);
            } else if self.pos == before {
                self.recover_in_block();
            }
            self.eat(&TokenKind::Comma);
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some((attrs, end))
    }

    pub(super) fn parse_attr(&mut self) -> Option<Attr> {
        let path = if matches!(self.cur().kind, TokenKind::String(_)) {
            let s = self.expect_string()?;
            let span = s.span;
            Path {
                segments: vec![s],
                span,
            }
        } else {
            self.parse_path()?
        };
        let (op, op_span) = if let Some(sp) = self.eat(&TokenKind::Eq) {
            (AssignOp::Set, sp)
        } else if let Some(sp) = self.eat(&TokenKind::PlusEq) {
            (AssignOp::Append, sp)
        } else if let Some(sp) = self.eat(&TokenKind::MinusEq) {
            (AssignOp::Remove, sp)
        } else {
            let cur = self.cur().clone();
            self.diags.push(Diagnostic::error(
                "E020",
                format!(
                    "expected `=`, `+=`, or `-=`, found {}",
                    cur.kind.display_name()
                ),
                cur.span,
            ));
            return None;
        };
        let value = if self.at_next_attr_start() || self.at(&TokenKind::RBrace) || self.is_eof() {
            let cur = self.cur().clone();
            self.diags.push(Diagnostic::error(
                "E021",
                format!("expected expression, found {}", cur.kind.display_name()),
                cur.span,
            ));
            Spanned::new(
                Expr::Missing,
                Span::new(op_span.file, op_span.end, op_span.end),
            )
        } else {
            self.parse_expr().unwrap_or_else(|| {
                Spanned::new(
                    Expr::Missing,
                    Span::new(op_span.file, op_span.end, op_span.end),
                )
            })
        };
        let span = path.span.merge(value.span);
        Some(Attr {
            path,
            op,
            op_span,
            value,
            span,
        })
    }

    fn at_next_attr_start(&self) -> bool {
        matches!(self.cur().kind, TokenKind::Ident(_) | TokenKind::String(_))
            && matches!(
                self.peek(1).kind,
                TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq
            )
    }

    pub(super) fn parse_expr(&mut self) -> Option<Spanned<Expr>> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Option<Spanned<Expr>> {
        let mut lhs = self.parse_and()?;
        while self.eat(&TokenKind::OrOr).is_some() {
            let rhs = self.parse_and()?;
            let span = lhs.span.merge(rhs.span);
            lhs = Spanned::new(
                Expr::Binary {
                    op: BinaryOp::Or,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            );
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<Spanned<Expr>> {
        let mut lhs = self.parse_equality()?;
        while self.eat(&TokenKind::AndAnd).is_some() {
            let rhs = self.parse_equality()?;
            let span = lhs.span.merge(rhs.span);
            lhs = Spanned::new(
                Expr::Binary {
                    op: BinaryOp::And,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            );
        }
        Some(lhs)
    }

    fn parse_equality(&mut self) -> Option<Spanned<Expr>> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = if self.eat(&TokenKind::EqEq).is_some() {
                BinaryOp::Eq
            } else if self.eat(&TokenKind::BangEq).is_some() {
                BinaryOp::Neq
            } else {
                break;
            };
            let rhs = self.parse_unary()?;
            let span = lhs.span.merge(rhs.span);
            lhs = Spanned::new(
                Expr::Binary {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                },
                span,
            );
        }
        Some(lhs)
    }

    fn parse_unary(&mut self) -> Option<Spanned<Expr>> {
        if let Some(bang) = self.eat(&TokenKind::Bang) {
            let inner = self.parse_unary()?;
            let span = bang.merge(inner.span);
            return Some(Spanned::new(
                Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(inner),
                },
                span,
            ));
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Option<Spanned<Expr>> {
        let mut expr = self.parse_primary()?;
        while self.eat(&TokenKind::LBracket).is_some() {
            let index = self.parse_expr()?;
            let end = self.expect(&TokenKind::RBracket).unwrap_or(index.span);
            let span = expr.span.merge(end);
            expr = Spanned::new(
                Expr::Index {
                    target: Box::new(expr),
                    index: Box::new(index),
                },
                span,
            );
        }
        Some(expr)
    }

    fn parse_primary(&mut self) -> Option<Spanned<Expr>> {
        let tok = self.cur().clone();
        match tok.kind {
            TokenKind::String(s) => {
                self.bump();
                Some(Spanned::new(Expr::String(s), tok.span))
            }
            TokenKind::Int(i) => {
                self.bump();
                Some(Spanned::new(Expr::Int(i), tok.span))
            }
            TokenKind::Duration { raw, seconds } => {
                self.bump();
                Some(Spanned::new(Expr::Duration { raw, seconds }, tok.span))
            }
            TokenKind::Ident(ref s) if s == "true" => {
                self.bump();
                Some(Spanned::new(Expr::Bool(true), tok.span))
            }
            TokenKind::Ident(ref s) if s == "false" => {
                self.bump();
                Some(Spanned::new(Expr::Bool(false), tok.span))
            }
            TokenKind::Ident(ref s) if s == "none" || s == "null" => {
                self.bump();
                Some(Spanned::new(Expr::None, tok.span))
            }
            TokenKind::Ident(ref s) if s == "self" => {
                self.bump();
                Some(Spanned::new(Expr::SelfRef, tok.span))
            }
            TokenKind::Ident(_) => {
                let path = self.parse_path()?;
                let start = path.span;
                if self.eat(&TokenKind::LParen).is_some() {
                    let mut args = Vec::new();
                    while !self.at(&TokenKind::RParen) && !self.is_eof() {
                        if let Some(arg) = self.parse_expr() {
                            args.push(arg);
                        } else {
                            break;
                        }
                        if self.eat(&TokenKind::Comma).is_none() {
                            break;
                        }
                    }
                    let end = self.expect(&TokenKind::RParen).unwrap_or(self.cur().span);
                    return Some(Spanned::new(
                        Expr::Call { callee: path, args },
                        start.merge(end),
                    ));
                }
                Some(Spanned::new(Expr::Path(path), start))
            }
            TokenKind::LBracket => {
                let start = self.bump().span;
                let mut items = Vec::new();
                while !self.at(&TokenKind::RBracket)
                    && !self.at(&TokenKind::RBrace)
                    && !self.at_next_attr_start()
                    && !self.is_eof()
                {
                    if let Some(item) = self.parse_expr() {
                        items.push(item);
                    } else {
                        break;
                    }
                    if self.eat(&TokenKind::Comma).is_none() {
                        break;
                    }
                }
                let end = self.expect(&TokenKind::RBracket).unwrap_or(self.cur().span);
                Some(Spanned::new(Expr::List(items), start.merge(end)))
            }
            TokenKind::LBrace => {
                let start = self.bump().span;
                let mut entries = Vec::new();
                while !self.at(&TokenKind::RBrace) && !self.is_eof() {
                    let Some(key) = self.expect_ident_or_string() else {
                        break;
                    };
                    self.expect(&TokenKind::Eq)?;
                    let val = self.parse_expr()?;
                    entries.push((key, val));
                    self.eat(&TokenKind::Comma);
                }
                let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
                Some(Spanned::new(Expr::Map(entries), start.merge(end)))
            }
            TokenKind::LParen => {
                self.bump();
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen);
                Some(inner)
            }
            _ => {
                self.diags.push(Diagnostic::error(
                    "E021",
                    format!("expected expression, found {}", tok.kind.display_name()),
                    tok.span,
                ));
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::ast::*;
    use crate::parser::parse_source;
    use realmspec_source::FileId;

    #[test]
    fn parses_realm_clients_groups_and_flows() {
        let src = r#"
template realm standard {
  login_with_email = true
  tokens {
    access = 5m
    session_idle = 14d
  }
}

template flow gated(required_role, label) {
  required subflow "auth" {
    alternative auth.cookie
    alternative subflow "forms" {
      required auth.username_password
    }
  }
  conditional subflow "gate" {
    required cond.user_role(role = required_role, negate = true)
    required auth.deny(message = "No access to ${label}")
  }
}

realm "core" : standard {
  roles {
    grafana-admin "Grafana admin"
  }
  group "infra" {
    group "admins" { roles = [role.grafana-admin] }
  }
  client "grafana" : web {
    name = "Grafana"
    secret = var.client_secrets.grafana
    redirect = ["https://grafana.acme.example/login/generic_oauth"]
    default_scopes -= [web-origins, acr]
    map realm_roles -> claim roles (id, access, userinfo)
  }
}
"#;
        let res = parse_source(FileId(0), src);
        assert!(res.diagnostics.is_empty(), "{:?}", res.diagnostics);
        assert_eq!(res.ast.items.len(), 3);
    }

    #[test]
    fn recovers_from_syntax_error_and_parses_next_realm() {
        let src = r#"
realm "broken" {
  display_name =
}

realm "healthy" {
  display_name = "Healthy"
}
"#;
        let res = parse_source(FileId(0), src);
        assert!(!res.diagnostics.is_empty());
        assert!(res.ast.items.iter().any(|i| matches!(
            &i.value,
            TopItem::Realm(r) if r.name.value == "healthy"
        )));
    }

    #[test]
    fn preserves_partial_attr_and_unclosed_list_without_eating_following_attr() {
        let src = r#"
realm "demo" {
  client "app" : spa {
    default_scopes = [profile,
    name = "App"
    pkce =
    enabled = true
  }
}
"#;
        let res = parse_source(FileId(0), src);
        assert!(!res.diagnostics.is_empty());
        let TopItem::Realm(r) = &res.ast.items[0].value else {
            panic!("expected realm");
        };
        let RealmItem::Client(c) = &r.items[0] else {
            panic!("expected client");
        };
        let attrs: Vec<&Attr> = c
            .items
            .iter()
            .filter_map(|it| match it {
                ClientItem::Attr(a) => Some(a),
                _ => None,
            })
            .collect();
        let names: Vec<String> = attrs.iter().map(|a| a.path.as_dotted()).collect();
        assert_eq!(names, vec!["default_scopes", "name", "pkce", "enabled"]);
        assert!(matches!(attrs[0].value.value, Expr::List(ref items) if items.len() == 1));
        assert!(matches!(attrs[2].value.value, Expr::Missing));
    }

    #[test]
    fn parses_boolean_precedence_indexing_and_unary_not() {
        let src = r#"
var a: bool = true
var b: bool = false
var m: map(string) = { k = "v" }

realm "r" {
  idp from extern.idp.p {
    when = !var.a && var.b || var.m["k"] == "v" && var.m.k != ""
  }
}
"#;
        let res = parse_source(FileId(0), src);
        assert!(res.diagnostics.is_empty(), "{:?}", res.diagnostics);
        let TopItem::Realm(realm) = &res.ast.items[3].value else {
            panic!("expected realm");
        };
        let RealmItem::Idp(idp) = &realm.items[0] else {
            panic!("expected idp");
        };
        let IdpItem::Attr(when_attr) = &idp.items[0] else {
            panic!("expected attr");
        };
        // Top-level binary op must be `||` (lowest precedence)
        match &when_attr.value.value {
            Expr::Binary {
                op: BinaryOp::Or,
                lhs,
                rhs,
            } => {
                assert!(matches!(
                    lhs.value,
                    Expr::Binary {
                        op: BinaryOp::And,
                        ..
                    }
                ));
                assert!(matches!(
                    rhs.value,
                    Expr::Binary {
                        op: BinaryOp::And,
                        ..
                    }
                ));
            }
            other => panic!("expected `||` at top level, got {other:?}"),
        }
    }

    #[test]
    fn balanced_hcl_handles_nested_braces_strings_and_all_comment_styles() {
        let src = r#"
realm "r" {
  hcl {
    // line comment with } brace
    # hash comment with } brace
    /* block comment with {{{ and }}} */
    nested {
      inner = "string with } and \"escaped }\""
    }
  }
}
"#;
        let res = parse_source(FileId(0), src);
        assert!(res.diagnostics.is_empty(), "{:?}", res.diagnostics);
        let TopItem::Realm(r) = &res.ast.items[0].value else {
            panic!("expected realm");
        };
        let RealmItem::Hcl(raw) = &r.items[0] else {
            panic!("expected hcl block");
        };
        assert!(
            raw.value
                .contains("inner = \"string with } and \\\"escaped }\\\"\"")
        );
    }

    #[test]
    fn reports_unterminated_string_and_attaches_doc_comments_to_realm_items() {
        let bad = "realm \"unterminated {\n}\n";
        let res = parse_source(FileId(0), bad);
        assert!(!res.diagnostics.is_empty());

        let documented = r#"
realm "r" {
  /// Browser flow doc
  flow "custom" {
    required auth.cookie
  }

  /// Client doc
  client "app" : spa {
    redirect = ["https://app.acme.example/*"]
  }

  /// Scope doc
  client_scope "custom-scope" {}
}
"#;
        let res = parse_source(FileId(0), documented);
        assert!(res.diagnostics.is_empty(), "{:?}", res.diagnostics);
        let TopItem::Realm(r) = &res.ast.items[0].value else {
            panic!("expected realm");
        };
        match &r.items[0] {
            RealmItem::Flow(f) => assert_eq!(f.doc.as_deref(), Some("Browser flow doc")),
            other => panic!("expected flow, got {other:?}"),
        }
        match &r.items[1] {
            RealmItem::Client(c) => assert_eq!(c.doc.as_deref(), Some("Client doc")),
            other => panic!("expected client, got {other:?}"),
        }
        match &r.items[2] {
            RealmItem::ClientScope(cs) => assert_eq!(cs.doc.as_deref(), Some("Scope doc")),
            other => panic!("expected client_scope, got {other:?}"),
        }
    }
}
