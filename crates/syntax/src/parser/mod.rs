mod client;
mod expr;
mod realm;

use realmspec_source::{Diagnostic, FileId, Span, Spanned};

use crate::ast::*;
use crate::token::{Token, TokenKind, lex};

pub struct ParseResult {
    pub ast: FileAst,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn parse_source(file: FileId, src: &str) -> ParseResult {
    let (tokens, mut diags) = lex(file, src);
    let mut parser = Parser {
        tokens,
        pos: 0,
        diags: Vec::new(),
    };
    let ast = parser.parse_file();
    diags.extend(parser.diags);
    ParseResult {
        ast,
        diagnostics: diags,
    }
}

pub(super) struct Parser {
    pub(super) tokens: Vec<Token>,
    pub(super) pos: usize,
    pub(super) diags: Vec<Diagnostic>,
}

impl Parser {
    pub(super) fn cur(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("tokens always ends with Eof"))
    }

    pub(super) fn peek(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().expect("tokens always ends with Eof"))
    }

    pub(super) fn is_eof(&self) -> bool {
        matches!(self.cur().kind, TokenKind::Eof)
    }

    pub(super) fn bump(&mut self) -> Token {
        let tok = self.cur().clone();
        if !self.is_eof() {
            self.pos += 1;
        }
        tok
    }

    pub(super) fn at(&self, kind: &TokenKind) -> bool {
        &self.cur().kind == kind
    }

    pub(super) fn at_kw(&self, kw: &str) -> bool {
        matches!(&self.cur().kind, TokenKind::Ident(s) if s == kw)
    }

    pub(super) fn eat(&mut self, kind: &TokenKind) -> Option<Span> {
        if self.at(kind) {
            Some(self.bump().span)
        } else {
            None
        }
    }

    pub(super) fn eat_kw(&mut self, kw: &str) -> Option<Span> {
        if self.at_kw(kw) {
            Some(self.bump().span)
        } else {
            None
        }
    }

    pub(super) fn expect(&mut self, kind: &TokenKind) -> Option<Span> {
        if self.at(kind) {
            Some(self.bump().span)
        } else {
            let cur = self.cur().clone();
            self.diags.push(Diagnostic::error(
                "E010",
                format!(
                    "expected {}, found {}",
                    kind.display_name(),
                    cur.kind.display_name()
                ),
                cur.span,
            ));
            None
        }
    }

    pub(super) fn expect_kw(&mut self, kw: &str) -> Option<Span> {
        if self.at_kw(kw) {
            Some(self.bump().span)
        } else {
            let cur = self.cur().clone();
            self.diags.push(Diagnostic::error(
                "E010",
                format!("expected `{kw}`, found {}", cur.kind.display_name()),
                cur.span,
            ));
            None
        }
    }

    pub(super) fn expect_ident(&mut self) -> Option<Spanned<String>> {
        match &self.cur().kind {
            TokenKind::Ident(_) => {
                let tok = self.bump();
                if let TokenKind::Ident(s) = tok.kind {
                    Some(Spanned::new(s, tok.span))
                } else {
                    unreachable!()
                }
            }
            _ => {
                let cur = self.cur().clone();
                self.diags.push(Diagnostic::error(
                    "E011",
                    format!("expected identifier, found {}", cur.kind.display_name()),
                    cur.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_string(&mut self) -> Option<Spanned<String>> {
        match &self.cur().kind {
            TokenKind::String(_) => {
                let tok = self.bump();
                if let TokenKind::String(s) = tok.kind {
                    Some(Spanned::new(s, tok.span))
                } else {
                    unreachable!()
                }
            }
            _ => {
                let cur = self.cur().clone();
                self.diags.push(Diagnostic::error(
                    "E012",
                    format!("expected string literal, found {}", cur.kind.display_name()),
                    cur.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_raw_block(&mut self) -> Option<Spanned<String>> {
        match &self.cur().kind {
            TokenKind::RawBlock(_) => {
                let tok = self.bump();
                if let TokenKind::RawBlock(s) = tok.kind {
                    Some(Spanned::new(s, tok.span))
                } else {
                    unreachable!()
                }
            }
            _ => {
                let cur = self.cur().clone();
                self.diags.push(Diagnostic::error(
                    "E012",
                    format!(
                        "expected `{{ ... }}` raw HCL block, found {}",
                        cur.kind.display_name()
                    ),
                    cur.span,
                ));
                None
            }
        }
    }

    pub(super) fn expect_ident_or_string(&mut self) -> Option<Spanned<String>> {
        match &self.cur().kind {
            TokenKind::Ident(_) => self.expect_ident(),
            TokenKind::String(_) => self.expect_string(),
            _ => {
                let cur = self.cur().clone();
                self.diags.push(Diagnostic::error(
                    "E013",
                    format!(
                        "expected identifier or string, found {}",
                        cur.kind.display_name()
                    ),
                    cur.span,
                ));
                None
            }
        }
    }

    pub(super) fn parse_path(&mut self) -> Option<Path> {
        let first = self.expect_ident()?;
        let mut span = first.span;
        let mut segments = vec![first];
        while self.eat(&TokenKind::Dot).is_some() {
            if let Some(seg) = self.expect_ident() {
                span = span.merge(seg.span);
                segments.push(seg);
            } else {
                break;
            }
        }
        Some(Path { segments, span })
    }

    /// Error recovery: skip tokens until a plausible top-level keyword or EOF.
    fn recover_top_level(&mut self) {
        let mut depth: usize = 0;
        while !self.is_eof() {
            match &self.cur().kind {
                TokenKind::LBrace => {
                    depth += 1;
                    self.bump();
                }
                TokenKind::RBrace => {
                    if depth == 0 {
                        self.bump();
                        return;
                    }
                    depth -= 1;
                    self.bump();
                    if depth == 0 {
                        return;
                    }
                }
                TokenKind::Ident(s)
                    if depth == 0
                        && matches!(
                            s.as_str(),
                            "realm"
                                | "template"
                                | "mixin"
                                | "flow"
                                | "var"
                                | "provider"
                                | "hcl"
                                | "moved"
                                | "import"
                        ) =>
                {
                    return;
                }
                _ => {
                    self.bump();
                }
            }
        }
    }

    /// Error recovery inside a `{ ... }` block: advance past broken token or nested braces.
    pub(super) fn recover_in_block(&mut self) {
        let start_pos = self.pos;
        if self.at(&TokenKind::LBrace) {
            let mut depth = 0usize;
            while !self.is_eof() {
                match self.cur().kind {
                    TokenKind::LBrace => {
                        depth += 1;
                        self.bump();
                    }
                    TokenKind::RBrace => {
                        self.bump();
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return;
                        }
                    }
                    _ => {
                        self.bump();
                    }
                }
            }
        } else if !self.is_eof() && !self.at(&TokenKind::RBrace) {
            self.bump();
        }
        if self.pos == start_pos && !self.is_eof() {
            self.bump();
        }
    }

    fn parse_file(&mut self) -> FileAst {
        let mut items = Vec::new();
        while !self.is_eof() {
            let before = self.pos;
            if let Some(item) = self.parse_top_item() {
                items.push(item);
            } else {
                if self.pos == before {
                    self.bump();
                }
                self.recover_top_level();
            }
        }
        FileAst { items }
    }

    fn parse_top_item(&mut self) -> Option<Spanned<TopItem>> {
        if self.at_kw("var") {
            let v = self.parse_var_decl()?;
            let span = v.span;
            Some(Spanned::new(TopItem::Var(v), span))
        } else if self.at_kw("provider") {
            let p = self.parse_provider_decl()?;
            let span = p.span;
            Some(Spanned::new(TopItem::Provider(p), span))
        } else if self.at_kw("template") {
            let t = self.parse_realm_template()?;
            let span = t.span;
            Some(Spanned::new(TopItem::RealmTemplate(t), span))
        } else if self.at_kw("mixin") {
            let m = self.parse_client_mixin()?;
            let span = m.span;
            Some(Spanned::new(TopItem::ClientMixin(m), span))
        } else if self.at_kw("flow") {
            let f = self.parse_flow_template()?;
            let span = f.span;
            Some(Spanned::new(TopItem::FlowTemplate(f), span))
        } else if self.at_kw("realm") {
            let r = self.parse_realm_decl()?;
            let span = r.span;
            Some(Spanned::new(TopItem::Realm(r), span))
        } else if self.at_kw("hcl") {
            let h = self.parse_top_hcl()?;
            let span = h.span;
            Some(Spanned::new(TopItem::Hcl(h), span))
        } else if self.at_kw("moved") {
            let m = self.parse_migration_block("moved")?;
            let span = m.span;
            Some(Spanned::new(TopItem::Moved(m), span))
        } else if self.at_kw("import") {
            let m = self.parse_migration_block("import")?;
            let span = m.span;
            Some(Spanned::new(TopItem::Import(m), span))
        } else {
            let cur = self.cur().clone();
            self.diags.push(Diagnostic::error(
                "E014",
                format!(
                    "expected top-level declaration (`realm`, `template`, `mixin`, `flow`, `var`, `provider`, `hcl`, `moved`, or `import`), found {}",
                    cur.kind.display_name()
                ),
                cur.span,
            ));
            None
        }
    }

    pub(super) fn parse_migration_block(&mut self, kw: &str) -> Option<MigrationBlock> {
        let start = self.expect_kw(kw)?;
        let (attrs, end) = self.parse_attr_block()?;
        Some(MigrationBlock {
            attrs,
            span: start.merge(end),
        })
    }

    fn parse_top_hcl(&mut self) -> Option<TopHclDecl> {
        let start = self.expect_kw("hcl")?;
        let target_realm = if self.eat_kw("in").is_some() {
            Some(self.parse_path()?)
        } else {
            None
        };
        let body = self.expect_raw_block()?;
        let span = start.merge(body.span);
        Some(TopHclDecl {
            target_realm,
            body,
            span,
        })
    }

    fn parse_var_decl(&mut self) -> Option<VarDecl> {
        let start = self.expect_kw("var")?;
        let name = self.expect_ident_or_string()?;
        let (attrs, end) = self.parse_attr_block()?;
        Some(VarDecl {
            name,
            attrs,
            span: start.merge(end),
        })
    }

    fn parse_provider_decl(&mut self) -> Option<ProviderDecl> {
        let start = self.expect_kw("provider")?;
        let name = self.expect_ident_or_string()?;
        let (attrs, end) = self.parse_attr_block()?;
        Some(ProviderDecl {
            name,
            attrs,
            span: start.merge(end),
        })
    }

    fn parse_realm_template(&mut self) -> Option<RealmTemplateDecl> {
        let start = self.expect_kw("template")?;
        self.expect_kw("realm")?;
        let name = self.expect_ident()?;
        let (items, end) = self.parse_realm_body()?;
        Some(RealmTemplateDecl {
            name,
            items,
            span: start.merge(end),
        })
    }

    fn parse_client_mixin(&mut self) -> Option<ClientMixinDecl> {
        let start = self.expect_kw("mixin")?;
        self.expect_kw("client")?;
        let name = self.expect_ident()?;
        let (items, end) = self.parse_client_body()?;
        Some(ClientMixinDecl {
            name,
            items,
            span: start.merge(end),
        })
    }

    fn parse_flow_template(&mut self) -> Option<FlowTemplateDecl> {
        let start = self.expect_kw("flow")?;
        self.expect_kw("template")?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LParen)?;
        let mut params = Vec::new();
        while !self.at(&TokenKind::RParen) && !self.is_eof() {
            if let Some(p) = self.expect_ident() {
                params.push(p);
            } else {
                break;
            }
            if self.eat(&TokenKind::Comma).is_none() {
                break;
            }
        }
        self.expect(&TokenKind::RParen)?;
        let (steps, end) = self.parse_flow_steps_block()?;
        Some(FlowTemplateDecl {
            name,
            params,
            steps,
            span: start.merge(end),
        })
    }
}
