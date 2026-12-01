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

    pub(super) fn take_doc_comments(&mut self) -> Option<String> {
        let mut lines = Vec::new();
        while let TokenKind::DocComment(text) = &self.cur().kind {
            lines.push(text.clone());
            self.bump();
        }
        if lines.is_empty() {
            None
        } else {
            Some(lines.join("\n"))
        }
    }

    pub(super) fn parse_base_list(&mut self) -> Vec<Spanned<String>> {
        let mut bases = Vec::new();
        if self.eat(&TokenKind::Colon).is_some() {
            while let Some(b) = self.expect_ident() {
                bases.push(b);
                if self.eat(&TokenKind::Comma).is_none() {
                    break;
                }
            }
        }
        bases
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
                TokenKind::DocComment(_) if depth == 0 => {
                    return;
                }
                TokenKind::Ident(s)
                    if depth == 0
                        && matches!(
                            s.as_str(),
                            "realm"
                                | "template"
                                | "extern"
                                | "var"
                                | "let"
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
            let doc = self.take_doc_comments();
            if self.is_eof() {
                break;
            }
            let before = self.pos;
            if let Some(item) = self.parse_top_item(doc) {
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

    fn parse_top_item(&mut self, doc: Option<String>) -> Option<Spanned<TopItem>> {
        if self.at_kw("var") {
            let v = self.parse_var_decl(doc)?;
            let span = v.span;
            Some(Spanned::new(TopItem::Var(v), span))
        } else if self.at_kw("let") {
            let l = self.parse_let_decl(doc)?;
            let span = l.span;
            Some(Spanned::new(TopItem::Let(l), span))
        } else if self.at_kw("provider") {
            let p = self.parse_provider_decl()?;
            let span = p.span;
            Some(Spanned::new(TopItem::Provider(p), span))
        } else if self.at_kw("extern") {
            self.parse_top_extern(doc)
        } else if self.at_kw("template") {
            self.parse_template_decl()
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
            let hint = match &cur.kind {
                TokenKind::Ident(s) if s == "mixin" => {
                    " (`mixin client ...` was replaced by `template client ...`)"
                }
                TokenKind::Ident(s) if s == "flow" => {
                    " (`flow template ...` was replaced by `template flow ...`)"
                }
                _ => "",
            };
            self.diags.push(Diagnostic::error(
                "E014",
                format!(
                    "expected top-level declaration (`realm`, `template`, `extern`, `var`, `let`, `provider`, `hcl`, `moved`, or `import`), found {}{hint}",
                    cur.kind.display_name()
                ),
                cur.span,
            ));
            None
        }
    }

    pub(super) fn parse_let_decl(&mut self, doc: Option<String>) -> Option<LetDecl> {
        let start = self.expect_kw("let")?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::Eq)?;
        let value = self.parse_expr()?;
        let span = start.merge(value.span);
        Some(LetDecl {
            name,
            value,
            doc,
            span,
        })
    }

    fn parse_top_extern(&mut self, doc: Option<String>) -> Option<Spanned<TopItem>> {
        let start = self.expect_kw("extern")?;
        let kind = self.expect_ident()?;
        match kind.value.as_str() {
            "scope" => {
                let decl = self.parse_extern_symbol_tail(start, true, doc)?;
                let span = decl.span;
                Some(Spanned::new(TopItem::ExternScope(decl), span))
            }
            "claim" => {
                let decl = self.parse_extern_symbol_tail(start, false, doc)?;
                let span = decl.span;
                Some(Spanned::new(TopItem::ExternClaim(decl), span))
            }
            "idp" => {
                let decl = self.parse_extern_idp_tail(start, doc)?;
                let span = decl.span;
                Some(Spanned::new(TopItem::ExternIdp(decl), span))
            }
            other => {
                self.diags.push(Diagnostic::error(
                    "E010",
                    format!("expected `scope`, `claim`, or `idp` after `extern`, found `{other}`"),
                    kind.span,
                ));
                None
            }
        }
    }

    fn parse_extern_symbol_tail(
        &mut self,
        start: Span,
        is_scope: bool,
        doc: Option<String>,
    ) -> Option<ExternDecl> {
        let name = self.expect_ident()?;
        let mut end = name.span;
        let wire_name = if self.eat(&TokenKind::Eq).is_some() {
            let s = self.expect_string()?;
            end = s.span;
            Some(s)
        } else {
            None
        };
        let mut values = Vec::new();
        if !is_scope && self.at(&TokenKind::LBrace) {
            self.bump(); // `{`
            while !self.at(&TokenKind::RBrace) && !self.is_eof() {
                let vdoc = self.take_doc_comments();
                if self.at(&TokenKind::RBrace) || self.is_eof() {
                    break;
                }
                let before = self.pos;
                if let Some(vname) = self.expect_ident() {
                    let mut vend = vname.span;
                    let wire_value = if self.eat(&TokenKind::Eq).is_some() {
                        if let Some(vs) = self.expect_string() {
                            vend = vs.span;
                            Some(vs)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let vspan = vname.span.merge(vend);
                    values.push(ExternClaimValue {
                        name: vname,
                        wire_value,
                        doc: vdoc,
                        span: vspan,
                    });
                    self.eat(&TokenKind::Comma);
                } else if self.pos == before {
                    self.recover_in_block();
                }
            }
            end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        }
        Some(ExternDecl {
            name,
            wire_name,
            values,
            doc,
            span: start.merge(end),
        })
    }

    fn parse_extern_idp_tail(&mut self, start: Span, doc: Option<String>) -> Option<ExternIdpDecl> {
        let name = self.expect_ident()?;
        self.expect(&TokenKind::Colon)?;
        let kind = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;
        let mut items = Vec::new();
        while !self.at(&TokenKind::RBrace) && !self.is_eof() {
            let item_doc = self.take_doc_comments();
            if self.at(&TokenKind::RBrace) || self.is_eof() {
                break;
            }
            let before = self.pos;
            if self.at_kw("scope")
                && !matches!(
                    self.peek(1).kind,
                    TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq
                )
            {
                let s = self.bump().span;
                if let Some(decl) = self.parse_extern_symbol_tail(s, true, item_doc) {
                    items.push(ExternIdpItem::Scope(decl));
                }
            } else if self.at_kw("claim")
                && !matches!(
                    self.peek(1).kind,
                    TokenKind::Eq | TokenKind::PlusEq | TokenKind::MinusEq
                )
            {
                let s = self.bump().span;
                if let Some(decl) = self.parse_extern_symbol_tail(s, false, item_doc) {
                    items.push(ExternIdpItem::Claim(decl));
                }
            } else if self.at_kw("group") {
                if let Some(g) = self.parse_extern_group_decl(item_doc) {
                    items.push(ExternIdpItem::Group(g));
                }
            } else if let Some(attr) = self.parse_attr() {
                items.push(ExternIdpItem::Attr(attr));
            }
            if self.pos == before {
                self.recover_in_block();
            }
        }
        let end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        Some(ExternIdpDecl {
            name,
            kind,
            items,
            doc,
            span: start.merge(end),
        })
    }

    fn parse_extern_group_decl(&mut self, doc: Option<String>) -> Option<ExternGroupDecl> {
        let start = self.expect_kw("group")?;
        let name = self.expect_string()?;
        let mut end = name.span;
        let mut children = Vec::new();
        if self.eat(&TokenKind::LBrace).is_some() {
            while !self.at(&TokenKind::RBrace) && !self.is_eof() {
                let cdoc = self.take_doc_comments();
                if self.at(&TokenKind::RBrace) || self.is_eof() {
                    break;
                }
                let before = self.pos;
                if self.at_kw("group") {
                    if let Some(c) = self.parse_extern_group_decl(cdoc) {
                        children.push(c);
                    }
                } else {
                    self.recover_in_block();
                }
                if self.pos == before {
                    self.recover_in_block();
                }
            }
            end = self.expect(&TokenKind::RBrace).unwrap_or(self.cur().span);
        }
        Some(ExternGroupDecl {
            name,
            children,
            doc,
            span: start.merge(end),
        })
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
        if self.at_kw("in") {
            let sp = self.cur().span;
            self.diags.push(Diagnostic::error(
                "E010",
                "`hcl in realm.<name> { ... }` was removed; place `hcl_resource { ... }` directly inside `realm \"<name>\" { ... }`",
                sp,
            ));
            return None;
        }
        let body = self.expect_raw_block()?;
        let span = start.merge(body.span);
        Some(TopHclDecl { body, span })
    }

    fn parse_var_decl(&mut self, doc: Option<String>) -> Option<VarDecl> {
        let start = self.expect_kw("var")?;
        if matches!(self.cur().kind, TokenKind::String(_)) {
            let cur = self.cur().clone();
            self.diags.push(Diagnostic::error(
                "E011",
                "expected variable identifier after `var` (use `var name: type [= default]`, with `///` doc comments for description)",
                cur.span,
            ));
            return None;
        }
        let name = self.expect_ident()?;
        self.expect(&TokenKind::Colon)?;
        let var_type = self.parse_expr()?;
        let mut end = var_type.span;
        let default = if self.eat(&TokenKind::Eq).is_some() {
            let expr = self.parse_expr()?;
            end = expr.span;
            Some(expr)
        } else {
            None
        };
        Some(VarDecl {
            name,
            var_type,
            default,
            doc,
            span: start.merge(end),
        })
    }

    fn parse_provider_decl(&mut self) -> Option<ProviderDecl> {
        let start = self.expect_kw("provider")?;
        let name = self.expect_ident()?;
        let (attrs, end) = self.parse_attr_block()?;
        Some(ProviderDecl {
            name,
            attrs,
            span: start.merge(end),
        })
    }

    fn parse_template_decl(&mut self) -> Option<Spanned<TopItem>> {
        let start = self.expect_kw("template")?;
        let kind = self.expect_ident()?;
        match kind.value.as_str() {
            "realm" => {
                let name = self.expect_ident()?;
                let bases = self.parse_base_list();
                let (items, end) = self.parse_realm_body()?;
                let span = start.merge(end);
                Some(Spanned::new(
                    TopItem::RealmTemplate(RealmTemplateDecl {
                        name,
                        bases,
                        items,
                        span,
                    }),
                    span,
                ))
            }
            "client" => {
                let name = self.expect_ident()?;
                let bases = self.parse_base_list();
                let (items, end) = self.parse_client_body()?;
                let span = start.merge(end);
                Some(Spanned::new(
                    TopItem::ClientTemplate(ClientTemplateDecl {
                        name,
                        bases,
                        items,
                        span,
                    }),
                    span,
                ))
            }
            "flow" => {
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
                let span = start.merge(end);
                Some(Spanned::new(
                    TopItem::FlowTemplate(FlowTemplateDecl {
                        name,
                        params,
                        steps,
                        span,
                    }),
                    span,
                ))
            }
            other => {
                self.diags.push(Diagnostic::error(
                    "E010",
                    format!(
                        "expected `realm`, `client`, or `flow` after `template`, found `{other}`"
                    ),
                    kind.span,
                ));
                None
            }
        }
    }
}
