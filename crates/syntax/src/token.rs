use realmspec_source::{Diagnostic, FileId, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurationUnit {
    Seconds,
    Minutes,
    Hours,
    Days,
}

impl DurationUnit {
    pub fn to_seconds(self, value: u64) -> u64 {
        match self {
            DurationUnit::Seconds => value,
            DurationUnit::Minutes => value * 60,
            DurationUnit::Hours => value * 3600,
            DurationUnit::Days => value * 86_400,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Literals & identifiers
    Ident(String),
    String(String),
    /// Verbatim balanced-brace HCL body captured from `hcl { ... }` or `hcl_resource { ... }`.
    RawBlock(String),
    Int(i64),
    Duration {
        raw: String,
        seconds: u64,
    },

    // Punctuation & operators
    LBrace,   // {
    RBrace,   // }
    LBracket, // [
    RBracket, // ]
    LParen,   // (
    RParen,   // )
    Comma,    // ,
    Colon,    // :
    Dot,      // .
    Eq,       // =
    EqEq,     // ==
    BangEq,   // !=
    Bang,     // !
    PlusEq,   // +=
    Arrow,    // ->
    AndAnd,   // &&
    OrOr,     // ||

    Eof,
}

impl TokenKind {
    pub fn display_name(&self) -> &'static str {
        match self {
            TokenKind::Ident(_) => "identifier",
            TokenKind::String(_) => "string",
            TokenKind::RawBlock(_) => "`{ ... }` raw HCL block",
            TokenKind::Int(_) => "integer",
            TokenKind::Duration { .. } => "duration",
            TokenKind::LBrace => "`{`",
            TokenKind::RBrace => "`}`",
            TokenKind::LBracket => "`[`",
            TokenKind::RBracket => "`]`",
            TokenKind::LParen => "`(`",
            TokenKind::RParen => "`)`",
            TokenKind::Comma => "`,`",
            TokenKind::Colon => "`:`",
            TokenKind::Dot => "`.`",
            TokenKind::Eq => "`=`",
            TokenKind::EqEq => "`==`",
            TokenKind::BangEq => "`!=`",
            TokenKind::Bang => "`!`",
            TokenKind::PlusEq => "`+=`",
            TokenKind::Arrow => "`->`",
            TokenKind::AndAnd => "`&&`",
            TokenKind::OrOr => "`||`",
            TokenKind::Eof => "end of file",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawHclState {
    None,
    AfterHcl,
    AfterHclResource,
    AfterHclIn,
}

pub fn lex(file: FileId, src: &str) -> (Vec<Token>, Vec<Diagnostic>) {
    let mut lexer = Lexer {
        file,
        src,
        bytes: src.as_bytes(),
        pos: 0,
        raw_state: RawHclState::None,
        diags: Vec::new(),
    };
    let tokens = lexer.lex_all();
    (tokens, lexer.diags)
}

struct Lexer<'a> {
    file: FileId,
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    raw_state: RawHclState,
    diags: Vec<Diagnostic>,
}

impl<'a> Lexer<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek2(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'#')
                || (self.peek() == Some(b'/') && self.peek2() == Some(b'/'))
            {
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            break;
        }
    }

    fn lex_all(&mut self) -> Vec<Token> {
        let mut tokens = Vec::new();
        loop {
            self.skip_ws_and_comments();
            let start = self.pos;
            let Some(b) = self.peek() else {
                tokens.push(Token {
                    kind: TokenKind::Eof,
                    span: Span::new(self.file, start, start),
                });
                break;
            };

            let kind = match b {
                b'{' if self.raw_state != RawHclState::None => {
                    self.raw_state = RawHclState::None;
                    self.lex_raw_hcl_block(start)
                }
                b'{' => {
                    self.pos += 1;
                    TokenKind::LBrace
                }
                b'}' => {
                    self.pos += 1;
                    TokenKind::RBrace
                }
                b'[' => {
                    self.pos += 1;
                    TokenKind::LBracket
                }
                b']' => {
                    self.pos += 1;
                    TokenKind::RBracket
                }
                b'(' => {
                    self.pos += 1;
                    TokenKind::LParen
                }
                b')' => {
                    self.pos += 1;
                    TokenKind::RParen
                }
                b',' => {
                    self.pos += 1;
                    TokenKind::Comma
                }
                b':' => {
                    self.pos += 1;
                    TokenKind::Colon
                }
                b'.' => {
                    self.pos += 1;
                    TokenKind::Dot
                }
                b'=' => {
                    self.pos += 1;
                    if self.peek() == Some(b'=') {
                        self.pos += 1;
                        TokenKind::EqEq
                    } else {
                        TokenKind::Eq
                    }
                }
                b'!' => {
                    self.pos += 1;
                    if self.peek() == Some(b'=') {
                        self.pos += 1;
                        TokenKind::BangEq
                    } else {
                        TokenKind::Bang
                    }
                }
                b'+' if self.peek2() == Some(b'=') => {
                    self.pos += 2;
                    TokenKind::PlusEq
                }
                b'-' if self.peek2() == Some(b'>') => {
                    self.pos += 2;
                    TokenKind::Arrow
                }
                b'&' if self.peek2() == Some(b'&') => {
                    self.pos += 2;
                    TokenKind::AndAnd
                }
                b'|' if self.peek2() == Some(b'|') => {
                    self.pos += 2;
                    TokenKind::OrOr
                }
                b'"' => self.lex_string(start),
                b'0'..=b'9' => self.lex_number_or_duration(start),
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.lex_ident(start),
                _ => {
                    // Advance past invalid UTF-8 char boundary safely
                    let ch = self.src[self.pos..].chars().next().unwrap_or('\0');
                    self.pos += ch.len_utf8();
                    self.diags.push(Diagnostic::error(
                        "E001",
                        format!("unexpected character `{ch}`"),
                        Span::new(self.file, start, self.pos),
                    ));
                    continue;
                }
            };

            self.raw_state = match (&self.raw_state, &kind) {
                (_, TokenKind::Ident(s)) if s == "hcl" => RawHclState::AfterHcl,
                (_, TokenKind::Ident(s)) if s == "hcl_resource" => RawHclState::AfterHclResource,
                (RawHclState::AfterHcl, TokenKind::Ident(s)) if s == "in" => {
                    RawHclState::AfterHclIn
                }
                (RawHclState::AfterHclIn, TokenKind::Ident(_) | TokenKind::Dot) => {
                    RawHclState::AfterHclIn
                }
                _ => RawHclState::None,
            };

            tokens.push(Token {
                kind,
                span: Span::new(self.file, start, self.pos),
            });
        }
        tokens
    }

    /// Capture verbatim HCL between balanced `{` and `}`, respecting HCL strings,
    /// `${...}` interpolations, comments (`#`, `//`, `/* */`), and HCL heredocs.
    fn lex_raw_hcl_block(&mut self, start: usize) -> TokenKind {
        self.pos += 1; // consume opening `{`
        let content_start = self.pos;
        let mut depth = 1usize;

        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'{' => {
                    depth += 1;
                    self.pos += 1;
                }
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        let content_end = self.pos;
                        self.pos += 1; // consume closing `}`
                        let dedented = dedent_raw_block(&self.src[content_start..content_end]);
                        return TokenKind::RawBlock(dedented);
                    }
                    self.pos += 1;
                }
                b'"' => self.skip_hcl_string(),
                b'#' => self.skip_to_newline(),
                b'/' if self.peek2() == Some(b'/') => self.skip_to_newline(),
                b'/' if self.peek2() == Some(b'*') => {
                    self.pos += 2;
                    while self.pos + 1 < self.bytes.len() {
                        if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                            self.pos += 2;
                            break;
                        }
                        self.pos += 1;
                    }
                }
                b'<' if self.peek2() == Some(b'<') => self.skip_embedded_hcl_heredoc(),
                _ => self.pos += 1,
            }
        }

        self.diags.push(Diagnostic::error(
            "E004",
            "unterminated `hcl { ... }` block; expected closing `}`",
            Span::new(self.file, start, self.pos),
        ));
        TokenKind::RawBlock(dedent_raw_block(&self.src[content_start..self.pos]))
    }

    fn skip_to_newline(&mut self) {
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'\n' {
                break;
            }
        }
    }

    fn skip_hcl_string(&mut self) {
        self.pos += 1; // opening `"`
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'\\' => self.pos = (self.pos + 2).min(self.bytes.len()),
                b'"' => {
                    self.pos += 1;
                    return;
                }
                b'$' if self.peek2() == Some(b'{') => {
                    self.pos += 2;
                    let mut interp_depth = 1usize;
                    while self.pos < self.bytes.len() && interp_depth > 0 {
                        match self.bytes[self.pos] {
                            b'"' => self.skip_hcl_string(),
                            b'{' => {
                                interp_depth += 1;
                                self.pos += 1;
                            }
                            b'}' => {
                                interp_depth -= 1;
                                self.pos += 1;
                            }
                            _ => self.pos += 1,
                        }
                    }
                }
                _ => self.pos += 1,
            }
        }
    }

    fn skip_embedded_hcl_heredoc(&mut self) {
        let save = self.pos;
        self.pos += 2; // `<<`
        let indented = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let tag_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let tag = &self.src[tag_start..self.pos];
        if tag.is_empty() {
            self.pos = save + 1;
            return;
        }
        // Must be followed only by horizontal whitespace then newline
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' || b == b'\r' {
                self.pos += 1;
            } else if b == b'\n' {
                self.pos += 1;
                break;
            } else {
                self.pos = save + 1;
                return;
            }
        }
        while self.pos < self.bytes.len() {
            let line_start = self.pos;
            self.skip_to_newline();
            let raw_line = self.src[line_start..self.pos].trim_end_matches(&['\r', '\n'][..]);
            let candidate = if indented { raw_line.trim() } else { raw_line };
            if candidate == tag {
                return;
            }
        }
    }

    fn lex_string(&mut self, start: usize) -> TokenKind {
        self.bump(); // opening "
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return TokenKind::String(out);
                }
                b'\\' => {
                    self.pos += 1;
                    match self.bump() {
                        Some(b'"') => out.push('"'),
                        Some(b'\\') => out.push('\\'),
                        Some(b'n') => out.push('\n'),
                        Some(b'r') => out.push('\r'),
                        Some(b't') => out.push('\t'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other as char);
                        }
                        None => break,
                    }
                }
                b'\n' => {
                    self.diags.push(Diagnostic::error(
                        "E002",
                        "unterminated string literal",
                        Span::new(self.file, start, self.pos),
                    ));
                    return TokenKind::String(out);
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next().unwrap();
                    self.pos += ch.len_utf8();
                    out.push(ch);
                }
            }
        }
        self.diags.push(Diagnostic::error(
            "E002",
            "unterminated string literal",
            Span::new(self.file, start, self.pos),
        ));
        TokenKind::String(out)
    }

    fn lex_number_or_duration(&mut self, start: usize) -> TokenKind {
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let num_str = &self.src[start..self.pos];
        let val: u64 = num_str.parse().unwrap_or(0);

        let unit = match self.peek() {
            Some(b's') => Some(DurationUnit::Seconds),
            Some(b'm') => Some(DurationUnit::Minutes),
            Some(b'h') => Some(DurationUnit::Hours),
            Some(b'd') => Some(DurationUnit::Days),
            _ => None,
        };

        if let Some(u) = unit {
            // Ensure next char is not an identifier continuation
            let next_is_ident = self
                .peek2()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_');
            if !next_is_ident {
                self.pos += 1;
                let raw = self.src[start..self.pos].to_string();
                return TokenKind::Duration {
                    raw,
                    seconds: u.to_seconds(val),
                };
            }
        }

        TokenKind::Int(val as i64)
    }

    fn lex_ident(&mut self, start: usize) -> TokenKind {
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else if b == b'-' && self.peek2() != Some(b'>') {
                // Allow kebab-case identifiers (e.g. `grafana-admin`, `wg-portal`, `realm-management`)
                self.pos += 1;
            } else {
                break;
            }
        }
        TokenKind::Ident(self.src[start..self.pos].to_string())
    }
}

/// Strip leading/trailing blank lines and common leading indentation from a raw `hcl { ... }` body.
fn dedent_raw_block(raw: &str) -> String {
    let mut lines: Vec<&str> = raw.lines().collect();
    while lines.first().is_some_and(|l| l.trim().is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    let min_indent = lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.bytes().take_while(|b| *b == b' ' || *b == b'\t').count())
        .min()
        .unwrap_or(0);
    lines
        .into_iter()
        .map(|l| {
            if l.len() >= min_indent {
                l[min_indent..].trim_end()
            } else {
                l.trim()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
