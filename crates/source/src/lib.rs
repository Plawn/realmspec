//! In-memory source file database, byte-offset spans, line/column indexing,
//! and LSP-compatible structured diagnostics.
//!
//! Keeping all file access behind [`SourceDb`] guarantees that the compiler
//! core has zero direct filesystem coupling: the CLI loads `.realm` files from
//! disk, while the embedded LSP server (`realmspec-lsp`) feeds open editor
//! buffers directly into the same database.

pub mod codes;
pub mod fs;

pub use codes::{DIAGNOSTIC_CODES, DiagnosticSpec, lookup_diagnostic};
pub use fs::collect_realm_files;

use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::path::PathBuf;

/// Opaque handle to a source file in a [`SourceDb`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(pub u32);

/// Byte-offset span inside a specific [`FileId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub file: FileId,
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub const fn new(file: FileId, start: usize, end: usize) -> Self {
        Self { file, start, end }
    }

    pub const fn dummy() -> Self {
        Self {
            file: FileId(u32::MAX),
            start: 0,
            end: 0,
        }
    }

    pub const fn is_dummy(self) -> bool {
        self.file.0 == u32::MAX
    }

    pub const fn contains(self, file: FileId, offset: usize) -> bool {
        !self.is_dummy() && self.file.0 == file.0 && offset >= self.start && offset <= self.end
    }

    /// Merge two spans from the same file into their minimal covering span.
    pub const fn merge(self, other: Self) -> Self {
        if self.is_dummy() {
            return other;
        }
        if other.is_dummy() {
            return self;
        }
        let start = if self.start < other.start {
            self.start
        } else {
            other.start
        };
        let end = if self.end > other.end {
            self.end
        } else {
            other.end
        };
        Self {
            file: self.file,
            start,
            end,
        }
    }
}

/// Any syntax/semantic value paired with its exact source [`Span`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spanned<T> {
    pub value: T,
    pub span: Span,
}

impl<T> Spanned<T> {
    pub const fn new(value: T, span: Span) -> Self {
        Self { value, span }
    }
}

/// 0-based line and UTF-8 byte column (1-based for display).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineCol {
    pub line: usize,
    pub col: usize,
}

/// Precomputed line start byte offsets for fast offset <-> line/col lookups.
#[derive(Debug, Clone)]
pub struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    pub fn new(text: &str) -> Self {
        let mut line_starts = vec![0];
        for (idx, b) in text.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self { line_starts }
    }

    pub fn line_col(&self, offset: usize) -> LineCol {
        let line = match self.line_starts.binary_search(&offset) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let col = offset.saturating_sub(self.line_starts[line]);
        LineCol { line, col }
    }

    pub fn line_range(&self, line: usize, total_len: usize) -> Range<usize> {
        let start = self.line_starts.get(line).copied().unwrap_or(total_len);
        let end = self.line_starts.get(line + 1).copied().unwrap_or(total_len);
        start..end
    }

    /// Convert a byte offset into LSP 0-based `(line, utf16_character)`.
    pub fn utf16_line_col(&self, offset: usize, text: &str) -> (u32, u32) {
        let clamped = offset.min(text.len());
        let lc = self.line_col(clamped);
        let line_start = self.line_starts.get(lc.line).copied().unwrap_or(0);
        let slice = text.get(line_start..clamped).unwrap_or("");
        let utf16_col: usize = slice.chars().map(char::len_utf16).sum();
        (lc.line as u32, utf16_col as u32)
    }

    /// Convert an LSP 0-based `(line, utf16_character)` into a byte offset.
    pub fn offset_of_utf16(&self, line: u32, utf16_col: u32, text: &str) -> usize {
        let range = self.line_range(line as usize, text.len());
        let slice = text.get(range.clone()).unwrap_or("");
        let mut units = 0u32;
        for (byte_idx, ch) in slice.char_indices() {
            if units >= utf16_col {
                return range.start + byte_idx;
            }
            units += ch.len_utf16() as u32;
        }
        range.end
    }
}

/// A loaded source file.
#[derive(Debug, Clone)]
pub struct SourceFile {
    pub id: FileId,
    pub path: PathBuf,
    pub text: String,
    pub lines: LineIndex,
}

impl SourceFile {
    pub fn line_slice(&self, line: usize) -> &str {
        let range = self.lines.line_range(line, self.text.len());
        self.text[range].trim_end_matches(&['\r', '\n'][..])
    }
}

/// Collection of source files addressable by [`FileId`].
#[derive(Debug, Default, Clone)]
pub struct SourceDb {
    files: Vec<SourceFile>,
}

impl SourceDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_file(&mut self, path: impl Into<PathBuf>, text: impl Into<String>) -> FileId {
        let id = FileId(self.files.len() as u32);
        let text = text.into();
        let lines = LineIndex::new(&text);
        self.files.push(SourceFile {
            id,
            path: path.into(),
            text,
            lines,
        });
        id
    }

    pub fn get(&self, id: FileId) -> Option<&SourceFile> {
        self.files.get(id.0 as usize)
    }

    pub fn files(&self) -> &[SourceFile] {
        &self.files
    }
}

/// Diagnostic severity level (maps 1:1 to LSP DiagnosticSeverity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Error => write!(f, "error"),
            Severity::Warning => write!(f, "warning"),
            Severity::Info => write!(f, "info"),
        }
    }
}

/// Secondary span label attached to a [`Diagnostic`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    pub span: Span,
    pub message: String,
    pub is_primary: bool,
}

/// Structured quick-fix hint attached to a [`Diagnostic`] for LSP code actions.
///
/// Carrying fix data directly on the diagnostic avoids parsing rendered
/// English diagnostic messages back inside the LSP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosticFix {
    /// Replace the diagnostic's primary span with `replacement` (e.g. `W101` typo).
    ReplacePrimary { title: String, replacement: String },
    /// Insert `text` at the start of the line immediately after the diagnostic's start line.
    InsertAfterLine {
        title: String,
        text: String,
        preferred: bool,
    },
    /// Insert `text` at the start of the diagnostic's start line.
    InsertBeforeLine {
        title: String,
        text: String,
        preferred: bool,
    },
}

/// Structured compiler diagnostic shared by CLI and LSP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
    pub primary_span: Span,
    pub labels: Vec<Label>,
    pub help: Option<String>,
    pub fix: Option<DiagnosticFix>,
}

impl Diagnostic {
    pub fn error(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Error,
            code,
            message: message.into(),
            primary_span: span,
            labels: Vec::new(),
            help: None,
            fix: None,
        }
    }

    pub fn warning(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            message: message.into(),
            primary_span: span,
            labels: Vec::new(),
            help: None,
            fix: None,
        }
    }

    pub fn info(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Info,
            code,
            message: message.into(),
            primary_span: span,
            labels: Vec::new(),
            help: None,
            fix: None,
        }
    }

    pub fn with_label(mut self, span: Span, message: impl Into<String>) -> Self {
        self.labels.push(Label {
            span,
            message: message.into(),
            is_primary: false,
        });
        self
    }

    pub fn with_primary_label(mut self, message: impl Into<String>) -> Self {
        self.labels.push(Label {
            span: self.primary_span,
            message: message.into(),
            is_primary: true,
        });
        self
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    pub fn with_fix(mut self, fix: DiagnosticFix) -> Self {
        self.fix = Some(fix);
        self
    }
}

/// Accumulator for diagnostics across compilation phases.
#[derive(Debug, Default, Clone)]
pub struct DiagnosticBag {
    items: Vec<Diagnostic>,
}

impl DiagnosticBag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, diag: Diagnostic) {
        self.items.push(diag);
    }

    pub fn extend(&mut self, other: impl IntoIterator<Item = Diagnostic>) {
        self.items.extend(other);
    }

    pub fn items(&self) -> &[Diagnostic] {
        &self.items
    }

    pub fn has_errors(&self) -> bool {
        self.items.iter().any(|d| d.severity == Severity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.items
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.items
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count()
    }
}

/// Render a diagnostic via `ariadne` with multi-span labels and optional ANSI color.
pub fn render_diagnostic(db: &SourceDb, diag: &Diagnostic, color: bool) -> String {
    use ariadne::{Color, Config, IndexType, Label, Report, ReportKind, Source};

    struct DbCache<'a> {
        db: &'a SourceDb,
        sources: HashMap<FileId, Source<&'a str>>,
    }

    impl<'a> ariadne::Cache<FileId> for DbCache<'a> {
        type Storage = &'a str;

        fn fetch(&mut self, id: &FileId) -> Result<&Source<Self::Storage>, impl fmt::Debug> {
            let entry = self.sources.entry(*id).or_insert_with(|| {
                let text = self.db.get(*id).map(|f| f.text.as_str()).unwrap_or("");
                Source::from(text)
            });
            Ok::<_, ()>(entry)
        }

        fn display<'b>(&self, id: &'b FileId) -> Option<impl fmt::Display + 'b> {
            self.db.get(*id).map(|f| f.path.display().to_string())
        }
    }

    let (kind, primary_color) = match diag.severity {
        Severity::Error => (ReportKind::Error, Color::Red),
        Severity::Warning => (ReportKind::Warning, Color::Yellow),
        Severity::Info => (ReportKind::Custom("Info", Color::Cyan), Color::Cyan),
    };

    let primary_span = diag
        .labels
        .iter()
        .find(|l| l.is_primary && !l.span.is_dummy())
        .map(|l| l.span)
        .unwrap_or(diag.primary_span);

    if primary_span.is_dummy() || db.get(primary_span.file).is_none() {
        let mut out = format!("{}[{}]: {}\n", diag.severity, diag.code, diag.message);
        if let Some(help) = &diag.help {
            out.push_str(&format!("  = help: {help}\n"));
        }
        return out;
    }

    let clamp = |span: Span| -> (FileId, std::ops::Range<usize>) {
        let len = db.get(span.file).map(|f| f.text.len()).unwrap_or(0);
        let start = span.start.min(len);
        let end = span.end.max(start).min(len);
        (span.file, start..end)
    };

    let mut builder = Report::build(kind, clamp(primary_span))
        .with_config(
            Config::default()
                .with_color(color)
                .with_index_type(IndexType::Byte),
        )
        .with_code(diag.code)
        .with_message(&diag.message);

    let has_primary_label = diag.labels.iter().any(|l| l.is_primary);
    if !has_primary_label {
        builder = builder.with_label(
            Label::new(clamp(primary_span))
                .with_message(diag.code)
                .with_color(primary_color),
        );
    }
    for label in &diag.labels {
        if !label.span.is_dummy() && db.get(label.span.file).is_some() {
            let lbl_color = if label.is_primary {
                primary_color
            } else {
                Color::Cyan
            };
            builder = builder.with_label(
                Label::new(clamp(label.span))
                    .with_message(&label.message)
                    .with_color(lbl_color),
            );
        }
    }
    if let Some(help) = &diag.help {
        builder = builder.with_help(help);
    }

    let mut buf = Vec::new();
    let mut cache = DbCache {
        db,
        sources: HashMap::new(),
    };
    let _ = builder.finish().write(&mut cache, &mut buf);
    String::from_utf8(buf).unwrap_or_default()
}

/// Filter diagnostics using CLI `--allow` codes and inline comment directives:
/// - `# realmspec:allow(W303, W305)` (or `// realmspec:allow(...)`) on the same line,
///   immediately preceding comment lines, or right inside an opening block line.
/// - `# realmspec:allow-file(W303)` or `#! realmspec:allow(W303)` anywhere in the file.
///
/// Only `Warning` and `Info` diagnostics can be suppressed; `Error` diagnostics are never silenced.
pub fn filter_diagnostics(
    db: &SourceDb,
    diags: DiagnosticBag,
    cli_allow: &[String],
) -> DiagnosticBag {
    let cli_codes: Vec<String> = cli_allow
        .iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();

    // Precompute file-level `allow-file` directives once per file
    let mut file_allows: HashMap<FileId, Vec<String>> = HashMap::new();
    for file in db.files() {
        let mut codes = Vec::new();
        for line_idx in 0..file.lines.line_starts.len() {
            if let Some(found) = parse_file_allow_directive(file.line_slice(line_idx)) {
                codes.extend(found);
            }
        }
        if !codes.is_empty() {
            file_allows.insert(file.id, codes);
        }
    }

    let mut out = DiagnosticBag::new();
    for diag in diags.items {
        if diag.severity == Severity::Error {
            out.push(diag);
            continue;
        }
        let code_up = diag.code.to_ascii_uppercase();
        if cli_codes.iter().any(|c| c == "ALL" || c == &code_up) {
            continue;
        }
        if !diag.primary_span.is_dummy() {
            if file_allows
                .get(&diag.primary_span.file)
                .is_some_and(|codes| codes.iter().any(|c| c == "ALL" || c == &code_up))
            {
                continue;
            }
            if let Some(file) = db.get(diag.primary_span.file) {
                if is_suppressed_at_span(file, diag.primary_span, &code_up) {
                    continue;
                }
            }
        }
        out.push(diag);
    }
    out
}

fn is_suppressed_at_span(file: &SourceFile, span: Span, code_up: &str) -> bool {
    let total_lines = file.lines.line_starts.len();
    let start_line = file.lines.line_col(span.start).line;
    let end_line = file
        .lines
        .line_col(span.end.saturating_sub(1).max(span.start))
        .line;

    // 1. Trailing directive on the diagnostic's own start line
    if line_allows_code(file.line_slice(start_line), code_up) {
        return true;
    }

    // 2. Contiguous comment lines immediately preceding `start_line`
    let mut cur = start_line;
    while cur > 0 {
        cur -= 1;
        let trimmed = file.line_slice(cur).trim();
        if trimmed.is_empty() {
            break;
        }
        if trimmed.starts_with("//") {
            if line_allows_code(trimmed, code_up) {
                return true;
            }
        } else {
            break;
        }
    }

    // 3. For multi-line block spans, also check leading comment lines right inside the opening `{`
    if end_line > start_line {
        let mut inside = start_line + 1;
        while inside <= end_line && inside < total_lines {
            let trimmed = file.line_slice(inside).trim();
            if trimmed.is_empty() {
                inside += 1;
                continue;
            }
            if trimmed.starts_with("//") {
                if line_allows_code(trimmed, code_up) {
                    return true;
                }
                inside += 1;
            } else {
                break;
            }
        }
    }

    false
}

fn extract_comment_body(line: &str) -> Option<&str> {
    let mut in_str = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && in_str {
            escaped = true;
        } else if b == b'"' {
            in_str = !in_str;
        } else if !in_str && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return Some(&line[i + 2..]);
        }
        i += 1;
    }
    None
}

fn parse_allow_list(after_prefix: &str) -> Option<Vec<String>> {
    let rest = after_prefix.trim_start().strip_prefix('(')?;
    let inside = rest.split(')').next()?;
    let codes: Vec<String> = inside
        .split(',')
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    if codes.is_empty() { None } else { Some(codes) }
}

fn parse_file_allow_directive(line: &str) -> Option<Vec<String>> {
    let body = extract_comment_body(line)?.trim_start();
    if let Some(after) = body.strip_prefix("realmspec:allow-file") {
        return parse_allow_list(after);
    }
    None
}

fn line_allows_code(line: &str, code_up: &str) -> bool {
    let Some(body) = extract_comment_body(line) else {
        return false;
    };
    let body = body.trim_start();
    if let Some(after) = body.strip_prefix("realmspec:allow") {
        if after.starts_with("-file") {
            return false;
        }
        if let Some(codes) = parse_allow_list(after) {
            return codes.iter().any(|c| c == "ALL" || c == code_up);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_index_computes_line_col() {
        let mut db = SourceDb::new();
        let id = db.add_file("test.realm", "realm \"core\" {\n  enabled = true\n}\n");
        let file = db.get(id).unwrap();
        assert_eq!(file.lines.line_col(0), LineCol { line: 0, col: 0 });
        assert_eq!(file.lines.line_col(15), LineCol { line: 1, col: 0 });
        assert_eq!(file.lines.line_col(17), LineCol { line: 1, col: 2 });
        assert_eq!(file.line_slice(1), "  enabled = true");
    }

    #[test]
    fn diagnostic_renders_cleanly() {
        let mut db = SourceDb::new();
        let id = db.add_file(
            "core.realm",
            "client \"boards\" : spa {\n  optional_scopes = [\"offline_access\"]\n}\n",
        );
        let diag = Diagnostic::error(
            "E201",
            "scope `offline_access` cannot be both default and optional",
            Span::new(id, 43, 59),
        )
        .with_primary_label("declared optional here")
        .with_help("remove `offline_access` from `default_scopes`");
        let rendered = render_diagnostic(&db, &diag, false);
        assert!(rendered.contains("E201"), "{rendered}");
        assert!(rendered.contains("core.realm:2:20"), "{rendered}");
        assert!(rendered.contains("declared optional here"), "{rendered}");
        assert!(rendered.contains("Help: remove"), "{rendered}");
    }

    #[test]
    fn filter_diagnostics_supports_cli_allow_and_inline_directives() {
        let mut db = SourceDb::new();
        let src = "// realmspec:allow-file(W303)\nrealm \"dev\" {\n  // realmspec:allow(W305)\n  client \"legacy\" : web {\n    direct_access_grants = true\n  }\n}\n";
        let fid = db.add_file("dev.realm", src);
        let mut bag = DiagnosticBag::new();
        bag.push(Diagnostic::warning(
            "W303",
            "ssl none",
            Span::new(fid, 30, 42),
        ));
        bag.push(Diagnostic::warning(
            "W305",
            "legacy grant",
            Span::new(fid, 71, 94),
        ));
        bag.push(Diagnostic::warning(
            "W310",
            "no secret",
            Span::new(fid, 71, 94),
        ));
        // Errors are never suppressed even by `--allow all`
        bag.push(Diagnostic::error(
            "E201",
            "scope conflict",
            Span::new(fid, 71, 94),
        ));

        let filtered = filter_diagnostics(&db, bag.clone(), &[]);
        let codes: Vec<&str> = filtered.items().iter().map(|d| d.code).collect();
        assert_eq!(codes, vec!["W310", "E201"]);

        let filtered_cli = filter_diagnostics(&db, bag, &["W310".to_string()]);
        let codes_cli: Vec<&str> = filtered_cli.items().iter().map(|d| d.code).collect();
        assert_eq!(codes_cli, vec!["E201"]);
    }
}
