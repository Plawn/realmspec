//! Focused path, URI, and span conversion utilities for the LSP server.

use std::fs;
use std::path::{Path, PathBuf};

use realmspec_source::{SourceDb, Span};
use url::Url;

use crate::protocol::{Location, Position, Range};

pub(crate) fn span_to_lsp_range(db: &SourceDb, span: Span) -> Range {
    if let Some(file) = db.get(span.file) {
        let (sl, sc) = file.lines.utf16_line_col(span.start, &file.text);
        let (el, ec) = file.lines.utf16_line_col(span.end, &file.text);
        Range {
            start: Position {
                line: sl,
                character: sc,
            },
            end: Position {
                line: el,
                character: ec,
            },
        }
    } else {
        Range::default()
    }
}

pub(crate) fn span_to_location(db: &SourceDb, span: Span) -> Option<Location> {
    if span.is_dummy() {
        return None;
    }
    let file = db.get(span.file)?;
    let uri = path_to_uri(&file.path)?;
    Some(Location {
        uri,
        range: span_to_lsp_range(db, span),
    })
}

pub(crate) fn uri_to_path(uri: &str) -> Option<PathBuf> {
    let url = Url::parse(uri).ok()?;
    let path = url.to_file_path().ok()?;
    Some(normalize_path(&path))
}

pub(crate) fn path_to_uri(path: &Path) -> Option<String> {
    Url::from_file_path(path).ok().map(|u| u.to_string())
}

/// Normalize a path consistently even before the file exists on disk by canonicalizing
/// the nearest existing ancestor directory (preventing symlink mismatch ghost buffers).
pub(crate) fn normalize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}
