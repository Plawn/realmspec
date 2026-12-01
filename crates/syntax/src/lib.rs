//! Lexer, spanned AST, comment-preserving formatter, and error-recovering parser for `.realm` files.

pub mod ast;
pub mod fmt;
pub mod parser;
pub mod token;

use realmspec_source::{FileId, SourceDb};

pub use ast::FileAst;
pub use fmt::format_source;
pub use parser::{ParseResult, parse_source};

pub fn parse_file(db: &SourceDb, file_id: FileId) -> Option<ParseResult> {
    let file = db.get(file_id)?;
    Some(parse_source(file_id, &file.text))
}
