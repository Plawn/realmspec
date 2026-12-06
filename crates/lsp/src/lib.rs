//! RealmSpec Language Server Protocol (LSP 3.17) crate.

mod ast_query;
mod completion;
mod edits;
mod navigation;
pub mod protocol;
mod semantic_tokens;
pub mod server;
mod util;

pub use server::LspServer;
