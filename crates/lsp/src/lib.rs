//! RealmSpec Language Server Protocol (LSP 3.17) crate.

mod completion;
mod edits;
mod navigation;
mod semantic_tokens;
pub mod server;
pub mod transport;
mod util;

pub use server::LspServer;
