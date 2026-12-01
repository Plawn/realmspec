//! RealmSpec Language Server Protocol (LSP 3.17) crate.

mod completion;
mod context;
mod edits;
mod navigation;
pub mod protocol;
mod semantic_tokens;
pub mod server;
pub mod transport;
mod util;

pub use server::LspServer;
