//! Semantic analysis, typed Keycloak IDs, typed attribute schemas, symbol table, catalogue, and HIR lowering.

pub mod attrs;
pub mod catalogue;
pub mod ids;
pub mod lower;
pub mod model;

pub use attrs::{AttrSpec, AttrType, DOCUMENTED_BLOCKS, lookup_attr_doc, specs_for_block};
pub use ids::*;
pub use lower::{LowerResult, lower};
pub use model::*;
