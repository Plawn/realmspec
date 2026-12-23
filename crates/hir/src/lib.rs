//! Semantic analysis, typed Keycloak IDs, typed attribute schemas, symbol table, catalogue, and HIR lowering.

pub mod attrs;
pub mod catalogue;
pub mod ids;
pub mod lower;
pub mod model;

pub use attrs::{AttrId, AttrSpec, AttrType, BlockKind, ClientArchetype};
pub use ids::*;
pub use lower::{LowerResult, lower, lower_confined};
pub use model::*;
