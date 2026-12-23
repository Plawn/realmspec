use std::collections::BTreeMap;

use realmspec_source::Span;
pub use realmspec_syntax::ast::Requirement;

use crate::ids::{ClientId, FlowAlias, RoleName};
use crate::model::HclExpr;

#[derive(Debug, Clone)]
pub struct Flow {
    pub alias: FlowAlias,
    pub description: Option<String>,
    pub steps: Vec<HirFlowStep>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum HirFlowStep {
    Subflow {
        requirement: Requirement,
        alias: String,
        /// When set, the subflow is `DISABLED` unless this expression is true.
        condition: Option<HclExpr>,
        steps: Vec<HirFlowStep>,
    },
    Execution {
        requirement: Requirement,
        authenticator_id: String,
        config_alias: Option<String>,
        config: BTreeMap<String, String>,
        /// `(client_id, role_name)` dependencies for `depends_on` emission.
        depends_on_client_roles: Vec<(ClientId, RoleName)>,
    },
}
