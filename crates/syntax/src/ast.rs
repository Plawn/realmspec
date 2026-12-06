use std::fmt;

use realmspec_source::{Span, Spanned};

/// Root AST node for a single `.realm` file.
#[derive(Debug, Clone)]
pub struct FileAst {
    pub items: Vec<Spanned<TopItem>>,
}

#[derive(Debug, Clone)]
pub enum TopItem {
    Var(VarDecl),
    Let(LetDecl),
    Provider(ProviderDecl),
    ExternScope(ExternDecl),
    ExternClaim(ExternDecl),
    ExternIdp(ExternIdpDecl),
    RealmTemplate(RealmTemplateDecl),
    ClientTemplate(ClientTemplateDecl),
    FlowTemplate(FlowTemplateDecl),
    Realm(RealmDecl),
    Hcl(TopHclDecl),
    Moved(MigrationBlock),
    Import(MigrationBlock),
}

/// Compile-time local constant binding (`let <name> = <expr>`).
#[derive(Debug, Clone)]
pub struct LetDecl {
    pub name: Spanned<String>,
    pub value: Spanned<Expr>,
    pub doc: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct MigrationBlock {
    pub attrs: Vec<Attr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TopHclDecl {
    pub body: Spanned<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct VarDecl {
    pub name: Spanned<String>,
    pub var_type: Spanned<Expr>,
    pub default: Option<Spanned<Expr>>,
    pub doc: Option<String>,
    pub span: Span,
}

/// Single typed value entry inside `extern claim foo { admin, ops = "uuid" }`.
#[derive(Debug, Clone)]
pub struct ExternClaimValue {
    pub name: Spanned<String>,
    pub wire_value: Option<Spanned<String>>,
    pub doc: Option<String>,
    pub span: Span,
}

/// External symbol declaration (`extern scope foo [= "wire:name"]` or `extern claim foo [= "https://..."] [{ ... }]`).
#[derive(Debug, Clone)]
pub struct ExternDecl {
    pub name: Spanned<String>,
    pub wire_name: Option<Spanned<String>>,
    pub values: Vec<ExternClaimValue>,
    pub doc: Option<String>,
    pub span: Span,
}

/// External Identity Provider contract (`extern idp partner : keycloak_oidc { issuer = ..., scope ..., claim ..., group ... }`).
#[derive(Debug, Clone)]
pub struct ExternIdpDecl {
    pub name: Spanned<String>,
    pub kind: Spanned<String>,
    pub items: Vec<ExternIdpItem>,
    pub doc: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum ExternIdpItem {
    Attr(Attr),
    Scope(ExternDecl),
    Claim(ExternDecl),
    Group(ExternGroupDecl),
}

#[derive(Debug, Clone)]
pub struct ExternGroupDecl {
    pub name: Spanned<String>,
    pub children: Vec<ExternGroupDecl>,
    pub doc: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ProviderDecl {
    pub name: Spanned<String>,
    pub attrs: Vec<Attr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RealmTemplateDecl {
    pub name: Spanned<String>,
    pub bases: Vec<Spanned<String>>,
    pub items: Vec<RealmItem>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ClientTemplateDecl {
    pub name: Spanned<String>,
    pub bases: Vec<Spanned<String>>,
    pub items: Vec<ClientItem>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FlowTemplateDecl {
    pub name: Spanned<String>,
    pub params: Vec<Spanned<String>>,
    pub steps: Vec<FlowStep>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RealmDecl {
    pub name: Spanned<String>,
    pub templates: Vec<Spanned<String>>,
    pub items: Vec<RealmItem>,
    pub span: Span,
}

/// Simple attribute-only section inside a `realm { ... }` or `template realm { ... }` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RealmSectionKind {
    Tokens,
    Themes,
    FlowBindings,
    Smtp,
    PasswordPolicy,
    OtpPolicy,
    BruteForce,
    WebAuthn,
    WebAuthnPasswordless,
    Events,
}

impl RealmSectionKind {
    pub fn parse(kw: &str) -> Option<Self> {
        match kw {
            "tokens" => Some(Self::Tokens),
            "themes" => Some(Self::Themes),
            "flow_bindings" => Some(Self::FlowBindings),
            "smtp" => Some(Self::Smtp),
            "password_policy" => Some(Self::PasswordPolicy),
            "otp_policy" => Some(Self::OtpPolicy),
            "brute_force" => Some(Self::BruteForce),
            "webauthn" => Some(Self::WebAuthn),
            "webauthn_passwordless" => Some(Self::WebAuthnPasswordless),
            "events" => Some(Self::Events),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum RealmItem {
    Let(LetDecl),
    Attr(Attr),
    Section {
        kind: RealmSectionKind,
        block: BlockAttrs,
    },
    Roles(RolesBlock),
    Group(GroupDecl),
    Client(ClientDecl),
    ClientScope(ClientScopeDecl),
    Flow(FlowDecl),
    RequiredAction(RequiredActionDecl),
    UserProfile(UserProfileDecl),
    Localization(LocalizationDecl),
    Organization(NamedBlockDecl),
    Ldap(LdapDecl),
    User(NamedBlockDecl),
    AccessGate(AccessGateDecl),
    Idp(IdpDecl),
    Moved(MigrationBlock),
    Import(MigrationBlock),
    /// Verbatim HCL attributes/sub-blocks injected inside `resource "keycloak_realm"`.
    Hcl(Spanned<String>),
    /// Verbatim sibling HCL resource/block emitted in `<realm>.gen.tf`.
    HclResource(Spanned<String>),
}

#[derive(Debug, Clone)]
pub struct ClientScopeDecl {
    pub name: Spanned<String>,
    pub items: Vec<ClientItem>,
    pub doc: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RequiredActionDecl {
    pub alias: Spanned<String>,
    pub attrs: Vec<Attr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct NamedBlockDecl {
    pub name: Spanned<String>,
    pub attrs: Vec<Attr>,
    pub doc: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct UserProfileDecl {
    pub attrs: Vec<Attr>,
    pub attributes: Vec<NamedBlockDecl>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct LocalizationDecl {
    pub attrs: Vec<Attr>,
    pub locales: Vec<NamedBlockDecl>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct LdapDecl {
    pub name: Spanned<String>,
    pub attrs: Vec<Attr>,
    pub attr_mappers: Vec<LdapAttrMap>,
    pub sync_groups: Option<BlockAttrs>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct LdapAttrMap {
    pub ldap_attr: Spanned<String>,
    pub user_attr: Spanned<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AuthorizationDecl {
    pub attrs: Vec<Attr>,
    pub resources: Vec<NamedBlockDecl>,
    pub role_policies: Vec<NamedBlockDecl>,
    pub permissions: Vec<NamedBlockDecl>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct BlockAttrs {
    pub attrs: Vec<Attr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RolesBlock {
    pub roles: Vec<RoleEntry>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RoleEntry {
    pub name: Spanned<String>,
    pub description: Option<Spanned<String>>,
    pub composite: Vec<Spanned<Expr>>,
    pub composite_attr: Option<Attr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct GroupDecl {
    pub name: Spanned<String>,
    pub description: Option<Spanned<Expr>>,
    pub doc: Option<String>,
    pub roles: Vec<Spanned<Expr>>,
    pub roles_attrs: Vec<Attr>,
    pub children: Vec<GroupDecl>,
    pub hcl_blocks: Vec<Spanned<String>>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ClientDecl {
    pub id: Spanned<String>,
    pub bases: Vec<Spanned<String>>,
    pub items: Vec<ClientItem>,
    pub doc: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum ClientItem {
    Attr(Attr),
    Roles(RolesBlock),
    Map(ClientMapperDecl),
    Authorization(AuthorizationDecl),
    Hcl(Spanned<String>),
}

#[derive(Debug, Clone)]
pub enum ClientMapperSource {
    RealmRoles,
    ClientRoles,
    Groups,
    UserAttribute(Spanned<String>),
    UserProperty(Spanned<String>),
    Hardcoded(Spanned<String>),
}

#[derive(Debug, Clone)]
pub struct ClientMapperDecl {
    pub source: Spanned<ClientMapperSource>,
    pub claim: Spanned<String>,
    pub options: Vec<MapperOption>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum MapperOption {
    Flag(Spanned<String>),
    Named {
        key: Spanned<String>,
        value: Spanned<Expr>,
    },
}

#[derive(Debug, Clone)]
pub struct FlowDecl {
    pub alias: Spanned<String>,
    pub from_template: Option<FlowTemplateCall>,
    pub steps: Vec<FlowStep>,
    pub doc: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FlowTemplateCall {
    pub template: Spanned<String>,
    pub args: Vec<CallArg>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    Required,
    Alternative,
    Conditional,
    Disabled,
}

impl Requirement {
    pub fn as_keycloak_str(self) -> &'static str {
        match self {
            Requirement::Required => "REQUIRED",
            Requirement::Alternative => "ALTERNATIVE",
            Requirement::Conditional => "CONDITIONAL",
            Requirement::Disabled => "DISABLED",
        }
    }
}

#[derive(Debug, Clone)]
pub enum FlowStep {
    Subflow {
        requirement: Spanned<Requirement>,
        name: Spanned<String>,
        steps: Vec<FlowStep>,
        span: Span,
    },
    Execution {
        requirement: Spanned<Requirement>,
        authenticator: Path,
        args: Vec<CallArg>,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct CallArg {
    pub name: Option<Spanned<String>>,
    pub value: Spanned<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct AccessGateDecl {
    pub attrs: Vec<Attr>,
    pub entries: Vec<GateEntry>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct GateEntry {
    pub client: Path,
    pub app_key: Spanned<String>,
    pub label: Option<Spanned<String>>,
    pub options: Vec<Attr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum IdpOrigin {
    /// `idp from realm.<src> [as "<alias>"]`
    Realm(Path),
    /// `idp from extern.idp.<name> [as "<alias>"]`
    ExternIdp(Spanned<String>),
}

#[derive(Debug, Clone)]
pub struct IdpDecl {
    pub alias: Spanned<String>,
    pub origin: IdpOrigin,
    pub items: Vec<IdpItem>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum IdpItem {
    Attr(Attr),
    MapClaim(IdpClaimMapperDecl),
    Hcl(Spanned<String>),
}

#[derive(Debug, Clone)]
pub struct IdpClaimMapperDecl {
    /// `None` for intra-instance group mapping shorthand `map realm.<src>.group.<g> -> group.<dst>`.
    pub claim: Option<Spanned<String>>,
    pub expected: Spanned<Expr>,
    pub target_group: Path,
    pub options: Vec<MapperOption>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Set,    // =
    Append, // +=
    Remove, // -=
}

#[derive(Debug, Clone)]
pub struct Attr {
    pub path: Path,
    pub op: AssignOp,
    pub op_span: Span,
    pub value: Spanned<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    pub segments: Vec<Spanned<String>>,
    pub span: Span,
}

impl Path {
    pub fn as_dotted(&self) -> String {
        self.segments
            .iter()
            .map(|s| s.value.as_str())
            .collect::<Vec<_>>()
            .join(".")
    }

    pub fn first(&self) -> Option<&str> {
        self.segments.first().map(|s| s.value.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Eq,
    Neq,
    And,
    Or,
}

#[derive(Debug, Clone)]
pub enum Expr {
    String(String),
    Int(i64),
    Bool(bool),
    Duration {
        raw: String,
        seconds: u64,
    },
    None,
    SelfRef,
    Path(Path),
    Call {
        callee: Path,
        args: Vec<Spanned<Expr>>,
    },
    Index {
        target: Box<Spanned<Expr>>,
        index: Box<Spanned<Expr>>,
    },
    List(Vec<Spanned<Expr>>),
    Map(Vec<(Spanned<String>, Spanned<Expr>)>),
    Unary {
        op: UnaryOp,
        expr: Box<Spanned<Expr>>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<Spanned<Expr>>,
        rhs: Box<Spanned<Expr>>,
    },
    /// Placeholder produced by error recovery when an expression is missing or incomplete.
    Missing,
}

impl fmt::Display for AssignOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Set => "=",
            Self::Append => "+=",
            Self::Remove => "-=",
        })
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, seg) in self.segments.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            f.write_str(&seg.value)?;
        }
        Ok(())
    }
}

impl fmt::Display for UnaryOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Not => "!",
        })
    }
}

impl fmt::Display for BinaryOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Eq => "==",
            Self::Neq => "!=",
            Self::And => "&&",
            Self::Or => "||",
        })
    }
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(s) => write!(f, "{s:?}"),
            Self::Int(i) => write!(f, "{i}"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Duration { raw, .. } => f.write_str(raw),
            Self::None => f.write_str("none"),
            Self::SelfRef => f.write_str("self"),
            Self::Missing => f.write_str("<missing>"),
            Self::Path(p) => write!(f, "{p}"),
            Self::List(items) => {
                f.write_str("[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{}", item.value)?;
                }
                f.write_str("]")
            }
            Self::Map(entries) => {
                f.write_str("{ ")?;
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{} = {}", k.value, v.value)?;
                }
                f.write_str(" }")
            }
            Self::Call { callee, args } => {
                write!(f, "{callee}(")?;
                for (i, arg) in args.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{}", arg.value)?;
                }
                f.write_str(")")
            }
            Self::Index { target, index } => write!(f, "{}[{}]", target.value, index.value),
            Self::Unary { op, expr } => write!(f, "{op}{}", expr.value),
            Self::Binary { op, lhs, rhs } => write!(f, "{} {op} {}", lhs.value, rhs.value),
        }
    }
}
