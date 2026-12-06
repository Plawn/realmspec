//! Typed attribute key enums with single-source-of-truth metadata (`AttrSpec`, `AttrType`,
//! `BlockKind`, `ClientArchetype`) shared by HIR lowering, LSP completions/hover/semantic tokens,
//! CLI `realmspec schema`, and "did you mean?" typo suggestions.

mod defs;

use std::fmt;

use realmspec_syntax::ast::{Path, RealmSectionKind};

pub use defs::*;

/// Typed value category for a DSL attribute, shared by HIR lowering, LSP completion, and schema tooling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrType {
    String,
    Url,
    Email,
    Bool,
    Int,
    Duration(&'static [(&'static str, &'static str)]),
    Secret,
    SecretMap,
    StringList,
    StringMap,
    ScopeList,
    RoleList,
    GroupList,
    FlowRef,
    FlowTemplate,
    BrokerClient,
    Audience { allow_self: bool },
    BoolExpr,
    RawExpr,
    Enum(&'static [(&'static str, &'static str)]),
}

impl fmt::Display for AttrType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Enum(vals) => {
                f.write_str("enum(")?;
                for (i, (v, _)) in vals.iter().take(4).enumerate() {
                    if i > 0 {
                        f.write_str(" | ")?;
                    }
                    f.write_str(v)?;
                }
                if vals.len() > 4 {
                    f.write_str(" | ...")?;
                }
                f.write_str(")")
            }
            Self::Bool => f.write_str("bool"),
            Self::Duration(_) => f.write_str("duration"),
            Self::Secret => f.write_str("var(secret)"),
            Self::SecretMap => f.write_str("var(map(secret))"),
            Self::ScopeList => f.write_str("list(scope)"),
            Self::RoleList => f.write_str("list(role)"),
            Self::GroupList => f.write_str("list(group)"),
            Self::StringList => f.write_str("list(string)"),
            Self::StringMap => f.write_str("map(string)"),
            Self::BrokerClient => f.write_str("realm.<src>.client.<id>"),
            Self::Audience { allow_self: true } => f.write_str("self | client.<id> | string"),
            Self::Audience { allow_self: false } => f.write_str("client.<id> | string"),
            Self::FlowRef => f.write_str("flow.<alias>"),
            Self::FlowTemplate => f.write_str("template flow"),
            Self::Int => f.write_str("int"),
            Self::BoolExpr => f.write_str("expr(bool)"),
            Self::String | Self::Url | Self::Email | Self::RawExpr => f.write_str("string"),
        }
    }
}

/// Sum type over every strongly-typed block attribute enum (`define_attrs!`).
///
/// Carried on [`AttrSpec::id`] so LSP completion, hover, and schema tooling can match
/// exhaustively on typed enum variants instead of `&str` attribute names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttrId {
    Provider(ProviderAttr),
    Moved(MovedAttr),
    Import(ImportAttr),
    Realm(RealmAttr),
    Token(TokenAttr),
    Theme(ThemeAttr),
    FlowBinding(FlowBindingAttr),
    RequiredAction(RequiredActionAttr),
    Smtp(SmtpAttr),
    PasswordPolicy(PasswordPolicyAttr),
    OtpPolicy(OtpPolicyAttr),
    BruteForce(BruteForceAttr),
    WebAuthn(WebAuthnAttr),
    Events(EventsAttr),
    UserProfile(UserProfileAttr),
    UserProfileField(UserProfileFieldAttr),
    Localization(LocalizationAttr),
    Org(OrgAttr),
    Ldap(LdapAttr),
    LdapGroupSync(LdapGroupSyncAttr),
    User(UserAttr),
    Group(GroupAttr),
    Client(ClientAttr),
    SamlClient(SamlClientAttr),
    ClientScope(ClientScopeAttr),
    Authz(AuthzAttr),
    AuthzResource(AuthzResourceAttr),
    AuthzPolicy(AuthzPolicyAttr),
    AuthzPerm(AuthzPermAttr),
    Idp(IdpAttr),
    SamlIdp(SamlIdpAttr),
    AccessGate(AccessGateAttr),
    GateOption(GateOptionAttr),
}

/// Metadata for a single DSL attribute (typed id, canonical name, optional aliases, type, documentation).
#[derive(Debug, Clone, Copy)]
pub struct AttrSpec {
    pub id: AttrId,
    pub canonical: &'static str,
    pub aliases: &'static [&'static str],
    pub ty: AttrType,
    pub doc: &'static str,
}

#[doc(hidden)]
#[macro_export]
macro_rules! __attr_ty_or_default {
    ($ty:expr) => {
        $ty
    };
    () => {
        $crate::attrs::AttrType::String
    };
}

/// Declare a strongly-typed attribute key enum with zero-allocation `from_path`,
/// alias handling, and a static `SPECS` table consumed by HIR and LSP.
#[macro_export]
macro_rules! define_attrs {
    (
        $(#[$enum_meta:meta])*
        pub enum $enum_name:ident as $id_variant:ident {
            $(
                $variant:ident ( $canonical:literal $( | $alias:literal )* ) $( : $ty:expr )? => $doc:literal
            ),* $(,)?
        }
    ) => {
        $(#[$enum_meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum $enum_name {
            $( $variant, )*
        }

        impl From<$enum_name> for $crate::attrs::AttrId {
            fn from(v: $enum_name) -> Self {
                Self::$id_variant(v)
            }
        }

        impl $enum_name {
            pub const SPECS: &'static [$crate::attrs::AttrSpec] = &[
                $(
                    $crate::attrs::AttrSpec {
                        id: $crate::attrs::AttrId::$id_variant(Self::$variant),
                        canonical: $canonical,
                        aliases: &[ $( $alias ),* ],
                        ty: $crate::__attr_ty_or_default!( $( $ty )? ),
                        doc: $doc,
                    },
                )*
            ];

            pub fn parse(key: &str) -> Option<Self> {
                match key {
                    $(
                        $canonical $( | $alias )* => Some(Self::$variant),
                    )*
                    _ => None,
                }
            }

            /// Zero-allocation lookup for single-segment attribute paths; also supports
            /// 2-segment paths such as `scopes.default`.
            pub fn from_path(path: &realmspec_syntax::ast::Path) -> Option<Self> {
                match path.segments.as_slice() {
                    [only] => Self::parse(&only.value),
                    [a, b] => {
                        let mut buf = ::std::string::String::with_capacity(
                            a.value.len() + 1 + b.value.len(),
                        );
                        buf.push_str(&a.value);
                        buf.push('.');
                        buf.push_str(&b.value);
                        Self::parse(&buf)
                    }
                    _ => Self::parse(&path.as_dotted()),
                }
            }
        }
    };
}

/// Built-in client archetype (`client "id" : <archetype>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClientArchetype {
    Web,
    Spa,
    Service,
    Broker,
    Saml,
}

impl ClientArchetype {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "web" => Some(Self::Web),
            "spa" => Some(Self::Spa),
            "service" => Some(Self::Service),
            "broker" => Some(Self::Broker),
            "saml" => Some(Self::Saml),
            _ => None,
        }
    }
}

macro_rules! __block_specs {
    (attrs($ty:ty)) => {
        Some(<$ty>::SPECS)
    };
    (shared($ty:ty)) => {
        Some(<$ty>::SPECS)
    };
    (none) => {
        None
    };
}

macro_rules! __block_singleton {
    (singleton) => {
        true
    };
    () => {
        false
    };
}

macro_rules! __collect_documented {
    (@acc [ $($out:ident),* ]) => {
        /// Canonical blocks that carry typed [`AttrSpec`] tables and are documented in `realmspec schema`.
        pub const DOCUMENTED: &'static [Self] = &[ $( Self::$out, )* ];
    };
    (@acc [ $($out:ident),* ] $v:ident => attrs($ty:ty); $($rest:tt)*) => {
        __collect_documented!(@acc [ $($out,)* $v ] $($rest)*);
    };
    (@acc [ $($out:ident),* ] $v:ident => shared($ty:ty); $($rest:tt)*) => {
        __collect_documented!(@acc [ $($out),* ] $($rest)*);
    };
    (@acc [ $($out:ident),* ] $v:ident => none; $($rest:tt)*) => {
        __collect_documented!(@acc [ $($out),* ] $($rest)*);
    };
}

/// Declare [`BlockKind`] once as a single source of truth for its canonical name,
/// parser aliases, attribute specs, singleton flag, and `DOCUMENTED` list.
macro_rules! define_blocks {
    (
        $(
            $variant:ident ( $canonical:literal $( | $alias:literal )* )
                => $spec_kind:ident $( ( $attr_ty:ty ) )? $( , $singleton:ident )? ;
        )*
    ) => {
        /// Strongly-typed DSL block kind, shared by HIR schemas, LSP context/completion/hover/semantic
        /// tokens, and CLI `realmspec schema`.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum BlockKind {
            $( $variant, )*
        }

        impl BlockKind {
            __collect_documented!(@acc [] $( $variant => $spec_kind $( ( $attr_ty ) )? ; )*);

            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $canonical, )*
                }
            }

            /// Parse a DSL block keyword or canonical block name (used by CLI `--block` and LSP header classification).
            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $( $canonical $( | $alias )* => Some(Self::$variant), )*
                    _ => None,
                }
            }

            /// True if `kw` can open a block header in `.realm` source (including compound `extern`/`template`).
            pub fn is_header_keyword(kw: &str) -> bool {
                kw == "extern" || Self::parse(kw).is_some()
            }

            /// Typed attribute specs for this block, if it accepts declarative `key = value` attributes.
            pub const fn specs(self) -> Option<&'static [AttrSpec]> {
                match self {
                    $( Self::$variant => __block_specs!($spec_kind $( ( $attr_ty ) )? ), )*
                }
            }

            /// Look up documentation & type metadata for an attribute inside this block.
            pub fn lookup_attr(self, attr_name: &str) -> Option<&'static AttrSpec> {
                self.specs()?
                    .iter()
                    .find(|s| s.canonical == attr_name || s.aliases.contains(&attr_name))
            }

            /// True if this block can only meaningfully appear once inside its parent block.
            pub const fn is_singleton(self) -> bool {
                match self {
                    $( Self::$variant => __block_singleton!($( $singleton )?), )*
                }
            }
        }
    };
}

define_blocks! {
    Provider("provider")                         => attrs(ProviderAttr), singleton;
    Moved("moved")                               => attrs(MovedAttr);
    Import("import")                             => attrs(ImportAttr);
    ExternIdp("extern_idp")                      => shared(IdpAttr);
    ExternSamlIdp("extern_saml_idp")             => shared(SamlIdpAttr);
    ExternClaim("extern_claim")                  => none;
    TemplateRealm("template_realm" | "template") => shared(RealmAttr);
    TemplateClient("template_client")            => shared(ClientAttr);
    Realm("realm")                               => attrs(RealmAttr);
    Tokens("tokens")                             => attrs(TokenAttr), singleton;
    Themes("themes")                             => attrs(ThemeAttr), singleton;
    Roles("roles")                               => none, singleton;
    RoleBody("role_body")                        => none;
    Group("group")                               => attrs(GroupAttr);
    Client("client")                             => attrs(ClientAttr);
    SamlClient("saml_client")                    => attrs(SamlClientAttr);
    ClientScope("client_scope")                  => attrs(ClientScopeAttr);
    Flow("flow")                                 => none;
    Subflow("subflow")                           => none;
    FlowBindings("flow_bindings")                => attrs(FlowBindingAttr), singleton;
    RequiredAction("required_action")            => attrs(RequiredActionAttr);
    AccessGate("access_gate")                    => attrs(AccessGateAttr), singleton;
    Gate("gate")                                 => attrs(GateOptionAttr);
    Idp("idp")                                   => attrs(IdpAttr);
    SamlIdp("saml_idp")                          => attrs(SamlIdpAttr);
    Smtp("smtp")                                 => attrs(SmtpAttr), singleton;
    PasswordPolicy("password_policy")            => attrs(PasswordPolicyAttr), singleton;
    OtpPolicy("otp_policy")                      => attrs(OtpPolicyAttr), singleton;
    BruteForce("brute_force")                    => attrs(BruteForceAttr), singleton;
    WebAuthn("webauthn")                         => attrs(WebAuthnAttr), singleton;
    WebAuthnPasswordless("webauthn_passwordless") => shared(WebAuthnAttr), singleton;
    Events("events")                             => attrs(EventsAttr), singleton;
    UserProfile("user_profile")                  => attrs(UserProfileAttr), singleton;
    UserProfileAttribute("attribute")            => attrs(UserProfileFieldAttr);
    Localization("localization")                 => attrs(LocalizationAttr), singleton;
    Locale("locale")                             => none;
    Organization("organization")                 => attrs(OrgAttr);
    Ldap("ldap")                                 => attrs(LdapAttr);
    SyncGroups("sync_groups")                    => attrs(LdapGroupSyncAttr), singleton;
    User("user")                                 => attrs(UserAttr);
    Authorization("authorization")               => attrs(AuthzAttr), singleton;
    Resource("resource")                         => attrs(AuthzResourceAttr);
    RolePolicy("role_policy")                    => attrs(AuthzPolicyAttr);
    Permission("permission")                     => attrs(AuthzPermAttr);
    Hcl("hcl")                                   => none;
    HclResource("hcl_resource")                  => none;
}

impl fmt::Display for BlockKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<RealmSectionKind> for BlockKind {
    fn from(kind: RealmSectionKind) -> Self {
        match kind {
            RealmSectionKind::Tokens => Self::Tokens,
            RealmSectionKind::Themes => Self::Themes,
            RealmSectionKind::FlowBindings => Self::FlowBindings,
            RealmSectionKind::Smtp => Self::Smtp,
            RealmSectionKind::PasswordPolicy => Self::PasswordPolicy,
            RealmSectionKind::OtpPolicy => Self::OtpPolicy,
            RealmSectionKind::BruteForce => Self::BruteForce,
            RealmSectionKind::WebAuthn => Self::WebAuthn,
            RealmSectionKind::WebAuthnPasswordless => Self::WebAuthnPasswordless,
            RealmSectionKind::Events => Self::Events,
        }
    }
}

/// Find the closest matching attribute name (Levenshtein distance <= 3) for `W101` help messages.
pub fn suggest_closest(unknown: &str, specs: &[AttrSpec]) -> Option<&'static str> {
    let mut best: Option<(usize, &'static str)> = None;
    for spec in specs {
        for &candidate in std::iter::once(&spec.canonical).chain(spec.aliases.iter()) {
            let d = strsim::levenshtein(unknown, candidate);
            if d <= 3 && best.is_none_or(|(bd, _)| d < bd) {
                best = Some((d, spec.canonical));
            }
        }
    }
    best.map(|(_, name)| name)
}

/// Find the closest matching identifier (Levenshtein distance <= 3) from a set of candidate names.
pub fn suggest_closest_str<'a>(
    unknown: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let mut best: Option<(usize, &'a str)> = None;
    for candidate in candidates {
        let d = strsim::levenshtein(unknown, candidate);
        if d <= 3 && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, candidate));
        }
    }
    best.map(|(_, name)| name)
}

/// Borrow single-segment path as `&str` without allocating, or format multi-segment path.
pub fn path_display(path: &Path) -> std::borrow::Cow<'_, str> {
    match path.segments.as_slice() {
        [only] => std::borrow::Cow::Borrowed(only.value.as_str()),
        _ => std::borrow::Cow::Owned(path.as_dotted()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use realmspec_source::SourceDb;
    use realmspec_syntax::parse_file;

    #[test]
    fn suggest_closest_matches_canonical_names() {
        assert_eq!(
            suggest_closest("strttls", SmtpAttr::SPECS),
            Some("starttls")
        );
        assert_eq!(
            suggest_closest("from_nam", SmtpAttr::SPECS),
            Some("from_name")
        );
        assert_eq!(suggest_closest("syn", IdpAttr::SPECS), Some("sync"));
        assert_eq!(
            suggest_closest("totally_unrelated_xyz", SmtpAttr::SPECS),
            None
        );
    }

    #[test]
    fn unknown_attr_emits_w101_with_typo_suggestion() {
        let mut db = SourceDb::new();
        let src = r#"extern idp corp : oidc {
  issuer = "https://idp.example.com"
}

realm "demo" {
  smtp {
    host = "smtp.example.com"
    from = "noreply@example.com"
    strttls = true
  }
  idp from extern.idp.corp {
    client_id = "demo"
    secret = "s3cr3t"
    syn = force
  }
}
"#;
        let fid = db.add_file("test.realm", src);
        let parsed = parse_file(&db, fid).expect("file exists");
        assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        let lowered = crate::lower(&[parsed.ast]);
        let diags = lowered.diagnostics;

        let w101: Vec<_> = diags.items().iter().filter(|d| d.code == "W101").collect();
        assert_eq!(w101.len(), 2, "expected 2 W101 warnings: {diags:?}");
        assert!(
            w101.iter()
                .any(|d| d.help.as_deref() == Some("did you mean `starttls`?")),
            "{w101:?}"
        );
        assert!(
            w101.iter()
                .any(|d| d.help.as_deref() == Some("did you mean `sync`?")),
            "{w101:?}"
        );
    }
}
