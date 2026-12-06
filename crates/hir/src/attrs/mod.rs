//! Typed attribute key enums with single-source-of-truth metadata (`AttrSpec`, `AttrType`,
//! `BlockKind`, `ClientArchetype`) shared by HIR lowering, LSP completions/hover/semantic tokens,
//! CLI `realmspec schema`, and "did you mean?" typo suggestions.

mod defs;

use std::fmt;

use realmspec_syntax::ast::Path;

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

/// Metadata for a single DSL attribute (canonical name, optional aliases, type, documentation).
#[derive(Debug, Clone, Copy)]
pub struct AttrSpec {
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
        pub enum $enum_name:ident {
            $(
                $variant:ident ( $canonical:literal $( | $alias:literal )* ) $( : $ty:expr )? => $doc:literal
            ),* $(,)?
        }
    ) => {
        $(#[$enum_meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $enum_name {
            $( $variant, )*
        }

        impl $enum_name {
            pub const SPECS: &'static [$crate::attrs::AttrSpec] = &[
                $(
                    $crate::attrs::AttrSpec {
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

/// Strongly-typed DSL block kind, shared by HIR schemas, LSP context/completion/hover/semantic
/// tokens, and CLI `realmspec schema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BlockKind {
    Provider,
    Moved,
    Import,
    ExternIdp,
    ExternSamlIdp,
    ExternClaim,
    TemplateRealm,
    TemplateClient,
    Realm,
    Tokens,
    Themes,
    Roles,
    RoleBody,
    Group,
    Client,
    SamlClient,
    ClientScope,
    Flow,
    Subflow,
    FlowBindings,
    RequiredAction,
    AccessGate,
    Gate,
    Idp,
    SamlIdp,
    Smtp,
    PasswordPolicy,
    OtpPolicy,
    BruteForce,
    WebAuthn,
    WebAuthnPasswordless,
    Events,
    UserProfile,
    UserProfileAttribute,
    Localization,
    Locale,
    Organization,
    Ldap,
    SyncGroups,
    User,
    Authorization,
    Resource,
    RolePolicy,
    Permission,
    Hcl,
    HclResource,
}

impl BlockKind {
    /// Canonical blocks that carry typed [`AttrSpec`] tables and are documented in `realmspec schema`.
    pub const DOCUMENTED: &'static [Self] = &[
        Self::Provider,
        Self::Moved,
        Self::Import,
        Self::Realm,
        Self::Tokens,
        Self::Themes,
        Self::FlowBindings,
        Self::RequiredAction,
        Self::Smtp,
        Self::PasswordPolicy,
        Self::OtpPolicy,
        Self::BruteForce,
        Self::WebAuthn,
        Self::Events,
        Self::UserProfile,
        Self::UserProfileAttribute,
        Self::Localization,
        Self::Organization,
        Self::Ldap,
        Self::SyncGroups,
        Self::User,
        Self::Group,
        Self::Client,
        Self::SamlClient,
        Self::ClientScope,
        Self::Authorization,
        Self::Resource,
        Self::RolePolicy,
        Self::Permission,
        Self::Idp,
        Self::SamlIdp,
        Self::AccessGate,
        Self::Gate,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Moved => "moved",
            Self::Import => "import",
            Self::ExternIdp => "extern_idp",
            Self::ExternSamlIdp => "extern_saml_idp",
            Self::ExternClaim => "extern_claim",
            Self::TemplateRealm => "template_realm",
            Self::TemplateClient => "template_client",
            Self::Realm => "realm",
            Self::Tokens => "tokens",
            Self::Themes => "themes",
            Self::Roles => "roles",
            Self::RoleBody => "role_body",
            Self::Group => "group",
            Self::Client => "client",
            Self::SamlClient => "saml_client",
            Self::ClientScope => "client_scope",
            Self::Flow => "flow",
            Self::Subflow => "subflow",
            Self::FlowBindings => "flow_bindings",
            Self::RequiredAction => "required_action",
            Self::AccessGate => "access_gate",
            Self::Gate => "gate",
            Self::Idp => "idp",
            Self::SamlIdp => "saml_idp",
            Self::Smtp => "smtp",
            Self::PasswordPolicy => "password_policy",
            Self::OtpPolicy => "otp_policy",
            Self::BruteForce => "brute_force",
            Self::WebAuthn => "webauthn",
            Self::WebAuthnPasswordless => "webauthn_passwordless",
            Self::Events => "events",
            Self::UserProfile => "user_profile",
            Self::UserProfileAttribute => "attribute",
            Self::Localization => "localization",
            Self::Locale => "locale",
            Self::Organization => "organization",
            Self::Ldap => "ldap",
            Self::SyncGroups => "sync_groups",
            Self::User => "user",
            Self::Authorization => "authorization",
            Self::Resource => "resource",
            Self::RolePolicy => "role_policy",
            Self::Permission => "permission",
            Self::Hcl => "hcl",
            Self::HclResource => "hcl_resource",
        }
    }

    /// Parse a DSL block keyword or canonical block name (used by CLI `--block` and LSP header classification).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "provider" => Some(Self::Provider),
            "moved" => Some(Self::Moved),
            "import" => Some(Self::Import),
            "extern_idp" => Some(Self::ExternIdp),
            "extern_saml_idp" => Some(Self::ExternSamlIdp),
            "extern_claim" => Some(Self::ExternClaim),
            "template_realm" | "template" => Some(Self::TemplateRealm),
            "template_client" => Some(Self::TemplateClient),
            "realm" => Some(Self::Realm),
            "tokens" => Some(Self::Tokens),
            "themes" => Some(Self::Themes),
            "roles" => Some(Self::Roles),
            "role_body" => Some(Self::RoleBody),
            "group" => Some(Self::Group),
            "client" => Some(Self::Client),
            "saml_client" => Some(Self::SamlClient),
            "client_scope" => Some(Self::ClientScope),
            "flow" => Some(Self::Flow),
            "subflow" => Some(Self::Subflow),
            "flow_bindings" => Some(Self::FlowBindings),
            "required_action" => Some(Self::RequiredAction),
            "access_gate" => Some(Self::AccessGate),
            "gate" => Some(Self::Gate),
            "idp" => Some(Self::Idp),
            "saml_idp" => Some(Self::SamlIdp),
            "smtp" => Some(Self::Smtp),
            "password_policy" => Some(Self::PasswordPolicy),
            "otp_policy" => Some(Self::OtpPolicy),
            "brute_force" => Some(Self::BruteForce),
            "webauthn" => Some(Self::WebAuthn),
            "webauthn_passwordless" => Some(Self::WebAuthnPasswordless),
            "events" => Some(Self::Events),
            "user_profile" => Some(Self::UserProfile),
            "attribute" => Some(Self::UserProfileAttribute),
            "localization" => Some(Self::Localization),
            "locale" => Some(Self::Locale),
            "organization" => Some(Self::Organization),
            "ldap" => Some(Self::Ldap),
            "sync_groups" => Some(Self::SyncGroups),
            "user" => Some(Self::User),
            "authorization" => Some(Self::Authorization),
            "resource" => Some(Self::Resource),
            "role_policy" => Some(Self::RolePolicy),
            "permission" => Some(Self::Permission),
            "hcl" => Some(Self::Hcl),
            "hcl_resource" => Some(Self::HclResource),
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
            Self::Provider => Some(ProviderAttr::SPECS),
            Self::Moved => Some(MovedAttr::SPECS),
            Self::Import => Some(ImportAttr::SPECS),
            Self::Realm | Self::TemplateRealm => Some(RealmAttr::SPECS),
            Self::Tokens => Some(TokenAttr::SPECS),
            Self::Themes => Some(ThemeAttr::SPECS),
            Self::FlowBindings => Some(FlowBindingAttr::SPECS),
            Self::RequiredAction => Some(RequiredActionAttr::SPECS),
            Self::Smtp => Some(SmtpAttr::SPECS),
            Self::PasswordPolicy => Some(PasswordPolicyAttr::SPECS),
            Self::OtpPolicy => Some(OtpPolicyAttr::SPECS),
            Self::BruteForce => Some(BruteForceAttr::SPECS),
            Self::WebAuthn | Self::WebAuthnPasswordless => Some(WebAuthnAttr::SPECS),
            Self::Events => Some(EventsAttr::SPECS),
            Self::UserProfile => Some(UserProfileAttr::SPECS),
            Self::UserProfileAttribute => Some(UserProfileFieldAttr::SPECS),
            Self::Localization => Some(LocalizationAttr::SPECS),
            Self::Organization => Some(OrgAttr::SPECS),
            Self::Ldap => Some(LdapAttr::SPECS),
            Self::SyncGroups => Some(LdapGroupSyncAttr::SPECS),
            Self::User => Some(UserAttr::SPECS),
            Self::Group => Some(GroupAttr::SPECS),
            Self::Client | Self::TemplateClient => Some(ClientAttr::SPECS),
            Self::SamlClient => Some(SamlClientAttr::SPECS),
            Self::ClientScope => Some(ClientScopeAttr::SPECS),
            Self::Authorization => Some(AuthzAttr::SPECS),
            Self::Resource => Some(AuthzResourceAttr::SPECS),
            Self::RolePolicy => Some(AuthzPolicyAttr::SPECS),
            Self::Permission => Some(AuthzPermAttr::SPECS),
            Self::Idp | Self::ExternIdp => Some(IdpAttr::SPECS),
            Self::SamlIdp | Self::ExternSamlIdp => Some(SamlIdpAttr::SPECS),
            Self::AccessGate => Some(AccessGateAttr::SPECS),
            Self::Gate => Some(GateOptionAttr::SPECS),
            Self::ExternClaim
            | Self::Roles
            | Self::RoleBody
            | Self::Flow
            | Self::Subflow
            | Self::Locale
            | Self::Hcl
            | Self::HclResource => None,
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
        matches!(
            self,
            Self::Provider
                | Self::Tokens
                | Self::Themes
                | Self::Roles
                | Self::FlowBindings
                | Self::AccessGate
                | Self::Smtp
                | Self::PasswordPolicy
                | Self::OtpPolicy
                | Self::BruteForce
                | Self::WebAuthn
                | Self::WebAuthnPasswordless
                | Self::Events
                | Self::UserProfile
                | Self::Localization
                | Self::Authorization
                | Self::SyncGroups
        )
    }
}

impl fmt::Display for BlockKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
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
