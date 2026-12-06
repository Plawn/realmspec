//! Typed attribute key enums with single-source-of-truth metadata (`AttrSpec`)
//! shared by HIR lowering, LSP completions/hover, and "did you mean?" typo suggestions.

mod defs;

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
    Audience,
    BoolExpr,
    RawExpr,
    Enum(&'static [(&'static str, &'static str)]),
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

/// Canonical block keywords that carry typed [`AttrSpec`] tables.
pub const DOCUMENTED_BLOCKS: &[&str] = &[
    "provider",
    "moved",
    "import",
    "realm",
    "tokens",
    "themes",
    "flow_bindings",
    "required_action",
    "smtp",
    "password_policy",
    "otp_policy",
    "brute_force",
    "webauthn",
    "events",
    "user_profile",
    "attribute",
    "localization",
    "organization",
    "ldap",
    "sync_groups",
    "user",
    "group",
    "client",
    "saml_client",
    "client_scope",
    "authorization",
    "resource",
    "role_policy",
    "permission",
    "idp",
    "saml_idp",
    "access_gate",
    "gate",
];

/// Look up the static attribute specs for a block keyword (used by LSP completion & hover).
pub fn specs_for_block(block: &str) -> Option<&'static [AttrSpec]> {
    match block {
        "provider" => Some(ProviderAttr::SPECS),
        "moved" => Some(MovedAttr::SPECS),
        "import" => Some(ImportAttr::SPECS),
        "realm" | "template_realm" | "template" => Some(RealmAttr::SPECS),
        "tokens" => Some(TokenAttr::SPECS),
        "themes" => Some(ThemeAttr::SPECS),
        "flow_bindings" => Some(FlowBindingAttr::SPECS),
        "required_action" => Some(RequiredActionAttr::SPECS),
        "smtp" => Some(SmtpAttr::SPECS),
        "password_policy" => Some(PasswordPolicyAttr::SPECS),
        "otp_policy" => Some(OtpPolicyAttr::SPECS),
        "brute_force" => Some(BruteForceAttr::SPECS),
        "webauthn" | "webauthn_passwordless" => Some(WebAuthnAttr::SPECS),
        "events" => Some(EventsAttr::SPECS),
        "user_profile" => Some(UserProfileAttr::SPECS),
        "attribute" => Some(UserProfileFieldAttr::SPECS),
        "localization" => Some(LocalizationAttr::SPECS),
        "organization" => Some(OrgAttr::SPECS),
        "ldap" => Some(LdapAttr::SPECS),
        "sync_groups" => Some(LdapGroupSyncAttr::SPECS),
        "user" => Some(UserAttr::SPECS),
        "group" => Some(GroupAttr::SPECS),
        "client" | "template_client" => Some(ClientAttr::SPECS),
        "saml_client" => Some(SamlClientAttr::SPECS),
        "client_scope" => Some(ClientScopeAttr::SPECS),
        "authorization" => Some(AuthzAttr::SPECS),
        "resource" => Some(AuthzResourceAttr::SPECS),
        "role_policy" => Some(AuthzPolicyAttr::SPECS),
        "permission" => Some(AuthzPermAttr::SPECS),
        "idp" | "extern_idp" => Some(IdpAttr::SPECS),
        "saml_idp" | "extern_saml_idp" => Some(SamlIdpAttr::SPECS),
        "access_gate" => Some(AccessGateAttr::SPECS),
        "gate" => Some(GateOptionAttr::SPECS),
        _ => None,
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

/// Look up documentation for an attribute name within a specific enclosing block.
pub fn lookup_attr_doc(block: &str, attr_name: &str) -> Option<&'static AttrSpec> {
    let specs = specs_for_block(block)?;
    specs
        .iter()
        .find(|s| s.canonical == attr_name || s.aliases.contains(&attr_name))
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
