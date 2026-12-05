//! Strongly-typed domain NewTypes for Keycloak identifiers.
//!
//! Prevents accidentally mixing up a realm name, client ID, role name, group
//! path, flow alias, scope name, IdP alias, or OpenTofu variable name, while
//! keeping ergonomic `BTreeMap` lookups via `Borrow<str>` and `Deref<Target = str>`.

use std::borrow::Borrow;
use std::fmt;
use std::ops::Deref;

macro_rules! define_str_newtype {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl Deref for $name {
            type Target = str;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(s: String) -> Self {
                Self(s)
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                Self(s.to_string())
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }

        impl PartialEq<String> for $name {
            fn eq(&self, other: &String) -> bool {
                self.0 == *other
            }
        }
    };
}

define_str_newtype!(
    /// Keycloak realm name (e.g. `core`, `orbit`, `ledger`).
    RealmName
);

define_str_newtype!(
    /// Keycloak OIDC or SAML client ID (e.g. `grafana`, `orbit-broker`, `realm-management`).
    ClientId
);

define_str_newtype!(
    /// Keycloak realm or client role name (e.g. `grafana-admin`, `access`, `realm-admin`).
    RoleName
);

define_str_newtype!(
    /// Canonical slash-separated Keycloak group path without leading slash (e.g. `infra/admins`).
    GroupPath
);

define_str_newtype!(
    /// Keycloak authentication flow alias (e.g. `gated-grafana`, `custom-browser`).
    FlowAlias
);

define_str_newtype!(
    /// Keycloak OIDC client scope name (e.g. `offline_access`, `forge-api`).
    ScopeName
);

define_str_newtype!(
    /// Keycloak Identity Provider alias (e.g. `core`, `partner`, `github`).
    IdpAlias
);

define_str_newtype!(
    /// OpenTofu / Terraform input variable name (e.g. `keycloak_url`, `client_secrets`).
    VarName
);

define_str_newtype!(
    /// Deterministic, sanitized OpenTofu / Terraform resource label (e.g. `core__client__grafana`).
    TfAddr
);

/// Build a deterministic, sanitized OpenTofu resource label from path parts.
/// Lowercases ASCII alphanumerics, maps all other characters to `_`, joins parts with `__`,
/// and prefixes `_` when the label would otherwise start with an ASCII digit.
pub fn tf_ident(parts: &[&str]) -> TfAddr {
    let mut raw = parts
        .iter()
        .map(|p| {
            p.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("__");
    if raw.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
        raw.insert(0, '_');
    }
    TfAddr::new(raw)
}

impl GroupPath {
    /// Leaf group name (e.g. `"admins"` for `"infra/admins"`).
    pub fn leaf(&self) -> &str {
        self.0.rsplit('/').next().unwrap_or(&self.0)
    }

    /// Parent group path, if nested (e.g. `Some("infra")` for `"infra/admins"`).
    pub fn parent(&self) -> Option<GroupPath> {
        self.0.rsplit_once('/').map(|(p, _)| GroupPath::from(p))
    }

    /// Build a child group path under this group.
    pub fn child(&self, name: &str) -> GroupPath {
        GroupPath::new(format!("{}/{name}", self.0))
    }

    /// Nesting depth (`0` for top-level groups, `1` for `"infra/admins"`, etc.).
    pub fn depth(&self) -> usize {
        self.0.matches('/').count()
    }

    /// Slash-prefixed group path required by Keycloak IdP mappers (e.g. `"/ledger-admins"`).
    pub fn with_leading_slash(&self) -> String {
        format!("/{}", self.0)
    }
}

impl ClientId {
    /// Format a client role reference as expected by Keycloak (`"<client_id>.<role>"`).
    pub fn role_expr(&self, role: &RoleName) -> String {
        format!("{}.{role}", self.0)
    }
}
