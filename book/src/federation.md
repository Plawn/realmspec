# Federation, IdPs & Directory

## Intra-Instance Federation (`idp "<alias>" from realm.<src>`)

When one realm (`ledger`) trusts identities from another realm (`core`) on the same Keycloak instance, a single `idp ... from realm.core` block coordinates **both realms** automatically:

1. Creates the confidential broker client (`ledger-broker`) inside `core`.
2. Wires its generated `client_secret` and all 6 OIDC endpoint URLs (`authorization`, `token`, `userinfo`, `logout`, `jwks`, `issuer`) into `ledger`'s IdP.
3. Adds a `groups` protocol mapper on the broker client whenever source groups are mapped (`map realm.<src>.group.<g> -> group.<dst>`).
4. **Admin role mapping guard (`I204`)**: if any target group holds a `builtin.realm-management.*` role, RealmSpec automatically enables `allowAdminRoleMapping = "true"` and emits info diagnostic `I204` (or warns `W204` if you explicitly set `allow_admin_role_mapping = false`).

```realmspec
realm "core" {
  group "ledger-admin" {}
  group "ledger-user" {}

  client "ledger-broker" : broker {}
}

realm "ledger" {
  roles {
    admin "Ledger admin"
    user  "Ledger user"
  }

  group "ledger-admins" {
    roles = [role.admin, builtin.realm-management.realm-admin]
  }

  group "ledger-users" {
    roles = [role.user]
  }

  idp "core" from realm.core {
    display_name             = "Acme SSO"
    broker_client            = realm.core.client.ledger-broker
    sync                     = import
    trust_email              = true
    allow_from_source_groups = [realm.core.group.ledger-admin, realm.core.group.ledger-user]

    map realm.core.group.ledger-admin -> group.ledger-admins (sync = force)
    map realm.core.group.ledger-user  -> group.ledger-users  (sync = force)
  }
}
```

## External IdP Contracts (`extern idp`), Social IdPs & SAML IdPs

- **External IdP contract (`extern idp <name> : <kind> { ... }`)**: declare an external Keycloak realm, OIDC, social, or SAML provider once — including its `issuer`, custom `scope`s, `claim`s (with typed enum values), and `group`s — and consume it across realms with `idp "<alias>" from <name>`.
- **Inline External OIDC (`: oidc` or `: keycloak_oidc`)**: setting `issuer` auto-derives all 5 OIDC endpoints. Use `when = var.partner_secret != ""` to emit a Terraform `count` guard.
- **Social IdPs**: `: github`, `: google`, `: gitlab`, `: microsoft`.
- **SAML 2.0 IdP**: `: saml` with `entity_id`, `sso_url`, optional `slo_url` and `signing_certificate`.
- **Claim & group mappers**: map to either a group (`-> group.<path>`) or a role (`-> role.<name>`).

```realmspec
var partner_secret: secret
var github_secret: secret

/// Reusable external Keycloak realm contract
extern idp partner : keycloak_oidc {
  display_name = "Partner SSO"
  issuer       = "https://identity.partner.example/realms/internal"

  scope read_org = "read:org"
  claim corp_roles = "https://corp.example/claims/roles" {
    admin
    ops = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
  }
  group "platform-admins"
}

/// Standalone provider scope (`user:email`) declared as a typed symbol
extern scope gh_user_email = "user:email"

realm "collab" {
  roles {
    contributor "Contributor"
  }

  group "collab-admins" {
    roles = [role.contributor]
  }

  idp "partner" from partner {
    client_id      = "collab-broker"
    secret         = var.partner_secret
    default_scopes = [openid, profile, email, read_org]
    sync           = import

    map claim corp_roles == corp_roles.ops -> role.contributor  (sync = force)
    map partner.group.platform-admins      -> group.collab-admins (sync = force)
  }

  idp "github" : github {
    display_name   = "GitHub"
    client_id      = "Iv1.123456"
    secret         = var.github_secret
    default_scopes = [gh_user_email]
    sync           = import
  }

  idp "corp-saml" : saml {
    display_name = "Corporate SAML"
    entity_id    = "https://idp.corp.example/saml"
    sso_url      = "https://idp.corp.example/sso"
  }
}
```

## Organizations (Keycloak 26+) & LDAP Federation

```realmspec
var ldap_pass: secret

realm "enterprise" {
  organization "partner-a" {
    alias   = "partner-a"
    domains = ["partner-a.example"]
  }

  ldap "corp-ad" {
    connection_url  = "ldaps://ldap.corp.example:636"
    users_dn        = "ou=users,dc=corp,dc=example"
    bind_dn         = "cn=svc,dc=corp,dc=example"
    bind_credential = var.ldap_pass
    vendor          = "ad"
    edit_mode       = "READ_ONLY"

    map_attr "department" -> "department"

    sync_groups {
      groups_dn = "ou=groups,dc=corp,dc=example"
      mode      = "READ_ONLY"
    }
  }
}
```
