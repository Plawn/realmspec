# Federation, IdPs & Directory

## Intra-Instance Federation (`idp "<alias>" from realm.<src>`)

When one realm (`ledger`) trusts identities from another realm (`core`) on the same Keycloak instance, a single `idp ... from realm.core` block coordinates **both realms** automatically:

1. Creates the confidential broker client (`ledger-broker`) inside `core`.
2. Wires its generated `client_secret` and all 6 OIDC endpoint URLs (`authorization`, `token`, `userinfo`, `logout`, `jwks`, `issuer`) into `ledger`'s IdP.
3. Adds a `groups` protocol mapper on the broker client whenever `map claim "groups"` is used.
4. **Admin role mapping guard (`I204`)**: if any target group holds a `builtin.realm-management.*` role, RealmSpec automatically enables `allowAdminRoleMapping = "true"` and emits info diagnostic `I204` (or warns `W204` if you explicitly set `allow_admin_role_mapping = false`).

```realmspec
realm "core" {
  group "ledger-admin" {}
  group "ledger-user" {}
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
    broker_client            = "ledger-broker"
    sync                     = import
    trust_email              = true
    allow_from_source_groups = [realm.core.group.ledger-admin, realm.core.group.ledger-user]

    map claim "groups" == realm.core.group.ledger-admin -> group.ledger-admins (sync = force)
    map claim "groups" == realm.core.group.ledger-user  -> group.ledger-users  (sync = force)
  }
}
```

## External OIDC, Social IdPs & SAML IdPs

- **External OIDC (`: oidc` or `: keycloak_oidc`)**: setting `issuer` auto-derives all 5 OIDC endpoints. Use `when = var.partner_secret != ""` to emit a Terraform `count` guard.
- **Social IdPs**: `: github`, `: google`, `: gitlab`, `: microsoft`.
- **SAML 2.0 IdP**: `: saml` with `entity_id`, `sso_url`, optional `slo_url` and `signing_certificate`.
- **Claim mappers**: map to either a group (`-> group.<path>`) or a role (`-> role.<name>`).

```realmspec
var "github_secret" {
  type      = string
  sensitive = true
}

realm "collab" {
  roles {
    contributor "GitHub contributor"
  }

  idp "github" : github {
    display_name = "GitHub"
    client_id    = "Iv1.123456"
    secret       = var.github_secret
    sync         = import

    map claim "org" == "acme" -> role.contributor (sync = force)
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
var "ldap_pass" {
  type      = string
  sensitive = true
}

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
