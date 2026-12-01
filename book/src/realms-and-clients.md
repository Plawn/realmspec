# Realms, Roles, Groups & Clients

## Realms, Roles & Groups

A `realm` can inherit defaults from one or more `template realm` blocks via `: template_name`.

```realmspec
template realm standard {
  enabled          = true
  registration     = false
  login_with_email = true
  remember_me      = true
  ssl              = external
  signature        = RS256
  theme            = "acme-theme"

  tokens {
    access       = 5m
    session_idle = 14d
    session_max  = 60d
  }
}

realm "core" : standard {
  display_name = "Acme Core"

  roles {
    reader "Read-only access"
    writer "Write access"
    admin  "Full administrator" {
      composite = [role.reader, role.writer]
    }
  }

  default_roles  = [role.reader]
  default_groups = [group.members]

  group "members" {
    roles = [role.reader]
  }

  group "infra" {
    group "admins" {
      roles = [role.admin, builtin.realm-management.realm-admin]
    }
  }
}
```

- **Composite roles**: attach `{ composite = [role.a, role.b] }` to any role declaration.
- **Built-in roles**: referencing `builtin.<client>.<role>` automatically generates the required `data "keycloak_openid_client"` and `data "keycloak_role"` lookups.

## Client Archetypes

Every OIDC/SAML client starts from an archetype (plus optional `template client` bases):

| Archetype | Access Type | Standard Flow | Service Account | PKCE | Notes |
|---|---|---|---|---|---|
| `: web` | Confidential | `true` | `false` | `S256` | Server-side app with `secret` |
| `: spa` | Public | `true` | `false` | `S256` | Browser / CLI / MCP client (`W202` if `secret` is set) |
| `: service` | Confidential | `false` | `true` | `none` | M2M `client_credentials` client |
| `: broker` | Confidential | `true` | `false` | `S256` | Cross-realm broker client |
| `: saml` | SAML 2.0 | — | — | — | Emits `keycloak_saml_client` |

### Automatic `web_origins`

If you omit `origins`, RealmSpec automatically extracts unique `scheme://host[:port]` entries from `redirect` (ignoring non-HTTP schemes like `urn:*`). Override or append anytime with `origins = [...]` or `origins += [...]`.

## Client Scopes, Protocol Mappers & UMA Authorization

```realmspec
var api_secret: secret

realm "apps" {
  roles {
    api-admin "API admin"
  }

  # Unmanaged pre-existing Keycloak scope (not created by OpenTofu, still type-checked)
  extern scope legacy_billing

  client_scope "tenant" {
    description            = "Shared tenant claims"
    include_in_token_scope = true

    map user_attribute "tenant_id" -> claim tenant_id (id, access, userinfo)
    map hardcoded "prod"           -> claim env       (access)
  }

  client "api" : service {
    name                  = "Backend API"
    secret                = var.api_secret
    service_account_roles = [role.api-admin]
    full_scope_allowed    = false
    scope_mappings        = [role.api-admin]

    authorization {
      policy_enforcement_mode = "ENFORCING"
      scopes                  = ["read", "write"]

      resource "projects" {
        uris   = ["/api/projects/*"]
        scopes = ["read", "write"]
      }

      role_policy "admins" {
        roles = [role.api-admin]
      }

      permission "projects-write" {
        resources = ["projects"]
        scopes    = ["write"]
        policies  = ["admins"]
      }
    }
  }

  client "web-portal" : spa {
    name            = "Web Portal"
    redirect        = ["https://portal.acme.example/*"]
    default_scopes  = [profile, email, roles, tenant, legacy_billing]
    optional_scopes = [offline_access]
    audience        = client.api

    map realm_roles           -> claim roles  (id, access, userinfo)
    map groups                -> claim groups (full_path = false, id, access)
    map user_property "email" -> claim mail   (id)
  }

  client "legacy-sp" : saml {
    name           = "Legacy SAML SP"
    root_url       = "https://legacy.acme.example"
    acs_url        = "https://legacy.acme.example/saml/acs"
    sign_documents = true
    name_id_format = "email"
  }
}
```
