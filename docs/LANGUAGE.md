# RealmSpec Language Reference (LLM & Author Guide)

> **Purpose**: Self-contained, ground-truth reference for writing valid `.realm` files in **RealmSpec** — a Keycloak-native DSL compiled to deterministic OpenTofu / Terraform HCL (`keycloak/keycloak ~> 5.10`, one `<realm>.gen.tf` file per realm).

---

## 1. Recommended Workflow for Agents & Humans

Always follow this loop when creating or editing `.realm` files:

```bash
realmspec doc                             # Print this complete guide
realmspec schema --block <block_name>     # Inspect exact typed attributes for any block
realmspec fmt <path>                      # Format `.realm` canonically
realmspec check <path> --format json      # Parse, resolve cross-file refs, run static Keycloak lints
realmspec verify <path> --deny-warnings   # Compile to temp dir + run `tofu init -backend=false && tofu validate`
realmspec build <path> -o <out> --clean   # Emit deterministic `*.gen.tf` files
```

`check`, `verify` and `build` accept `--confine <realm> [--platform <path>]...`: the input is then an untrusted policy that may only describe the inside of that realm, on top of trusted platform files. No `var`, `provider`, `extern idp`, raw HCL, `moved`/`import`, function call, other realm, `broker` client, `smtp`, `ldap`, IdP endpoint or secret, nor `builtin.realm-management.*` role (`E401`).

Key properties of RealmSpec:
- **Multi-file workspace**: Passing a directory compiles all `*.realm` files recursively in sorted order into a single shared namespace (templates, `extern` symbols, `var.*`, and cross-realm `realm.<name>` references work across files without explicit imports).
- **One file per realm**: `realmspec build` emits `providers.gen.tf`, `variables.gen.tf`, `<realm>.gen.tf` (one per realm), plus `migrations.gen.tf` and `raw.gen.tf` when top-level `moved`/`import`/`hcl` blocks are present.
- **100% provider coverage**: Anything not covered by native syntax can use balanced-brace `hcl { ... }` (injected into the enclosing resource) or `hcl_resource { ... }` (emitted as a sibling HCL resource).

---

## 2. Lexical Rules, Types & Operators

- **Comments**: `// line comment` and `/// doc comment` (attached to `var` / `extern` declarations; compiles to `description` on OpenTofu variables).
- **Identifiers**: ASCII letters, digits, `_`, `-` (hyphens are allowed in identifiers, e.g. `grafana-admin`, `client-roles`).
- **Strings**: `"..."` with `\"`, `\\`, `\n`, `\t`. Supports compile-time `${let.<name>}` interpolation (e.g. `"https://app.${let.domain}/callback"`) as well as runtime HCL `${var.<name>}` interpolation.
- **Booleans / Null / None**: `true`, `false`, `none` (used for `theme = none`, `pkce = none`, `all_group = none`).
- **Integers**: `6`, `30`, `587`, `1000`.
- **Durations**: `<int><unit>` where unit is `s` (seconds), `m` (minutes), `h` (hours), `d` (days). Automatically converted to Keycloak's Go-style duration string (`14d` -> `"336h0m0s"`, `5m` -> `"5m0s"`) or seconds where Keycloak expects an integer (`otp_policy.period`, `brute_force.*`, `events.expiration`).
- **Lists & Maps**: `["a", "b"]`, `{ key = "value", other = "x" }`.
- **Expressions**: `var.<name>`, `var.<map>.<key>` (or `var.<map>["key"]`), `let.<name>`, `let.<map>.<key>` (or `let.<list>[0]`), `!expr`, `a && b`, `a || b`, `a == b`, `a != b`.
- **Assignment operators**:
  - `=` replaces the attribute value (overrides template/archetype defaults).
  - `+=` appends to list attributes inherited from an archetype or template (e.g. `redirect += [...]`, `default_scopes += [...]`, `optional_scopes += [...]`, `origins += [...]`).
  - `-=` removes items from inherited list attributes (e.g. `default_scopes -= [web-origins, acr]`).

### Reference Path Conventions

| Prefix | Meaning | Example |
|---|---|---|
| `var.<name>` | Strongly-typed input variable (`var <name>: <type>`) | `var.client_secrets.app` |
| `let.<name>` | Compile-time constant (`let <name> = <expr>`, top-level or realm-scoped) | `let.domain`, `"https://app.${let.domain}"` |
| `role.<name>` | Realm role in current realm | `role.admin` |
| `client.<id>` | Client in current realm | `client.grafana` |
| `client.<id>.role.<name>` | Client-scoped role in current realm | `client.api.role.writer` |
| `group.<path>` | Group in current realm (nested groups use `.`) | `group.admins`, `group.apps.grafana` |
| `flow.<alias>` | Authentication flow in current realm | `flow.browser-mfa` |
| `idp.<alias>` | Identity Provider in current realm (e.g. `auth.idp_redirector`) | `idp.core`, `idp.partner` |
| `extern.idp.<name>` | Reusable top-level `extern idp` contract | `extern.idp.partner` |
| `extern.idp.<name>.group.<path>` | Group declared inside `extern idp <name>` | `extern.idp.partner.group.ops` |
| `resource.<name>` / `policy.<name>` | Client UMA authorization resource / `role_policy` | `resource.projects`, `policy.admins` |
| `builtin.<client>.<role>` | Built-in Keycloak role (auto-emits `data` lookups) | `builtin.realm-management.realm-admin` |
| `realm.<name>` | Another realm declared in the workspace | `realm.core` |
| `realm.<name>.client.<id>` | Client in another realm (used by `broker_client`) | `realm.core.client.ledger-broker` |
| `realm.<name>.group.<path>` | Group in another realm (used by cross-realm IdPs) | `realm.core.group.admins` |
| `auth.<name>` / `cond.<name>` | Built-in Keycloak authenticator/condition in flows | `auth.cookie`, `cond.user_role` |

---

## 3. Top-Level Declarations

All top-level items can live in any `.realm` file in the project directory:

```realmspec
provider keycloak {
  required_version = ">= 1.11"
  version          = "~> 5.10"
  backend_local    = "secrets/terraform.tfstate"
  url              = var.keycloak_url
  realm            = "master"
  client_id        = "admin-cli"
  username         = var.keycloak_admin_user
  password         = var.keycloak_admin_password
}

/// Base URL of the Keycloak server
var keycloak_url: url
var keycloak_admin_user: string = "admin"
var keycloak_admin_password: secret

/// Compile-time constants (inlined before lints/codegen; never emit TF variables or locals)
let domain = "acme.example"
let local_dev_redirects = ["http://localhost:3000/*"]

// realmspec:allow(W401)
var client_secrets: map(secret)

// External OIDC scope or JWT claim with custom wire name (zero bare strings at call sites)
// realmspec:allow(W402)
extern scope read_org = "read:org"
// realmspec:allow(W402)
extern claim acme_roles = "https://acme.example/roles"

// Reusable realm template (applied via `realm "name" : standard { ... }`)
template realm standard {
  enabled          = true
  registration     = false
  reset_password   = true
  login_with_email = true
  remember_me      = true
  ssl              = external
  signature        = RS256

  tokens {
    access       = 5m
    session_idle = 14d
    session_max  = 60d
  }
}

// Reusable client template (applied via `client "id" : spa, local_dev { ... }` or `: local_spa`)
template client local_dev {
  redirect += let.local_dev_redirects
}

// Reusable parameterized flow template
template flow role_gate(role_ref, error_msg) {
  required auth.cookie
  alternative subflow "forms" {
    required auth.username_password
    conditional subflow "require-role" {
      required cond.user_role(role = role_ref, negate = true)
      required auth.deny(message = error_msg)
    }
  }
}

realm "demo" : standard {
  let title    = "Demo (${let.domain})"
  display_name = let.title

  client "web" : spa, local_dev {
    redirect += ["https://demo.${let.domain}/*"]
  }
}
```

> **Note on strong `var` types**: Supported types include domain types (`secret`, `url`, `email`, `duration`), primitives (`string`, `bool`, `number`, `any`), and collections/structural types (`map(secret)`, `list(string)`, `set(string)`, `object({ host = string, port = number })`, `tuple([string, bool])`). `secret` / `map(secret)` automatically emit `sensitive = true` and are enforced statically on secret/password fields; `url`, `email`, and statically indexed `map(...)` variables automatically emit OpenTofu `validation` blocks.

---

## 4. Realms, Roles & Groups

```realmspec
realm "acme" {
  display_name     = "Acme Corp"
  enabled          = true
  registration     = false
  reset_password   = true
  login_with_email = true
  duplicate_emails = false
  remember_me      = true
  verify_email     = false
  edit_username    = false
  ssl              = external   // external | all | none
  signature        = RS256
  theme            = none       // or string; sets login + account + email together

  // Or override themes individually:
  themes {
    login   = "keycloak.v2"
    account = "keycloak.v2"
    email   = "base"
  }

  tokens {
    access       = 5m
    session_idle = 14d
    session_max  = 60d
  }

  roles {
    reader "Read-only access"
    writer "Write access"
    admin  "Full access" {
      composite = [role.reader, role.writer]
    }
  }

  default_roles  = [role.reader]
  default_groups = [group.members]

  group "members" {
    roles = [role.reader]
  }

  group "admins" {
    roles = [role.admin, builtin.realm-management.realm-admin]

    group "ops" {
      roles = [role.writer]
    }
  }
}
```

**Important**:
- In `roles { ... }`, each entry is `<name> ["optional description"] [{ composite = [...] }]`. No `=` sign.
- Nested `group` blocks are referenced with dots: `group.admins.ops`.
- Referencing `builtin.<client>.<role>` (e.g. `builtin.realm-management.realm-admin`) automatically emits `data "keycloak_openid_client"` and `data "keycloak_role"`. Never manually declare `builtin.*` roles.

---

## 5. Clients (OIDC & SAML), Scopes & Protocol Mappers

### Client Archetypes (`client "<id>" : <archetype> [, <template>...]`)

| Archetype | Public | Standard Flow | Service Accounts | PKCE | Typical Use |
|---|---|---|---|---|---|
| `web` | `false` | `true` | `false` | `S256` | Confidential server-side web app (requires `secret` or realm `client_secrets`) |
| `spa` | `true` | `true` | `false` | `S256` | Browser SPA / mobile / CLI (never set `secret` -> `W202`) |
| `service` | `false` | `false` | `true` | `none` | Machine-to-machine `client_credentials` backend |
| `broker` | `false` | `true` | `false` | `S256` | Cross-realm broker client |
| `saml` | — | — | — | — | SAML 2.0 Service Provider (`keycloak_saml_client`) |

### Automatic Client Behaviors
1. **`web_origins` auto-derivation**: If `origins` is omitted, RealmSpec extracts unique `scheme://host[:port]` origins from `redirect` (ignoring wildcards like `urn:*`). Set `origins = [...]`, `origins += [...]`, or `origins -= [...]` to override/adjust.
2. **Realm-level `client_secrets`**: Setting `client_secrets = var.client_secrets` on a `realm` or `template realm` automatically wires `secret = var.client_secrets.<client_id>` for every confidential client that doesn't specify an explicit `secret`, and emits a key-presence `validation` block in `variables.gen.tf`.
3. **Scope conflict prevention (`E201`)**: A scope cannot appear in both `default_scopes` and `optional_scopes`.
4. **Typed scope validation (`E206`)**: Scopes are bare symbols (never strings). Every scope symbol must be either a built-in OIDC scope (`openid`, `profile`, `email`, `roles`, `web-origins`, `acr`, `basic`, `microprofile-jwt`, `address`, `phone`, `offline_access`, `organization`, `service_account`), declared via `client_scope "<name>"` in the same realm, or declared via `extern scope <alias> [= "<wire>"]`.

### Complete OIDC Client, `client_scope`, Mappers & Authorization (UMA)

```realmspec
var api_secret: secret

realm "apps" {
  roles {
    api-admin "API administrator"
    api-user  "API user"
  }

  client_scope "tenant" {
    description            = "Tenant claims"
    include_in_token_scope = true
    gui_order              = 10

    map user_attribute "tenant_id" -> claim tenant_id (id, access, userinfo)
    map hardcoded "acme"           -> claim org       (access)
  }

  client "api" : service {
    name                  = "Backend API"
    secret                = var.api_secret
    service_account_roles = [role.api-admin]
    full_scope_allowed    = false
    scope_mappings        = [role.api-admin, role.api-user]

    roles {
      billing-write "Can mutate billing"
    }

    authorization {
      policy_enforcement_mode = ENFORCING
      decision_strategy       = UNANIMOUS
      scopes                  = [read, write]

      resource "projects" {
        uris   = ["/api/projects/*"]
        scopes = [read, write]
      }

      role_policy "admins-only" {
        roles = [role.api-admin]
      }

      permission "projects-write" {
        resources = [resource.projects]
        scopes    = [write]
        policies  = [policy.admins-only]
      }
    }
  }

  client "webapp" : spa {
    name            = "Web Portal"
    root_url        = "https://app.example.com"
    redirect        = ["https://app.example.com/*"]
    post_logout     = ["+"]
    default_scopes  = [profile, email, roles, tenant]
    optional_scopes = [offline_access]
    audience        = client.api

    map realm_roles           -> claim roles   (id, access, userinfo)
    map client_roles          -> claim c_roles (client = client.api, access)
    map groups                -> claim groups  (full_path = false, id, access)
    map user_property "email" -> claim mail    (id)
  }

  client "legacy-sp" : saml {
    name            = "Legacy SAML App"
    root_url        = "https://legacy.example.com"
    redirect        = ["https://legacy.example.com/acs"]
    acs_url         = "https://legacy.example.com/acs"
    sign_documents  = true
    sign_assertions = true
    name_id_format  = email
  }
}
```

**Mapper syntax**:
- `map realm_roles -> claim <symbol> [(options...)]`
- `map client_roles -> claim <symbol> [(client = client.<id>, ...)]`
- `map groups -> claim <symbol> [(full_path = true|false, ...)]`
- `map user_attribute "<attr>" -> claim <symbol> [(multivalued = true|false, aggregate_attributes = true|false, type = String, ...)]`
- `map user_property "<prop>" -> claim <symbol> [(type = String, ...)]`
- `map hardcoded "<val>" -> claim <symbol> [(type = String, ...)]`
- For non-identifier JWT claim names (e.g. URIs), declare `extern claim my_claim = "https://acme.example/roles"` and reference `claim my_claim`.
- Flags: `id`, `access`, `userinfo` (if none are given, all 3 default to `true`). Optional `name = "<custom mapper name>"`.

---

## 6. Authentication Flows, `flow_bindings` & `access_gate`

```realmspec
var enforce_gates: bool = true

template flow app_gate(role_ref, app_label) {
  required auth.cookie
  alternative subflow "login" {
    required auth.username_password
    conditional subflow "check-role" {
      required cond.user_role(role = role_ref, negate = true)
      required auth.deny(message = "Access denied for ${app_label}")
    }
  }
}

realm "gated" {
  flow "custom-browser" {
    required auth.cookie
    alternative subflow "forms" {
      required auth.username_password
      required auth.otp_form
    }
  }

  flow_bindings {
    browser = flow.custom-browser
  }

  client "grafana" : spa {
    redirect = ["https://grafana.example.com/*"]
  }

  access_gate {
    enforced      = var.enforce_gates
    group_prefix  = "apps"
    all_group     = "all"
    flow_template = app_gate

    gate client.grafana as "grafana" label "Grafana"
  }
}
```

**Built-in authenticators & conditions** (run `realmspec schema` for the full live list):
- `auth.cookie`, `auth.idp_redirector(default_provider = idp.<alias>)`, `auth.username_password`, `auth.otp_form`, `auth.deny(message = "...")`
- `cond.user_role(role = ..., negate = true|false)`, `cond.user_configured`, `cond.user_attribute(attribute = "...", value = "...", regex = true|false, negate = true|false)`
- Any other Keycloak authenticator ID: `raw.<keycloak-authenticator-id>(...)`
- Requirements: `required`, `alternative`, `conditional`, `disabled`.

**What `access_gate` generates automatically** for each `gate client.<id> as "<app>"`:
1. Client role `client.<id>.role.access`,
2. Group `<group_prefix>/<app>` holding `client.<id>.role.access` (and adds it to `<group_prefix>/<all_group>`, or skips both groups when `{ grouped = false }`; set `all_group = none` to skip only `<group_prefix>/<all_group>`),
3. Authentication flow `gated-<app>` instantiated from `flow_template(client.<id>.role.access, label)`,
4. Binds the client's `browser_flow` to that flow (conditionally via `enforced`, or always if `{ always = true }`),
5. When the realm has an `idp`: flow `post-broker-gate`, set as post-login flow on every IdP, and a `gate-<app>` client scope on each gated client. Keycloak skips the browser flow after an IdP login, so the gate is enforced there too.

These groups and roles are referenceable: `group.apps.grafana` in `user` / `map`, `client.grafana.access` in `roles`.

---

## 7. Identity Providers (Intra-Instance, `extern idp`, Social, SAML) & `extern`

```realmspec
var github_secret: secret
var ext_secret: secret

/// Reusable external IdP contract — declares provider kind, issuer, scopes, claims, and groups once
extern idp corp : oidc {
  display_name = "Corp OIDC"
  issuer       = "https://idp.corp.example.com"

  scope corp_api = "api:read"
  claim corp_roles = "https://corp.example.com/claims/roles" {
    admin
    ops = "3f2504e0-4f89-11d3-9a0c-0305e82c3301"
  }
  group "platform-admins"
}

/// Social IdP contract
extern idp github : github {
  display_name = "GitHub"
  scope gh_user_email = "user:email"
  claim github_org = "org" {
    acme
  }
}

/// SAML 2.0 IdP contract
extern idp adfs : saml {
  display_name = "Corporate ADFS"
  entity_id    = "https://adfs.corp.example.com/services/trust"
  sso_url      = "https://adfs.corp.example.com/adfs/ls/"
}

realm "hub" {
  group "tenant-admins" {}
  client "spoke-broker" : broker {}
}

realm "spoke" {
  roles {
    spoke-admin "Spoke admin"
    contributor "GitHub contributor"
  }

  group "admins" {
    roles = [role.spoke-admin, builtin.realm-management.realm-admin]
  }

  // 1. Intra-instance federation (wires broker client's secret & 6 OIDC URLs,
  //    auto-enables `allow_admin_role_mapping = true` [I204] because `group.admins` has realm-management.*)
  idp from realm.hub {
    display_name             = "Hub SSO"
    broker_client            = realm.hub.client.spoke-broker
    sync                     = import
    trust_email              = true
    allow_from_source_groups = [realm.hub.group.tenant-admins]

    map realm.hub.group.tenant-admins -> group.admins (sync = force)
  }

  // 2. External OIDC IdP consuming `extern idp corp` (inherits kind, display_name, issuer, scopes, claims, groups)
  idp from extern.idp.corp {
    client_id      = "spoke-client"
    secret         = var.ext_secret
    default_scopes = [openid, profile, email, corp_api]
    sync           = force

    map claim corp_roles == corp_roles.admin  -> role.spoke-admin (sync = force)
    map claim corp_roles == corp_roles.ops    -> group.admins     (sync = force)
    map extern.idp.corp.group.platform-admins -> group.admins     (sync = force)
  }

  // 3. Social IdP consuming `extern idp github`
  idp from extern.idp.github {
    client_id      = "Iv1.abcdef"
    secret         = var.github_secret
    default_scopes = [gh_user_email]
    sync           = import

    map claim github_org == github_org.acme -> role.contributor (sync = force)
  }

  // 4. SAML 2.0 IdP consuming `extern idp adfs`
  idp from extern.idp.adfs {
    sync = import
  }
}
```

---

## 8. Security Policies, SMTP, Events, User Profile, Localization & Directory

```realmspec
var smtp_password: secret
var ldap_password: secret
var seed_password: secret

realm "enterprise" {
  verify_email = true

  smtp {
    host      = "smtp.example.com"
    port      = 587
    from      = "noreply@example.com"
    from_name = "Enterprise Auth"
    starttls  = true
    username  = "keycloak"
    password  = var.smtp_password
  }

  password_policy {
    min_length    = 14
    upper_case    = 1
    lower_case    = 1
    digits        = 1
    special_chars = 1
    not_username  = true
    history       = 5
  }

  otp_policy {
    type      = totp
    algorithm = HmacSHA256
    digits    = 6
    period    = 30s
  }

  brute_force {
    max_failures       = 5
    wait_increment     = 1m
    max_wait           = 15m
    failure_reset_time = 12h
  }

  webauthn {
    rp_entity_name = "Enterprise"
    rp_id          = "auth.example.com"
  }

  webauthn_passwordless {
    rp_entity_name       = "Enterprise"
    rp_id                = "auth.example.com"
    require_resident_key = Yes
    user_verification    = required
  }

  events {
    enabled             = true
    expiration          = 30d
    admin_events        = true
    admin_details       = true
    listeners           = ["jboss-logging"]
    enabled_event_types = ["LOGIN", "LOGIN_ERROR", "LOGOUT"]
  }

  required_action "CONFIGURE_TOTP" {
    name     = "Configure OTP"
    enabled  = true
    default  = true
    priority = 10
  }

  user_profile {
    unmanaged_attribute_policy = ADMIN_EDIT

    attribute "department" {
      display_name = "Department"
      required_for = ["user"]
      view_by      = ["user", "admin"]
      edit_by      = ["admin"]
    }
  }

  localization {
    default_locale    = "fr"
    supported_locales = ["fr", "en"]

    locale "fr" {
      loginTitle = "Connexion"
    }
  }

  organization "partner-a" {
    alias   = "partner-a"
    domains = ["partner-a.example.com"]
  }

  ldap "corp-ad" {
    connection_url  = "ldaps://ldap.example.com:636"
    users_dn        = "ou=users,dc=example,dc=com"
    bind_dn         = "cn=svc-kc,dc=example,dc=com"
    bind_credential = var.ldap_password
    vendor          = ad
    edit_mode       = READ_ONLY

    map_attr "department" -> "department"

    sync_groups {
      groups_dn = "ou=groups,dc=example,dc=com"
      mode      = READ_ONLY
    }
  }

  roles {
    auditor "Audit viewer"
  }

  user "svc-audit" {
    email            = "audit@example.com"
    email_verified   = true
    initial_password = var.seed_password
    roles            = [role.auditor]
  }
}
```

---

## 9. State Migrations (`moved` / `import`) & Raw HCL Escape Hatches

```realmspec
// Top-level migrations go into `migrations.gen.tf`
moved {
  from = keycloak_realm.old_demo
  to   = keycloak_realm.demo
}

import {
  to = keycloak_realm.demo
  id = "demo"
}

// Top-level verbatim HCL goes into `raw.gen.tf`
hcl {
  locals {
    managed_by = "realmspec"
  }
}

realm "demo" {
  // Verbatim HCL injected INSIDE `resource "keycloak_realm" "demo" { ... }`
  hcl {
    lifecycle {
      prevent_destroy = true
    }
  }

  // Verbatim sibling HCL resource emitted into `demo.gen.tf`
  hcl_resource {
    resource "keycloak_realm_keystore_rsa_generated" "demo_rsa" {
      name     = "rsa-generated"
      realm_id = keycloak_realm.demo.id
    }
  }

  // Realm-scoped migration emitted into `demo.gen.tf`
  moved {
    from = keycloak_role.old_role
    to   = keycloak_role.demo_admin
  }
}
```

> **Rule**: Never use `<<-HCL` heredocs — RealmSpec uses **balanced braces** `hcl { ... }` / `hcl_resource { ... }` everywhere.

---

## 10. Static Diagnostics & Common Pitfalls

| Code | Severity | Meaning & Fix |
|---|---|---|
| `E101` | error | Unknown template (`realm`, `client`, `flow`) or client archetype |
| `E102` | error | Duplicate top-level declaration |
| `E103` | error | Unresolved reference (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `var.*`, `let.*`) |
| `E104` | error | Unknown flow authenticator or unknown authenticator parameter |
| `E105` | error | Invalid value type (e.g. non-`secret` var in secret field, invalid `url` default, string in `default_scopes`) |
| `E111` | error | `smtp` block missing required `host` or `from` |
| `E112` | error | Cyclic template inheritance or `let` binding |
| `E201` | error | Scope present in both `default_scopes` and `optional_scopes` — remove from one |
| `E203` | error | Cross-realm IdP references an undeclared source realm |
| `E205` | error | `audience = client.<id>` references an unknown client |
| `E206` | error | Unknown OIDC scope (not built-in, `client_scope`, or `extern scope`) |
| `E207` | error | Cyclic composite role inheritance |
| `E401` | error | Construct not allowed in a confined policy (`--confine <realm>`) |
| `W101` | warning | Unknown attribute in a block (includes Levenshtein "did you mean ...?" hint) |
| `W102` | warning | Unknown protocol mapper flag or option |
| `W202` | warning | Public (`: spa`) client defines a `secret` — remove `secret` or switch to `: web` |
| `W203` | warning | `service_account_roles` set while `service_accounts = false` — enable `service_accounts = true` or use `: service` |
| `W204` | warning | IdP maps users to a group with `builtin.realm-management.*` while `allow_admin_role_mapping = false` |
| `W205` | warning | Realm sets `verify_email = true` without an `smtp { ... }` block |
| `W301` | warning | Hardcoded secret/password literal instead of a `var <name>: secret` |
| `W302` | warning | Dangerous global wildcard (`*`, `http://*`, `https://*`) in `redirect` or `origins` |
| `W303` | warning | Realm disables TLS (`ssl = none`) |
| `W304` | warning | Public client disables PKCE (`pkce = none`) |
| `W305` | warning | Legacy OAuth2 grant enabled (`implicit_flow` or `direct_access_grants`) |
| `W306` | warning | `standard_flow = true` with an empty `redirect` list |
| `W307` | warning | `smtp` configured without `starttls = true` or `ssl = true` |
| `W308` | warning | Inconsistent `tokens` durations (`access > session_idle` or `session_idle > session_max`) |
| `W309` | warning | Self-registration (`registration = true`) without `verify_email = true` |
| `W310` | warning | Confidential client omits `secret` (or realm `client_secrets`) |
| `W401` | warning | Variable `var` declared but never referenced |
| `W402` | warning | `let`, `client_scope`, `flow`, `extern idp`, `extern scope`, or `extern claim` declared but never referenced |
| `I204` | info | RealmSpec automatically enabled `allow_admin_role_mapping = true` on an IdP granting `realm-management.*` |

> **Suppressing warnings/infos**: Pass `--allow W303,W305` on the CLI (`check`/`build`/`verify`), or place `// realmspec:allow(W305)` above a declaration (or `// realmspec:allow-file(W303)` for an entire file). Hard errors (`E*`) cannot be suppressed.

### Top Pitfalls to Avoid
1. **Do NOT use `=` inside `roles { ... }`** — write `admin "Description"`, not `admin = "Description"`.
2. **Do NOT quote OIDC scopes or claim names** — write `default_scopes = [profile, email]` and `claim roles`; declare `extern scope alias = "wire:name"` or `extern claim alias = "https://..."` for non-identifier wire names.
3. **Do NOT put `offline_access` (or any scope) in both `default_scopes` and `optional_scopes`** (`E201`).
4. **Do NOT set `secret` on `: spa` clients** (`W202`).
5. **Do NOT declare `builtin.*` roles manually** — just reference `builtin.realm-management.realm-admin` directly.
6. **Do NOT invent attribute names** — check `realmspec schema --block <name>` and run `realmspec check --deny-warnings` (any typo triggers `W101` with a suggestion).
7. **Declare typed `var` entries on one line** (`var admin_password: secret`, `var keycloak_url: url = "https://..."`, `var client_secrets: map(secret)`), using `///` doc comments for descriptions.
