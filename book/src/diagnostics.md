# Diagnostics & Static Lints

Run `realmspec check <path>` with:
- `--format text` (default): `rustc`-style colored terminal diagnostics (`error[E201]`, `help: ...`).
- `--format json`: structured JSON for scripts and LLM agents.
- `--format sarif`: **SARIF 2.1.0** standard output for GitHub Code Scanning, GitLab, and SARIF viewers.
- `--deny-warnings`: exit non-zero on warnings.
- `--allow W303,W305`: suppress specific warning/info codes from the CLI (errors `E*` can never be suppressed).

### Inline Suppressions

To acknowledge a legitimate exception without disabling a lint globally, add a comment directive right above the declaration (or on the same line, or at the top of the file):

```realmspec
// realmspec:allow-file(W303)
realm "local-dev" {
  ssl = none

  // realmspec:allow(W305, W310)
  client "legacy" : web {
    direct_access_grants = true
    redirect             = ["http://localhost:8080/*"]
  }
}
```

Use `// realmspec:allow(W305)` for a single declaration and `// realmspec:allow-file(W303)` for an entire file — both work identically across CLI (`check`, `build`, `verify`) and VS Code (`realmspec lsp`).

In VS Code (`realmspec lsp`), every diagnostic code (e.g. `I204`, `W205`, `E201`) is a clickable LSP 3.17 `codeDescription` link pointing directly to its section below.

---

## Summary Table

| Code | Severity | Quick Fix | Summary |
|---|---|---|---|
| `E001`–`E004` | error | — | Lexer errors (unexpected char, unterminated string/HCL block, integer/duration overflow) |
| `E010`–`E021` | error | — | Syntax errors (with error recovery) |
| [`E101`](#e101) | error | — | Unknown template (`realm`, `client`, `flow`) or client archetype |
| [`E102`](#e102) | error | — | Duplicate top-level declaration |
| [`E103`](#e103) | error | — | Unresolved reference (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `var.*`, `let.*`) |
| [`E104`](#e104) | error | — | Unknown flow authenticator or unknown parameter |
| [`E105`](#e105) | error | — | Invalid value type for attribute, variable default, or expression |
| [`E106`](#e106) | error | — | Unsupported provider or block construct in this context |
| [`E107`](#e107) | error | — | Invalid enum value for attribute (e.g. `ssl`, IdP provider kind) |
| [`E108`](#e108) | error | — | Invalid reference target (e.g. `audience`, `browser_flow`) |
| [`E109`](#e109) | error | — | Too many arguments passed to flow template |
| [`E110`](#e110) | error | — | Authenticator arguments must be named (`key = value`) |
| [`E111`](#e111) | error | — | Missing required attribute on block (`smtp`, `idp`, `moved`, `import`) |
| [`E112`](#e112) | error | — | Cyclic template inheritance or `let` binding |
| [`E201`](#e201) | error | — | Scope listed in both `default_scopes` and `optional_scopes` |
| [`E203`](#e203) | error | — | Cross-realm IdP references an undeclared source realm |
| [`E205`](#e205) | error | — | `audience = client.<id>` references an unknown client |
| [`E206`](#e206) | error | Yes | Unknown OIDC scope (not built-in, `client_scope`, or `extern scope`) |
| [`E207`](#e207) | error | — | Cyclic composite role inheritance |
| [`E208`](#e208) | error | — | Two distinct declarations sanitize to the same OpenTofu resource address |
| [`E401`](#e401) | error | — | Construct not allowed in a confined policy (`--confine`) |
| [`W101`](#w101) | warning | Yes | Unknown attribute in a block (includes Levenshtein typo suggestion) |
| [`W102`](#w102) | warning | — | Unknown protocol mapper flag or option |
| [`W202`](#w202) | warning | Yes | Public (`: spa`) client defines a `secret` |
| [`W203`](#w203) | warning | Yes | `service_account_roles` set while `service_accounts = false` |
| [`W204`](#w204) | warning | — | IdP maps `realm-management.*` admin roles while `allow_admin_role_mapping = false` |
| [`W205`](#w205) | warning | Yes | Realm enables `verify_email = true` without an `smtp` block |
| [`W301`](#w301) | warning | — | Hardcoded secret/password literal instead of a sensitive `var.*` |
| [`W302`](#w302) | warning | — | Dangerous global wildcard (`*`, `http://*`, `https://*`) in `redirect` or `origins` |
| [`W303`](#w303) | warning | — | Realm disables TLS (`ssl = none`) |
| [`W304`](#w304) | warning | — | Public OIDC client disables PKCE (`pkce = none`) |
| [`W305`](#w305) | warning | — | Legacy OAuth2 grant enabled (`implicit_flow` or `direct_access_grants`) |
| [`W306`](#w306) | warning | — | OIDC client enables `standard_flow = true` with empty `redirect` |
| [`W307`](#w307) | warning | — | `smtp` configured without TLS (`ssl = false` and `starttls = false`) |
| [`W308`](#w308) | warning | — | Inconsistent `tokens` durations (`access > session_idle` or `session_idle > session_max`) |
| [`W309`](#w309) | warning | — | Self-registration enabled (`registration = true`) without `verify_email = true` |
| [`W310`](#w310) | warning | — | Confidential client omits `secret` |
| [`W401`](#w401) | warning | — | Variable `var` declared but never referenced |
| [`W402`](#w402) | warning | — | `let`, `client_scope`, `flow`, `extern idp`, `extern scope`, or `extern claim` declared but never referenced |
| [`I204`](#i204) | info | Yes | Auto-enabled `allow_admin_role_mapping = true` on an IdP granting admin roles |

---

## Rule Details

### E001
Unexpected character encountered by the lexer.

### E002
Unterminated string literal (`"` without a closing `"` on the same line).

### E003
Integer or duration literal overflows 64-bit range.

### E004
Unterminated raw `hcl { ... }` or `hcl_resource { ... }` block (missing matching `}`).

### E010
Expected a specific token or keyword during parsing.

### E011
Expected an identifier.

### E012
Expected a string literal.

### E013
Unexpected top-level declaration or token.

### E014
Expected a valid authentication flow step (`required`, `alternative`, `conditional`, `disabled`) or subflow block.

### E015
Expected a list literal for `roles = [...]` or `composite = [...]`.

### E016
Unexpected token or item inside a `realm`, `roles`, or `group` block.

### E017
Unexpected token or item inside a `client` or `client_scope` block.

### E018
Invalid protocol mapper syntax or unsupported mapper source.

### E019
An `idp` declaration must specify either `from realm.<name>` (same-instance broker) or `from extern.idp.<name>` (reusable external/social/SAML IdP contract).

### E020
Expected an assignment operator (`=`, `+=`, or `-=`).

### E021
Expected a valid expression (string, boolean, integer, duration, list, map, or path).

### E101
Unknown `template realm`, `template client`, `template flow`, or client archetype (`web`, `spa`, `service`, `broker`, `saml`). Check the spelling or declare the template in any `.realm` file in the workspace.

### E102
Duplicate declaration (`realm`, `var`, `let`, `extern idp`, `extern scope`, `extern claim`, or `template` with the same name).

### E103
Unresolved path reference (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `idp.*`, `extern.idp.*`, `resource.*`, `policy.*`, `var.*`, or `let.*`). Check the symbol name or declare it in the workspace.

### E104
Unknown flow authenticator or unsupported parameter on an authenticator. Use a built-in `auth.*` / `cond.*` path (see `realmspec schema`) or `raw.<keycloak-authenticator-id>`.

### E105
Invalid value type passed to an attribute, variable default, or expression (e.g. passing a non-`secret` `var` to a secret field, an invalid `url`/`email` default, or quoting a scope string instead of using a bare symbol).

### E106
Unsupported provider name or construct inside the current block (e.g. `roles` inside `client_scope` or `map claim` inside a SAML IdP).

### E107
Invalid enumeration value for an attribute (e.g. `ssl` must be `external`, `all`, or `none`; IdP kind must be a supported provider kind).

### E108
Invalid reference target for `audience` or `browser_flow`.

### E109
More positional arguments were passed to a `template flow` invocation than parameters declared by the template.

### E110
Arguments passed to an authentication flow execution must use `key = value` syntax.

### E111
A block is missing one or more required attributes (`smtp` requires `host` and `from`; external OIDC/social `idp` requires `client_id` and `secret` and non-social OIDC `extern idp` requires `issuer`; SAML `extern idp` requires `entity_id` and `sso_url`; `moved` requires `from` and `to`; `import` requires `to` and `id`).

### E112
Circular template inheritance (`template realm a : b` and `template realm b : a`, or `template client` cycle) or cyclic compile-time `let` binding (`let a = let.b`, `let b = let.a`). Break the cycle.

### E201
Keycloak rejects attaching the same OIDC scope (commonly `offline_access`) to both `default_scopes` and `optional_scopes` on a client. Remove it from one of the two lists.

### E203
`idp from realm.<src> [as "<alias>"]` references a source realm that is not declared in the workspace.

### E205
`audience = client.<id>` references a client ID that does not exist in the current realm. Declare the client or pass a literal string audience.

### E206
An OIDC scope symbol listed in `default_scopes` or `optional_scopes` is neither a built-in Keycloak scope nor declared via `client_scope "<name>"` or `extern scope <alias>` in the realm/workspace.
- **Quick fix**: creates a stub `client_scope "<name>"` block inside the realm.

### W101
An attribute name is not recognized in the enclosing block. When a close match exists (Levenshtein distance ≤ 3), RealmSpec suggests `did you mean \`<name>\`?`.
- **Quick fix**: replaces the misspelled attribute with the suggested canonical name.

### W102
An unrecognized flag or named option was passed to a `map ... -> claim <name> (...)` protocol mapper.

### W202
A public client (such as `: spa`) defines a `secret`, which Keycloak ignores for public clients. Remove `secret` or switch to `: web` / `public = false` for a confidential client.
- **Quick fix**: inserts `public = false` on the client.

### W203
`service_account_roles` is configured on a client with `service_accounts = false`. Keycloak only grants service account roles when `client_credentials` (`service_accounts = true`) is enabled.
- **Quick fix**: inserts `service_accounts = true` on the client.

### W204
An Identity Provider maps incoming users into a group holding `builtin.realm-management.*` admin roles, while `allow_admin_role_mapping = false` is explicitly set. Starting with **Keycloak 26+**, Keycloak silently drops `realm-management.*` admin role mappings from IdP mappers unless `allow_admin_role_mapping = true` is enabled.

### W205
The realm sets `verify_email = true` without an `smtp { ... }` block, so Keycloak will be unable to send verification emails.
- **Quick fix**: inserts a starter `smtp { ... }` block into the realm.

### E207
Circular composite role inheritance (e.g. `role.a -> role.b -> role.a`). Keycloak rejects cyclic composite roles.

### E208
Two distinct declarations sanitize to the same OpenTofu resource address (e.g. `realm "my-app"` and `realm "my_app"`, or `group "a_b"` and nested `group "a" { group "b" {} }`, both mapping to `<realm>__group__a_b`). RealmSpec sanitizes resource labels to lowercase ASCII alphanumerics with `_` for punctuation and a leading `_` before digits, and OpenTofu rejects duplicate resource addresses. Rename one of the colliding declarations so their sanitized addresses are distinct.

### E401
The policy compiled with `--confine <realm>` uses something that reaches beyond the inside of its realm: raw `hcl`, `hcl_resource`, `var`, `provider`, `extern idp`, `moved`, `import`, function calls, interpolations other than `${let.<name>}`, another realm, `broker` clients, `smtp`, `ldap`, IdP endpoints and secrets, or `builtin.realm-management.*` roles. Move it to a trusted file passed with `--platform`. See [Confined policies](security-and-ops.md#confined-policies---confine).

### W301
A secret or password (`provider.password`, `client.secret`, `idp.secret`, `smtp.password`, `ldap.bind_credential`, `user.initial_password`) was written as a plaintext string literal instead of a sensitive `var.*` expression.

### W302
A browser-facing OIDC/SAML client uses a global wildcard (`*`, `/*`, `http://*`, `https://*`) in `redirect` or `origins`, enabling open redirects and OAuth2 token theft. Restrict URIs to explicit hostnames (`https://app.example.com/*`).

### W303
The realm sets `ssl = none`, allowing tokens and credentials over plain HTTP. Use `ssl = external` or `ssl = all` in production (or `// realmspec:allow(W303)` in local dev).

### W304
A public OIDC client (`: spa` or `public = true`) disables PKCE (`pkce = none`), violating OAuth 2.1 / RFC 9700. Set `pkce = S256`.

### W305
A client enables legacy OAuth2 grants (`implicit_flow = true` or `direct_access_grants = true`), deprecated by OAuth 2.1. Prefer Authorization Code + PKCE (`standard_flow = true`) or suppress with `// realmspec:allow(W305)` for legacy clients.

### W306
An OIDC client enables `standard_flow = true` with an empty `redirect` list; Keycloak will reject all browser logins until at least one redirect URI is configured.

### W307
An `smtp` block has neither `starttls = true` nor `ssl = true`, sending SMTP credentials and password reset links in cleartext.

### W308
Inconsistent token/session durations: `tokens.access > tokens.session_idle` or `tokens.session_idle > tokens.session_max`.

### W309
The realm enables self-registration (`registration = true`) without `verify_email = true`.

### W310
A confidential client omits `secret`. Keycloak will auto-generate a secret stored only in OpenTofu state; set `client_secrets = var.client_secrets` on the realm, set `secret = var.client_secrets.<id>`, or acknowledge with `// realmspec:allow(W310)`.

### W401
A `var` is declared but never referenced in any attribute, expression, or `hcl {}` block.

### W402
A `let` binding, `client_scope`, `flow`, `extern idp`, `extern scope`, or `extern claim` is declared but never referenced.

### I204
Informational notice: an Identity Provider maps incoming users into a group holding `builtin.realm-management.*` admin roles (such as `builtin.realm-management.realm-admin`). Because **Keycloak 26+** blocks IdP mappers from granting admin roles by default, RealmSpec automatically emitted `allow_admin_role_mapping = true` on the IdP.
- **How to make it explicit**: add `allow_admin_role_mapping = true` inside the `idp` block (or `false` to opt out).
- **Quick fix**: inserts `allow_admin_role_mapping = true` inside the `idp` block.
