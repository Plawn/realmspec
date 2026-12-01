# Diagnostics & Static Lints

Run `realmspec check <path>` with:
- `--format text` (default): `rustc`-style colored terminal diagnostics (`error[E201]`, `help: ...`).
- `--format json`: structured JSON for scripts and LLM agents.
- `--format sarif`: **SARIF 2.1.0** standard output for GitHub Code Scanning, GitLab, and SARIF viewers.
- `--deny-warnings`: exit non-zero on warnings.

In VS Code (`realmspec lsp`), every diagnostic code (e.g. `I204`, `W205`, `E201`) is a clickable LSP 3.17 `codeDescription` link pointing directly to its section below.

---

## Summary Table

| Code | Severity | Quick Fix | Summary |
|---|---|---|---|
| `E010`–`E021` | error | — | Syntax errors (with error recovery) |
| [`E101`](#e101) | error | — | Unknown template, mixin, flow template, or client archetype |
| [`E102`](#e102) | error | — | Duplicate top-level declaration |
| [`E103`](#e103) | error | — | Unresolved reference (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `var.*`) |
| [`E104`](#e104) | error | — | Unknown flow authenticator or unknown parameter |
| [`E111`](#e111) | error | — | `smtp` block missing required `host` or `from` |
| [`E201`](#e201) | error | — | Scope listed in both `default_scopes` and `optional_scopes` |
| [`E203`](#e203) | error | — | Cross-realm IdP references an undeclared source realm |
| [`E205`](#e205) | error | — | `audience = client.<id>` references an unknown client |
| [`E206`](#e206) | error | Yes | Unknown OIDC scope (neither built-in nor declared via `client_scope`) |
| [`W101`](#w101) | warning | Yes | Unknown attribute in a block (includes Levenshtein typo suggestion) |
| [`W102`](#w102) | warning | — | Unknown protocol mapper flag or option |
| [`W202`](#w202) | warning | Yes | Public (`: spa`) client defines a `secret` |
| [`W203`](#w203) | warning | Yes | `service_account_roles` set while `service_accounts = false` |
| [`W204`](#w204) | warning | — | IdP maps `realm-management.*` admin roles while `allow_admin_role_mapping = false` |
| [`W205`](#w205) | warning | Yes | Realm enables `verify_email = true` without an `smtp` block |
| [`I204`](#i204) | info | Yes | Auto-enabled `allowAdminRoleMapping = "true"` on an IdP granting admin roles |

---

## Rule Details

### E101
Unknown `template realm`, `mixin client`, `flow template`, or client archetype (`web`, `spa`, `service`, `broker`, `saml`). Check the spelling or declare the template/mixin in any `.realm` file in the workspace.

### E102
Duplicate top-level declaration (`realm`, `var`, `template`, `mixin`, or `flow template` with the same name).

### E103
Unresolved path reference (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, or `var.*`). Check the symbol name or declare it in the workspace.

### E104
Unknown flow authenticator or unsupported parameter on an authenticator. Use a built-in `auth.*` / `cond.*` path (see `realmspec schema`) or `raw.<keycloak-authenticator-id>`.

### E111
An `smtp { ... }` block requires both `host` and `from` attributes so Keycloak can send emails.

### E201
Keycloak rejects attaching the same OIDC scope (commonly `offline_access`) to both `default_scopes` and `optional_scopes` on a client. Remove it from one of the two lists.

### E203
`idp "<alias>" from realm.<src>` references a source realm that is not declared in the workspace.

### E205
`audience = client.<id>` references a client ID that does not exist in the current realm. Declare the client or pass a literal string audience.

### E206
An OIDC scope listed in `default_scopes` or `optional_scopes` is neither a built-in Keycloak scope nor declared via `client_scope "<name>"` in the same realm.
- **Quick fix**: creates a stub `client_scope "<name>"` block inside the realm.

### W101
An attribute name is not recognized in the enclosing block. When a close match exists (Levenshtein distance ≤ 3), RealmSpec suggests `did you mean \`<name>\`?`.
- **Quick fix**: replaces the misspelled attribute with the suggested canonical name.

### W102
An unrecognized flag or named option was passed to a `map ... -> claim "..." (...)` protocol mapper.

### W202
A public client (such as `: spa`) defines a `secret`, which Keycloak ignores for public clients. Remove `secret` or switch to `: web` / `public = false` for a confidential client.
- **Quick fix**: inserts `public = false` on the client.

### W203
`service_account_roles` is configured on a client with `service_accounts = false`. Keycloak only grants service account roles when `client_credentials` (`service_accounts = true`) is enabled.
- **Quick fix**: inserts `service_accounts = true` on the client.

### W204
An Identity Provider maps incoming users into a group holding `builtin.realm-management.*` admin roles, while `allow_admin_role_mapping = false` is explicitly set. Starting with **Keycloak 26+**, Keycloak silently drops `realm-management.*` admin role mappings from IdP mappers unless `extra_config.allowAdminRoleMapping = "true"` is enabled.

### W205
The realm sets `verify_email = true` without an `smtp { ... }` block, so Keycloak will be unable to send verification emails.
- **Quick fix**: inserts a starter `smtp { ... }` block into the realm.

### I204
Informational notice: an Identity Provider maps incoming users into a group holding `builtin.realm-management.*` admin roles (such as `builtin.realm-management.realm-admin`). Because **Keycloak 26+** blocks IdP mappers from granting admin roles by default, RealmSpec automatically emitted `extra_config.allowAdminRoleMapping = "true"` on the IdP.
- **How to make it explicit**: add `allow_admin_role_mapping = true` inside the `idp` block (or `false` to opt out).
- **Quick fix**: inserts `allow_admin_role_mapping = true` inside the `idp` block.
