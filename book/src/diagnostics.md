# Diagnostics & Static Lints

Run `realmspec check <path>` (or `--format json` for CI/automation, `--deny-warnings` to fail on warnings).

## Diagnostic Codes

| Code | Severity | Description |
|---|---|---|
| `E010`–`E019` | error | Syntax errors (with error recovery so the compiler keeps checking subsequent realms) |
| `E101` | error | Unknown `template realm`, `mixin client`, `flow template`, or client archetype |
| `E102` | error | Duplicate top-level declaration |
| `E103` | error | Unresolved reference (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `var.*`) |
| `E104` | error | Unknown flow authenticator or unknown authenticator parameter |
| `E111` | error | `smtp` block missing required `host` or `from` attribute |
| `E201` | error | Scope listed in both `default_scopes` and `optional_scopes` |
| `E203` | error | Cross-realm IdP references an undeclared source realm |
| `E205` | error | `audience = client.<id>` references an unknown client |
| `E206` | error | Unknown OIDC scope (neither built-in nor declared via `client_scope`) |
| `W101` | warning | Unknown attribute in a block — includes Levenshtein *"did you mean `...`?"* suggestion |
| `W102` | warning | Unknown protocol mapper flag or option |
| `W202` | warning | Public (`: spa`) client defines a `secret` |
| `W203` | warning | `service_account_roles` set while `service_accounts = false` |
| `W204` | warning | IdP maps users to a `builtin.realm-management.*` group with `allow_admin_role_mapping = false` |
| `W205` | warning | Realm enables `verify_email = true` without an `smtp { ... }` block |
| `I204` | info | Automatically enabled `allowAdminRoleMapping = "true"` on an intra-instance IdP |

## LSP Quick Fixes

In VS Code (via `realmspec lsp`), diagnostics `W203`, `W205`, and `E206` offer one-click **Code Actions**:
- `W203`: inserts `service_accounts = true` into the client block.
- `W205`: inserts a ready-to-fill `smtp { ... }` skeleton into the realm.
- `E206`: declares a stub `client_scope "<name>" { ... }` inside the realm.
