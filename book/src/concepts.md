# Core Concepts

## Multi-File Workspace

When you point `realmspec` at a directory, it recursively loads every `*.realm` file in sorted order into a **single workspace**. You don't need explicit `import` statements:

- Put shared `provider`, `var`, `template realm`, `mixin client`, and `flow template` declarations in `globals.realm`.
- Put each realm in its own file (`core.realm`, `orbit.realm`, `ledger.realm`).
- Cross-realm references like `idp "core" from realm.core` resolve automatically across files.

## Typed Reference Paths

Instead of stringly-typed Terraform resource addresses, RealmSpec uses semantic paths verified at compile time (`E103` on broken refs):

| Path | Resolves to |
|---|---|
| `var.<name>` | Input variable declared via `var "<name>"` |
| `role.<name>` | Realm role in the current realm |
| `client.<id>` | Client in the current realm |
| `client.<id>.role.<name>` | Client-scoped role in the current realm |
| `group.<path>` | Group (nested groups use dots: `group.infra.admins`) |
| `flow.<alias>` | Authentication flow in the current realm |
| `builtin.<client>.<role>` | Built-in Keycloak role (auto-emits `data` blocks) |
| `realm.<name>` | Another realm in the workspace |
| `realm.<name>.group.<path>` | Group in another realm (for cross-realm IdP rules) |
| `auth.<name>` / `cond.<name>` | Built-in Keycloak flow authenticator or condition |

## Human-Friendly Durations

Write durations naturally: `30s`, `5m`, `12h`, `14d`, `60d`.

RealmSpec converts them automatically to whatever the target provider field expects:
- Realm token lifespans (`tokens { session_idle = 14d }`) → Go duration string `"336h0m0s"`.
- Numeric-second fields (`otp_policy.period`, `brute_force.*`, `events.expiration`) → integer seconds (`30`, `60`, `2592000`).

## Inheritance: `=` vs `+=`

Templates (`template realm`), archetypes (`: spa`, `: web`, `: service`, `: broker`), and mixins (`mixin client`) are composed left-to-right:

- `=` **replaces** the inherited value.
- `+=` **appends** to inherited lists (e.g. `redirect += [...]`, `origins += [...]`, `default_scopes += [...]`).

```realmspec
mixin client local_dev {
  redirect += ["http://localhost:3000/*"]
}

realm "dev" {
  client "portal" : spa, local_dev {
    redirect += ["https://portal.acme.example/*"]
  }
}
```

## Values & Expressions

- **Comments**: `#` or `//`
- **Identifiers**: letters, digits, `_`, and `-` (hyphens work cleanly: `grafana-admin`, `wg-portal`)
- **Special literal**: `none` (clears `theme = none`, disables `pkce = none`, or skips `all_group = none`)
- **HCL expressions**: `var.client_secrets["grafana"]`, `var.partner_secret != ""`, `!a && b`
- **Variable types**: native HCL type expressions work unquoted — `string`, `bool`, `number`, `any`, `map(string)`, `list(string)`, `set(string)`, `object({ host = string, port = number })`.
