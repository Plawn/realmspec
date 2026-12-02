# Core Concepts

## Multi-File Workspace

When you point `realmspec` at a directory, it recursively loads every `*.realm` file in sorted order into a **single workspace**. You don't need explicit `import` statements:

- Put shared `provider`, `var`, `let`, `extern idp`/`extern scope`/`extern claim`, and `template realm` / `template client` / `template flow` declarations in `globals.realm`.
- Put each realm in its own file (`core.realm`, `orbit.realm`, `ledger.realm`).
- Cross-realm references like `idp from realm.core` resolve automatically across files.

## Typed Reference Paths

Instead of stringly-typed Terraform resource addresses, RealmSpec uses semantic paths verified at compile time (`E103` on broken refs):

| Path | Resolves to |
|---|---|
| `var.<name>` | Strongly-typed input variable (`var <name>: <type>`) |
| `let.<name>` | Compile-time constant (`let <name> = <expr>`, top-level or realm-scoped) |
| `role.<name>` | Realm role in the current realm |
| `client.<id>` | Client in the current realm |
| `client.<id>.role.<name>` | Client-scoped role in the current realm |
| `group.<path>` | Group (nested groups use dots: `group.infra.admins`) |
| `flow.<alias>` | Authentication flow in the current realm |
| `idp.<alias>` | Identity Provider in the current realm (e.g. `auth.idp_redirector`) |
| `resource.<name>` / `policy.<name>` | Client UMA authorization resource / `role_policy` |
| `builtin.<client>.<role>` | Built-in Keycloak role (auto-emits `data` blocks) |
| `realm.<name>` | Another realm in the workspace |
| `realm.<name>.client.<id>` | Client in another realm (for `broker_client`) |
| `realm.<name>.group.<path>` | Group in another realm (for cross-realm IdP rules) |
| `extern.idp.<name>` | External IdP contract declared via `extern idp <name>` |
| `extern.idp.<name>.group.<path>` | Group declared inside `extern idp <name>` (for external IdP rules) |
| `auth.<name>` / `cond.<name>` | Built-in Keycloak flow authenticator or condition |

## Human-Friendly Durations

Write durations naturally: `30s`, `5m`, `12h`, `14d`, `60d`.

RealmSpec converts them automatically to whatever the target provider field expects:
- Realm token lifespans (`tokens { session_idle = 14d }`) → Go duration string `"336h0m0s"`.
- Numeric-second fields (`otp_policy.period`, `brute_force.*`, `events.expiration`) → integer seconds (`30`, `60`, `2592000`).

## Inheritance: `=`, `+=` & `-=`

Templates (`template realm`, `template client`) and client archetypes (`: spa`, `: web`, `: service`, `: broker`) are composed left-to-right:

- `=` **replaces** the inherited value.
- `+=` **appends** to inherited lists (e.g. `redirect += [...]`, `origins += [...]`, `default_scopes += [...]`).
- `-=` **removes** elements from inherited lists (e.g. `default_scopes -= [web-origins, acr]`).

```realmspec
template client local_dev {
  redirect += ["http://localhost:3000/*"]
}

realm "dev" {
  client "portal" : spa, local_dev {
    redirect       += ["https://portal.acme.example/*"]
    default_scopes -= [web-origins, acr]
  }
}
```

## Values, Strong Types & External Symbols

- **Comments**: `//` and `///` doc comments (compiled to `description` on `var` declarations)
- **Identifiers**: letters, digits, `_`, and `-` (hyphens work cleanly: `grafana-admin`, `wg-portal`)
- **Special literal**: `none` (clears `theme = none`, disables `pkce = none`, or skips `all_group = none`)
- **Expressions**: `var.client_secrets.grafana`, `var.partner_secret != ""`, `!a && b`
- **Strong variable types**: `secret`, `url`, `email`, `duration`, `string`, `bool`, `number`, `any`, `map(secret)`, `list(string)`, `set(string)`, `object({ host = string, port = number })` — statically checked and compiled to OpenTofu `sensitive` + `validation` blocks.
- **External contracts & symbols**: declare reusable external IdPs with `extern idp partner : keycloak_oidc { issuer = "...", scope ..., claim ... { ... }, group "..." }` (consumed via `idp from extern.idp.partner`), or standalone `extern scope` / `extern claim` symbols so every provider, scope, claim, and group stays statically typed across the symbol graph.

## Compile-Time Constants (`let`)

Factor out repeated domains, URLs, redirect lists, maps, or durations with `let` at top level (workspace-global) or inside a `realm` / `template realm` (realm-scoped, shadowing globals):

```realmspec
/// Primary base domain
let domain = "acme.example"
let local_ports = [
  "http://localhost:5173/*",
  "http://127.0.0.1:5173/*",
]
let hosts = {
  portal = "https://portal.${let.domain}",
}

realm "core" {
  let title    = "Acme (${let.domain})"
  display_name = let.title

  client "portal" : spa {
    root_url = let.hosts.portal
    redirect = ["${let.hosts.portal}/*"]
    redirect += let.local_ports
  }
}
```

Because `let` bindings are evaluated purely at compile time:
- They never pollute `variables.gen.tf` with spurious OpenTofu `variable` or `locals` blocks.
- Automatic `web_origins` derivation and static security lints (`W301`, `W302`, `W308`) inspect the resolved values directly.
- Unused `let` bindings trigger `W402`, cyclic `let` references trigger `E112`, and LSP navigation, hover, completion (`let.` / `${let.`), and rename work across expressions and string interpolations.
