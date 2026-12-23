# RealmSpec

**A Keycloak-native declarative DSL compiled to deterministic OpenTofu / Terraform HCL**, with static Keycloak linting, a built-in LSP 3.17 server, a canonical formatter, and a VS Code extension.

> Written in Rust 2024. Currently targets the `keycloak/keycloak ~> 5.x` OpenTofu/Terraform provider (one `<realm>.gen.tf` file per realm), with a target-agnostic IR designed to support additional backends later.

---

## Why RealmSpec?

Managing Keycloak directly in raw Terraform/OpenTofu HCL gets painful fast:

- **Extreme verbosity**: A single gated client (role + group + group-role binding + browser authentication flow + 6 executions with manual priorities + execution configs + `depends_on` + client flow override) takes **~100 lines of boilerplate HCL** per application.
- **Silent runtime footguns**: Putting `offline_access` in both default and optional scopes, forgetting `allowAdminRoleMapping = "true"` on an admin-federated IdP, setting `verify_email = true` without SMTP, or mistyping a Keycloak authenticator ID only fails *during `tofu apply`* — or silently misbehaves in production.
- **Scattered cross-resource wiring**: Cross-realm identity brokering requires coordinating resources across *two* realms (broker client, generated secret, 6 OIDC URLs, group mappers, and claim mappers).

**RealmSpec fixes this at compile time:**

- **3–4× smaller, readable configs** (`baseline/config/*.realm` = ~350 lines → ~1,200 lines of clean, deterministic HCL across 3 realms).
- **Compile-time Keycloak semantics & lints** (`E201` scope conflicts, `E206` unknown scopes, `W101` typo suggestions, `W202` public client secrets, `W205` missing SMTP, `I204` auto `allowAdminRoleMapping`).
- **100% provider coverage via balanced-brace escape hatches** (`hcl { ... }` and `hcl_resource { ... }`) — you are never blocked when you need a niche or brand-new provider field.
- **Built-in IDE & AI tooling**: `realmspec lsp` + VS Code extension, `realmspec fmt`, `realmspec check --format json`, `realmspec doc`, and `realmspec schema`.

---

## What It Looks Like

```realmspec
var client_secrets: map(secret)

template realm standard {
  enabled          = true
  login_with_email = true
  ssl              = external
  signature        = RS256

  tokens {
    access       = 5m
    session_idle = 14d
    session_max  = 60d
  }
}

// Parameterized authentication flow template (expanded at compile time)
template flow gated(required_role, label) {
  required subflow "auth" {
    alternative auth.cookie
    alternative subflow "forms" {
      required auth.username_password
      conditional subflow "otp" {
        required cond.user_configured
        required auth.otp_form
      }
    }
  }
  conditional subflow "gate" {
    required cond.user_role(role = required_role, negate = true)
    required auth.deny(message = "Access denied for ${label}.")
  }
}

realm "core" : standard {
  display_name   = "Acme SSO"
  client_secrets = var.client_secrets

  roles {
    grafana-admin "Grafana org admin"
  }

  group "infra" {
    group "admins" { roles = [role.grafana-admin] }
  }

  // Archetype `: web` sets confidential + standard_flow + PKCE S256,
  // inherits `secret = var.client_secrets.grafana`, and auto-derives `web_origins`
  client "grafana" : web {
    name           = "Grafana"
    redirect       = ["https://grafana.acme.example/login/generic_oauth"]
    default_scopes -= [web-origins, acr]

    map realm_roles -> claim roles (id, access, userinfo)
  }

  // 1 line generates: client role `access`, group `apps/grafana`,
  // flow `gated-grafana`, execution configs, `depends_on`, and browser_flow binding
  access_gate {
    enforced      = true
    group_prefix  = "apps"
    all_group     = "all"
    flow_template = gated

    gate client.grafana as "grafana"
  }
}
```

Compile it to deterministic OpenTofu HCL:

```bash
realmspec check . --deny-warnings
realmspec build . -o generated --clean
realmspec verify . --deny-warnings
```

This emits `providers.gen.tf`, `variables.gen.tf`, and one `<realm>.gen.tf` file per realm.

---

## Features

| Area | Supported natively |
|---|---|
| **Realms & reuse** | `template realm`, compile-time `let` bindings, strongly-typed `var` (`secret`, `url`, `email`, `map(secret)`), realm `client_secrets`, `tokens` (`5m`, `14d`, `60d`), `themes`, `roles` (incl. `composite`), nested `group`, `default_roles`, `default_groups`, auto `builtin.<client>.<role>` data lookups |
| **Clients & scopes** | Archetypes (`web`, `spa`, `service`, `broker`, `saml`), `template client`, `+=`/`-=` inheritance, auto `web_origins`, typed bare scope symbols, `client_scope`, `extern scope` / `extern claim`, full OIDC mappers (`realm_roles`, `client_roles`, `groups`, `user_attribute`, `user_property`, `hardcoded`, `audience`), `service_account_roles`, `scope_mappings`, typed `authorization` (UMA `resource.*` / `policy.*`) |
| **Flows & gating** | Tree-structured `flow`, parameterized `template flow`, typed `idp.<alias>` redirector refs, `flow_bindings`, `required_action`, `access_gate` (also enforced after an IdP login) |
| **Federation & directory** | Intra-instance `idp from realm.<src>` (auto broker client + secret + 6 OIDC URLs + `I204`), reusable `extern idp <name> : <kind>` contracts (`idp from extern.idp.<name>`, `oidc`, `keycloak_oidc`, `github`, `google`, `gitlab`, `microsoft`, `saml`), `ldap` (`map_attr`, `sync_groups`), `organization`, declarative `user` |
| **Security & ops** | `smtp` (+ `W205`), `password_policy`, `otp_policy`, `brute_force`, `webauthn`, `webauthn_passwordless`, `events`, `user_profile`, `localization` |
| **State & escape hatches** | Native `moved {}` & `import {}`, balanced-brace `hcl { ... }` & `hcl_resource { ... }` |
| **Untrusted policies** | `--confine <realm> --platform <path>` limits the input to the inside of one realm (`E401`) |
| **Tooling** | `realmspec fmt`, `realmspec check [--format json|sarif] [--allow ...]`, `realmspec verify`, `realmspec doc`, `realmspec schema`, `realmspec inspect`, `realmspec lsp` (LSP 3.17 + semantic tokens + quick fixes + rename), VS Code extension (`editors/vscode`) |

---

## Installation

### Prebuilt Binary (Linux & macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/Plawn/realmspec/master/install.sh | sh
```

Prebuilt archives (Linux `x86_64` gnu/musl & `aarch64`, macOS `arm64`/`x86_64`, Windows `x86_64`) + `SHA256SUMS.txt` are published on [GitHub Releases](https://github.com/Plawn/realmspec/releases).

### Cargo / Nix

```bash
# From GitHub via Cargo (Rust 1.85+ / edition 2024)
cargo install --git https://github.com/Plawn/realmspec.git realmspec-cli

# Or via Nix Flakes
nix profile install github:Plawn/realmspec
```

### VS Code Extension

Download `realmspec-vscode-<version>.vsix` from [GitHub Releases](https://github.com/Plawn/realmspec/releases) and install it:

```bash
code --install-extension realmspec-vscode-*.vsix --force
```

Or build from source with Bun:

```bash
cd editors/vscode
bun install && bun run package
code --install-extension realmspec-vscode-*.vsix --force
```

---

## CLI Quick Reference

```bash
realmspec check baseline/config --deny-warnings      # Lint & resolve (`--format text|json|sarif`, `--allow W303`)
realmspec build baseline/config -o out --clean       # Emit deterministic *.gen.tf (one per realm)
realmspec verify baseline/config --deny-warnings     # Compile to temp dir + `tofu validate`
realmspec fmt baseline/config                        # Format .realm files (--check in CI)
realmspec doc                                        # Print full language reference
realmspec schema [--block smtp] [--format json]      # Live typed attribute & lint schema
realmspec inspect symbols baseline/config            # Inspect AST, HIR, or LSP symbol table
realmspec lsp                                        # Start LSP 3.17 server over stdio
```

---

## Architecture

```text
realmspec/
├── crates/
│   ├── source/       # In-memory SourceDb (FileId, Span, UTF-16 LineIndex) & diagnostics
│   ├── syntax/       # Lexer (balanced `hcl {}`), spanned AST, error-recovering parser, formatter
│   ├── hir/          # Multi-file resolution, domain NewTypes, typed AttrSpecs, lints, SymbolTable
│   ├── codegen-hcl/  # Deterministic OpenTofu/Terraform HCL emitter (1 .gen.tf per realm)
│   ├── lsp/          # Embedded LSP 3.17 server (diagnostics, def/refs, hover, completion, semantic tokens, rename, fmt, quick fixes)
│   └── cli/          # `realmspec` CLI binary (clap derive)
├── editors/vscode/   # VS Code extension (TextMate + HCL injection + LSP client)
├── book/             # Human documentation (mdBook)
├── docs/LANGUAGE.md  # Compiler-verified reference for LLMs & authors (also in `llms.txt`)
└── baseline/         # Full multi-realm example (`core`, `orbit`, `ledger`) & generated `.gen.tf`
```

---

## Documentation

- **Human Guide (mdBook)**: `book/` — serve locally with `mdbook serve book` (or `just book-serve`).
- **Single-File Language Reference (LLMs & quick lookup)**: [docs/LANGUAGE.md](docs/LANGUAGE.md) (and [llms.txt](llms.txt), or run `realmspec doc`).
- **Complete Multi-Realm Example**: [baseline/config/](baseline/config/) → [baseline/generated/](baseline/generated/).

## License

[MIT](LICENSE)
