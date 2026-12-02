# Introduction

**RealmSpec** is a declarative Domain-Specific Language (DSL) for managing Identity & Access Management (IAM) — starting with **Keycloak** compiled to deterministic **OpenTofu / Terraform HCL** (`keycloak/keycloak ~> 5.x`).

## Why We Built RealmSpec

Keycloak is powerful, but managing a real multi-realm setup in raw OpenTofu/Terraform HCL quickly hits three walls:

1. **Boilerplate explosion**:
   - Every client needs `valid_redirect_uris`, `web_origins` (often manually copied from redirect URIs), PKCE attributes, scope attachments, and protocol mappers.
   - Restricting access per application (so users in a realm can only sign in to apps they were granted) requires ~10 interdependent resources per client: client role, group, group-role attachment, authentication flow, subflows, 6+ authentication executions with manual priority numbers, execution configs, explicit `depends_on`, and client `browser_flow` override.
2. **Late, noisy errors**:
   - Keycloak-specific pitfalls — such as declaring `offline_access` as both a default and optional scope, forgetting `allowAdminRoleMapping = "true"` on an admin-federated IdP, or mistyping an authenticator provider ID — pass `tofu validate` and only fail mid-`tofu apply` (or silently fail to grant admin access at runtime).
3. **Cross-realm coordination**:
   - Intra-instance brokering (letting users from `realm.core` sign into `realm.ledger`) spans two realms: creating a broker client in `core`, wiring its generated secret and 6 OIDC URLs into `ledger`, attaching a `groups` claim mapper on the broker, and mapping upstream claims to target groups.

## How RealmSpec Solves It

RealmSpec introduces a **typed, multi-file compiler** with a clean separation between frontend (syntax + HIR + static lints) and backend (currently `codegen-hcl` emitting one `.gen.tf` file per realm):

- **Concise & readable**: Unified templates (`template realm`, `template client`, `template flow`), compile-time `let` bindings, strongly-typed `var` declarations, client archetypes (`: web`, `: spa`, `: service`, `: broker`, `: saml`), realm `client_secrets`, and `access_gate` cut configuration size by **3–4×**.
- **Static safety**: Cross-file symbol resolution, typed attribute enums with Levenshtein typo suggestions (`W101`), and Keycloak-specific lints catch mistakes before OpenTofu ever touches your server.
- **Zero lock-in**: Balanced-brace `hcl { ... }` and `hcl_resource { ... }` escape hatches let you drop raw HCL anywhere (inside a realm, client, group, IdP, or as a sibling resource), and native `moved {}` / `import {}` blocks let you adopt existing Terraform states without recreating resources.
- **Multi-target ready**: Because RealmSpec compiles `.realm` sources into a strongly-typed Intermediate Representation (HIR), additional backends (e.g., direct Keycloak JSON/Admin API export or other IAM providers) can be added without changing the language core.
