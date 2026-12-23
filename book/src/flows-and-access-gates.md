# Flows, Flow Templates & Access Gates

Authentication flows are one of the most error-prone parts of Keycloak Terraform configs. RealmSpec replaces flat execution lists and manual priority numbers with a **nested tree syntax**, **parameterized flow templates**, and declarative **`access_gate`** blocks.

## Authentication Flows as Trees

Write flows as readable nested blocks using `required`, `alternative`, `conditional`, and `disabled`:

```realmspec
realm "auth-demo" {
  flow "browser-mfa" {
    required auth.cookie
    alternative auth.idp_redirector
    alternative subflow "forms" {
      required auth.username_password
      conditional subflow "otp" {
        required cond.user_configured
        required auth.otp_form
      }
    }
  }

  flow_bindings {
    browser = flow.browser-mfa
  }
}
```

RealmSpec automatically computes sequential execution priorities (`10`, `20`, `30`…), emits `keycloak_authentication_subflow` / `keycloak_authentication_execution` / `keycloak_authentication_execution_config`, and wires `depends_on` for any referenced roles.

### Built-in Authenticators & Conditions

| DSL Path | Keycloak Provider ID | Parameters |
|---|---|---|
| `auth.cookie` | `auth-cookie` | — |
| `auth.idp_redirector` | `identity-provider-redirector` | `default_provider` (`idp.<alias>`) |
| `auth.username_password` | `auth-username-password-form` | — |
| `auth.otp_form` | `auth-otp-form` | — |
| `auth.deny` | `deny-access-authenticator` | `message` |
| `cond.user_configured` | `conditional-user-configured` | — |
| `cond.user_role` | `conditional-user-role` | `role`, `negate` |
| `cond.user_attribute` | `conditional-user-attribute` | `attribute`, `value`, `regex`, `negate` |

For any other Keycloak authenticator (including custom SPIs), use `raw.<keycloak-authenticator-id>(...)`.

---

## Parameterized `template flow`

A `template flow` is a **compile-time macro** for authentication flows. You define the flow structure once with parameters, and instantiate it anywhere with concrete arguments:

```realmspec
template flow gated(required_role, label) {
  required subflow "auth" {
    alternative auth.cookie
    alternative auth.idp_redirector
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
    required auth.deny(
      message = "Your account does not have access to ${label}. Ask an admin."
    )
  }
}

realm "demo" {
  roles {
    finance-user "Finance app user"
  }

  // Explicit instantiation from a flow template
  flow "finance-browser" from gated(role.finance-user, "Finance")

  flow_bindings {
    browser = flow.finance-browser
  }
}
```

How parameter substitution works:
- Role parameters (`required_role`) are resolved as typed role references (`role.finance-user` or `client.grafana.role.access`), automatically generating Keycloak's `<role>` or `<client_id>.<role>` syntax **and** Terraform `depends_on` on the role resource.
- String parameters (`label`) can be interpolated inside strings via `${label}` (e.g. `"Access denied for ${label}"`).

---

## Per-App Access Control with `access_gate`

By default in Keycloak, **every user in a realm can sign into every client in that realm**. To enforce per-application access (e.g. only users in `apps/grafana` can sign into Grafana), you normally have to maintain ~100 lines of repetitive HCL per application.

`access_gate` automates the entire pattern in **1 line per client**:

```realmspec
var access_gate_enforced: bool = false
var client_secrets: map(secret)

template flow gated(required_role, label) {
  required subflow "auth" {
    alternative auth.cookie
    alternative subflow "forms" {
      required auth.username_password
    }
  }
  conditional subflow "gate" {
    required cond.user_role(role = required_role, negate = true)
    required auth.deny(message = "No access to ${label}.")
  }
}

realm "core" {
  client_secrets = var.client_secrets

  client "grafana" : web {
    redirect = ["https://grafana.acme.example/login/generic_oauth"]
  }

  client "admin-tool" : web {
    redirect = ["https://admin.acme.example/callback"]
  }

  access_gate {
    enforced      = var.access_gate_enforced
    group_prefix  = "apps"
    all_group     = "all"
    flow_template = gated

    gate client.grafana    as "grafana"
    gate client.admin-tool as "admin" label "Admin Console" {
      always  = true
      grouped = false
    }
  }
}
```

### What Each `gate client.<id> as "<app>"` Generates

For `gate client.grafana as "grafana"`, RealmSpec emits:

1. **Client role**: `client.grafana.role.access` (`keycloak_role` scoped to `grafana`).
2. **Per-app group** (unless `{ grouped = false }`): `apps/grafana` (`keycloak_group` under `apps`) with `keycloak_group_roles` granting `client.grafana.role.access`.
3. **Catch-all group** (unless `{ grouped = false }` or `all_group = none`): adds `client.grafana.role.access` to `apps/all` so admins can grant access to all regular apps in one group membership.
4. **Authentication flow**: instantiates `gated-grafana` from `flow_template = gated(client.grafana.role.access, label)`.
5. **Client browser flow binding**: sets `authentication_flow_binding_overrides.browser_id` on `client.grafana`:
   - Controlled by `enforced` (e.g. `var.access_gate_enforced ? flow.id : null` so you can populate `apps/*` groups *before* flipping enforcement on!),
   - Or unconditionally attached when `{ always = true }` is set.
6. **IdP login gate** (only when the realm has an `idp`): Keycloak skips the client's browser flow for a login coming back from an identity provider. RealmSpec therefore also generates a `post-broker-gate` flow, sets it as `post_broker_login_flow_alias` on every IdP of the realm, and marks each gated client with a `gate-<app>` default client scope. `enforced` and `always` apply to it as well.

The generated groups and roles can be referenced like declared ones: `user "carol" { groups = [group.apps.grafana] }`, `map extern.idp.partner.group.ops -> group.apps.grafana`, `roles = [client.grafana.access]`.
