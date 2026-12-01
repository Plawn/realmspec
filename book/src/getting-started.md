# Installation & Quickstart

## 1. Install `realmspec`

### Prebuilt Binary (Linux & macOS)

```bash
curl -fsSL https://raw.githubusercontent.com/Plawn/realmspec/master/install.sh | sh
```

Or download an archive directly (including Windows `.zip` and the VS Code `.vsix`) from [GitHub Releases](https://github.com/Plawn/realmspec/releases).

### With Cargo (Rust 1.85+ / edition 2024)

```bash
cargo install --git https://github.com/Plawn/realmspec.git realmspec-cli
```

### With Nix Flakes

```bash
nix profile install github:Plawn/realmspec
```

Or try it without installing:

```bash
nix run github:Plawn/realmspec -- --help
```

## 2. Create Your First Project

Create a directory `iam/` with `main.realm`:

```realmspec
provider keycloak {
  required_version = ">= 1.11"
  version          = "~> 5.10"
  url              = var.keycloak_url
  realm            = "master"
  client_id        = "admin-cli"
  username         = var.admin_username
  password         = var.admin_password
}

var "keycloak_url" {
  type    = string
  default = "https://auth.acme.example"
}

var "admin_username" {
  type = string
}

var "admin_password" {
  type      = string
  sensitive = true
}

var "client_secrets" {
  type      = "map(string)"
  sensitive = true
}

realm "core" {
  display_name     = "Acme SSO"
  login_with_email = true
  ssl              = external

  tokens {
    access       = 5m
    session_idle = 14d
    session_max  = 60d
  }

  roles {
    admin "Platform administrator"
  }

  group "admins" {
    roles = [role.admin]
  }

  client "grafana" : web {
    name           = "Grafana"
    secret         = var.client_secrets["grafana"]
    redirect       = ["https://grafana.acme.example/login/generic_oauth"]
    default_scopes = ["roles", "profile", "email"]

    map realm_roles -> claim "roles" (id, access, userinfo)
  }
}
```

## 3. Check, Format, Build & Verify

```bash
# Canonical formatting (comments & `hcl {}` preserved)
realmspec fmt iam/

# Static validation & Keycloak lints
realmspec check iam/ --deny-warnings

# Compile to deterministic OpenTofu HCL (one .gen.tf per realm)
realmspec build iam/ -o generated/ --clean

# Optional: compile to a temp dir and run `tofu init -backend=false && tofu validate`
realmspec verify iam/ --deny-warnings
```

`generated/` now contains:
- `providers.gen.tf`
- `variables.gen.tf`
- `core.gen.tf`

Every generated file starts with a header reminding readers not to edit it by hand, and output ordering is 100% deterministic (`BTreeMap`-backed) for clean `git diff` and `tofu plan` reviews.
