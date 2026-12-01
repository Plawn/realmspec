# Security, Operations & Escape Hatches

## Realm Hardening, SMTP, Events, User Profile & Localization

```realmspec
var "smtp_password" {
  type      = string
  sensitive = true
}

realm "hardened" {
  verify_email = true

  smtp {
    host      = "smtp.acme.example"
    port      = 587
    from      = "noreply@acme.example"
    from_name = "Acme Auth"
    starttls  = true
    username  = "mailer"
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
    type      = "totp"
    algorithm = "HmacSHA256"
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
    rp_entity_name = "Acme"
    rp_id          = "auth.acme.example"
  }

  events {
    enabled             = true
    expiration          = 30d
    admin_events        = true
    admin_details       = true
    enabled_event_types = ["LOGIN", "LOGIN_ERROR", "LOGOUT"]
  }

  required_action "CONFIGURE_TOTP" {
    name     = "Configure OTP"
    enabled  = true
    default  = true
    priority = 10
  }

  user_profile {
    unmanaged_attribute_policy = "ADMIN_EDIT"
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
}
```

## Zero-Downtime State Migrations (`moved` & `import`)

Adopting RealmSpec on an existing OpenTofu/Terraform state never requires recreating resources:

```realmspec
# Top-level migrations go into `migrations.gen.tf`
moved {
  from = keycloak_realm.old_core
  to   = keycloak_realm.core
}

import {
  to = keycloak_realm.core
  id = "core"
}

realm "core" {
  # Realm-scoped migration emitted directly in `core.gen.tf`
  moved {
    from = keycloak_role.old_admin
    to   = keycloak_role.core__role__admin
  }
}
```

## Raw HCL Escape Hatches (`hcl {}` & `hcl_resource {}`)

Whenever you need a raw Terraform block (`lifecycle`, `output`, `locals`, or a newly-released provider attribute), RealmSpec captures balanced braces verbatim without heredocs:

```realmspec
# Top-level `hcl {}` -> `raw.gen.tf`
hcl {
  locals {
    managed_by = "realmspec"
  }
}

realm "core" {
  # Injected inside `resource "keycloak_realm" "core" { ... }`
  hcl {
    lifecycle {
      prevent_destroy = true
    }
  }

  # Sibling resource inside `core.gen.tf`
  hcl_resource {
    resource "keycloak_realm_keystore_rsa_generated" "core_rsa" {
      name     = "rsa-generated"
      realm_id = keycloak_realm.core.id
    }
  }
}

# Top-level block targeting a specific realm's `.gen.tf`
hcl in realm.core {
  output "core_realm_id" {
    value = keycloak_realm.core.id
  }
}
```
