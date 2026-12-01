# realmspec

DSL standalone en **Rust 2024** pensé spécifiquement pour **Keycloak** et compilé vers du **HCL OpenTofu / Terraform** (`keycloak/keycloak ~> 5.x`, un fichier `.gen.tf` par realm).

## Architecture (pensée LSP / VS Code dès la v1)

```text
realmspec/
├── crates/
│   ├── source/       # SourceDb en mémoire (FileId, Span, LineIndex UTF-16) + Diagnostic agnostique
│   ├── syntax/       # Lexer (balanced `hcl { ... }`) + AST spanné + Parser avec error recovery
│   ├── hir/          # Résolution multi-fichiers, SymbolTable, catalogue Keycloak, lints statiques
│   ├── codegen-hcl/  # Générateur HCL déterministe (1 `.gen.tf` par realm + migrations.gen.tf)
│   ├── lsp/          # Serveur LSP 3.17 stdio (`realmspec lsp`) : diagnostics, def/refs, hover, complétion, outline
│   └── cli/          # Binaire `realmspec` (clap derive)
├── editors/
│   └── vscode/       # Extension VS Code (TextMate + injection HCL + client LSP)
└── baseline/
    ├── config/       # Baseline multi-realms complète (`core`, `orbit`, `ledger`) en `.realm`
    └── generated/    # Artefacts `.gen.tf` générés et versionnés pour inspection / OpenTofu
```

## Commandes CLI

```bash
# Vérifier syntaxe + références + lints Keycloak (sortie terminal ou JSON pour CI/LLMs)
cargo run -- check baseline/config
cargo run -- check baseline/config --format json

# Générer un `.gen.tf` par realm (plus providers.gen.tf, variables.gen.tf, migrations.gen.tf)
cargo run -- build baseline/config -o baseline/generated --clean

# Valider le HCL généré avec `tofu` / `terraform` dans un dossier temporaire
cargo run -- verify baseline/config --deny-warnings

# Afficher la référence complète du langage (guide autonome pour humains & LLMs)
cargo run -- doc

# Exporter le schéma live du langage (blocs, attributs, archétypes, authenticators, scopes, lints)
cargo run -- schema
cargo run -- schema --block smtp --format json

# Inspecter les structures internes (AST, HIR, ou table de symboles LSP)
cargo run -- inspect symbols baseline/config

# Formater les fichiers `.realm` (ou vérifier en CI)
cargo run -- fmt baseline/config
cargo run -- fmt --check baseline/config

# Lancer le serveur LSP 3.17 sur stdio (utilisé par editors/vscode)
cargo run -- lsp

# Lancer le serveur MCP stdio pour agents LLM (`realmspec_check`, `realmspec_build`, `realmspec_fmt`, `realmspec_schema`, `realmspec_inspect`)
cargo run -- mcp

# Build / shell via Nix Flake
nix build
nix develop
```

## Ce que `realmspec` vérifie / génère automatiquement

- **Flows d'authentification en arbre** : priorités (`10, 20, 30...`), alias de subflows, `execution_config` et `depends_on` sur les rôles référencés.
- **Archétypes & Mixins clients** : `web`, `spa`, `service`, `broker`, mixins utilisateur (`mcp_callbacks`), déduction auto de `web_origins` depuis `redirect`.
- **Conflits de scopes (`E201`)** : bloque à la compilation si un scope (ex. `offline_access`) est à la fois dans `default_scopes` et `optional_scopes`.
- **Fédération intra-instance (`idp "..." from realm.<src>`)** : crée le client broker côté source, câble le secret généré par Keycloak, dérive les 6 URLs OIDC, ajoute le mapper `groups` si besoin, et active automatiquement `allowAdminRoleMapping = "true"` (`I204`) dès qu'un groupe cible porte `builtin.realm-management.*`.
- **Lookups natifs (`builtin.<client>.<role>`)** : émet automatiquement les blocs `data "keycloak_openid_client"` et `data "keycloak_role"`.
- **Escape hatches complets (`hcl { ... }` / `hcl_resource { ... }`)** :
  - `hcl { ... }` dans `realm`, `client`, `group`, `idp` → attributs et/ou sous-blocs HCL verbatim (`lifecycle {}`, `smtp_server {}`, `security_defenses {}`, expressions ternaires…).
  - `hcl_resource { ... }` dans `realm` ou `hcl in realm.<name> { ... }` au top-level → ressource/bloc HCL complet ajouté dans `<name>.gen.tf`.
  - `hcl { ... }` au top-level → écrit dans `raw.gen.tf` (`output {}`, `locals {}`, `moved {}`, `import {}`).

Voir [docs/LANGUAGE.md](docs/LANGUAGE.md) (et [llms.txt](llms.txt)) pour la référence complète du langage.
