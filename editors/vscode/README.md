# RealmSpec VS Code Extension

Extension VS Code / Cursor pour le DSL Keycloak **`realmspec`** (`.realm`).

## Fonctionnalités

- Coloration syntaxique TextMate complète (avec injection `source.hcl` dans `hcl { ... }` et `hcl_resource { ... }`).
- Serveur LSP (`realmspec lsp`) :
  - Diagnostics temps réel (erreurs de syntaxe + lints Keycloak `E1xx`/`E2xx`/`W2xx`/`I204`).
  - **Go to Definition** & **Find All References** (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `var.*`, templates, mixins).
  - **Hover** (doc des rôles, authenticators Keycloak, conversion de durées `14d` → `336h0m0s`, `web_origins` déduites).
  - **Autocomplétion** contextuelle + **Outline** (`documentSymbol`).

## Installation locale

1. Installer le binaire `realmspec` dans ton `PATH` (ou pointer `realmspec.serverPath` vers `target/release/realmspec`) :
   ```bash
   cargo install --path ../.. --bin realmspec
   ```
2. Compiler et packager l'extension :
   ```bash
   cd editors/vscode
   bun install
   bun run package
   code --install-extension realmspec-vscode-0.1.0.vsix
   ```
