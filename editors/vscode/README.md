# RealmSpec VS Code Extension

Extension VS Code / Cursor pour le DSL Keycloak **`realmspec`** (`.realm`).

## Fonctionnalités

- Coloration syntaxique TextMate complète (avec injection `source.hcl` dans `hcl { ... }` et `hcl_resource { ... }`).
- Serveur LSP 3.17 (`realmspec lsp`) :
  - Diagnostics temps réel (erreurs de syntaxe + lints Keycloak `E1xx`–`E2xx`, `W1xx`–`W4xx`, `I204` + liens `codeDescription` + quick fixes).
  - **Go to Definition**, **Find All References** & **Rename (`F2`)** (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `idp.*`, `extern.idp.*`, `resource.*`, `policy.*`, `var.*`, `let.*`, `template`s).
  - **Hover** (doc des rôles/attributs, aperçu des constantes `let`, authenticators Keycloak, conversion de durées `14d` → `336h0m0s`, `web_origins` déduites).
  - **Autocomplétion** contextuelle, **Semantic Tokens**, **Format on Save** (`realmspec fmt`) & **Outline** (`documentSymbol`).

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
   code --install-extension realmspec-vscode-*.vsix --force
   ```
