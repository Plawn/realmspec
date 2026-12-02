# Editor (LSP / VS Code) & LLM Tooling

## Language Server (`realmspec lsp`)

`realmspec lsp` embeds a full **LSP 3.17** server over stdio backed directly by the compiler's `SourceDb`, parser, and HIR `SymbolTable`:

- **Real-time diagnostics** across all `.realm` files in your workspace.
- **Go to Definition**, **Find All References**, and **Rename Symbol** (`F2`).
- **Hover**: symbol descriptions, derived `web_origins` on clients, resolved `let` previews, typed attribute documentation (from `AttrSpec`), duration expansion (`14d` → `336h0m0s`), client archetypes, built-in scopes, and flow authenticators.
- **Context-aware completion**: knows which block you are inside (`client`, `smtp`, `idp`, `realm`, `authorization`, `password_policy`, etc.), plus `role.`, `client.`, `group.`, `flow.`, `idp.`, `extern.idp.`, `resource.`, `policy.`, `var.`, `let.`, `auth.`, `:`, `idp from`, and bare scope/claim symbols.
- **Semantic tokens** (`textDocument/semanticTokens/full`): distinct highlighting for definitions, references, typed attributes, durations, `builtin.*`, and `auth.*`.
- **Format on save** (`realmspec fmt`) & **Quick fixes** (`W101`, `W202`, `W203`, `W205`, `E206`, `I204`).

## VS Code Extension (Local & Remote-SSH)

The extension in `editors/vscode/` provides a TextMate grammar with embedded `source.hcl` highlighting inside `hcl { ... }` / `hcl_resource { ... }` blocks, and declares `"extensionKind": ["workspace"]` so **Remote-SSH** automatically runs it on the remote host where `realmspec` is installed.

```bash
cd editors/vscode
bun install && bun run package
code --install-extension realmspec-vscode-*.vsix --force
```

If VS Code Remote-SSH does not include `~/.cargo/bin` in its non-interactive `PATH`, set `"realmspec.serverPath"` in **Remote [SSH]** settings:

```json
{
  "realmspec.serverPath": "/home/<user>/.cargo/bin/realmspec"
}
```

## First-Class LLM Support

RealmSpec is designed so AI coding agents can learn and write valid `.realm` files with zero guesswork:

- **`docs/LANGUAGE.md` & `llms.txt`**: concise, compiler-verified reference (every runnable example is compiled in `cargo test` with 0 errors and 0 warnings).
- **`realmspec doc`**: prints `docs/LANGUAGE.md` directly from the installed binary — no internet or repo checkout needed.
- **`realmspec schema [--block <name>] [--format json|markdown]`**: emits the live typed attribute table, archetypes, authenticators, scopes, and lint codes.
- **`realmspec check <path> --format json`**: structured diagnostics with exact 1-based file/line/column ranges and typo suggestions (also supports `--format sarif` and `--allow`).
