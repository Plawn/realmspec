# AGENTS.md — RealmSpec Engineering Guide

RealmSpec is a Rust 2024 Keycloak-native declarative DSL compiler targeting deterministic OpenTofu / Terraform HCL (`keycloak/keycloak ~> 5.x`), with an embedded LSP 3.17 server, canonical formatter, VS Code extension, and mdBook documentation.

## Workspace Layout

```text
crates/
  source/       SourceDb (FileId, Span, UTF-16 LineIndex), diagnostics, `// realmspec:allow(...)` suppression
  syntax/       Lexer (balanced `hcl {}`), spanned AST, error-recovering parser, `realmspec fmt`
  hir/          Multi-file resolution, domain NewTypes (`ids.rs`), `define_attrs!` (`attrs/`), catalogue, lints, SymbolTable
  codegen-hcl/  Deterministic HCL emitter (1 `<realm>.gen.tf` per realm + providers/variables/migrations/raw)
  lsp/          Embedded LSP 3.17 stdio server (diagnostics, def/refs, hover, completion, semantic tokens, rename, fmt, quick fixes)
  cli/          `realmspec` binary (`build`, `check`, `verify`, `fmt`, `doc`, `schema`, `inspect`, `lsp`)
editors/vscode/ TextMate grammar (with embedded `source.hcl`) + Bun-bundled LSP client
book/           Human documentation (mdBook)
docs/           `LANGUAGE.md` — single-file LLM & author reference (embedded via `realmspec doc`)
baseline/       Anonymized multi-realm example (`core`, `orbit`, `ledger`) & golden `.gen.tf` artifacts
```

## Architectural Invariants

1. **Strongly-typed domain NewTypes**: Always use the NewTypes in `crates/hir/src/ids.rs` (`RealmName`, `ClientId`, `RoleName`, `GroupPath`, `FlowAlias`, `ScopeName`, `IdpAlias`, `VarName`) and `TfAddr` in `crates/codegen-hcl/src/writer.rs` instead of bare `String` keys.
2. **Typed attribute enums (`define_attrs!`)**: Every DSL block's attributes must live in `crates/hir/src/attrs/defs.rs` as a `define_attrs!` enum. Never match on `attr.path.as_dotted().as_str()` inside `crates/hir/src/lower/` — use `match <X>Attr::from_path(&attr.path)` and `self.warn_unknown_attr(...)` so HIR lowering, `W101` Levenshtein suggestions, LSP completion/hover, and `realmspec schema` stay strictly in sync.
3. **Coherent file sizes**: Keep Rust modules modular and focused (~150–650 lines). Split by domain rather than growing monolithic files.
4. **Raw HCL escape hatches**: Always use balanced-brace `hcl { ... }` / `hcl_resource { ... }` (never `<<-HCL` heredocs).
5. **Diagnostic standards**:
   - Every semantic lint (`E2xx`/`W2xx`/`W3xx`/`W4xx`/`I2xx`) must explain *what* happened, *why* Keycloak cares, and provide an actionable `.with_help(...)`.
   - Register every new diagnostic code in `crates/source/src/codes.rs` (`DIAGNOSTIC_CODES`) and document a matching `### <CODE>` section in `book/src/diagnostics.md` so LSP `codeDescription.href` and SARIF `helpUri` links resolve.
6. **Anonymized public baseline**: Never put real private domains or production application names in `baseline/`, tests, or docs. Keep `baseline/generated/*.gen.tf` in sync with `baseline/config/*.realm` (`baseline_e2e` asserts byte-for-byte equality and 0 warnings).
7. **Compiler-verified docs**: Every ```` ```realmspec ```` block in `README.md`, `docs/LANGUAGE.md`, and `book/src/*.md` is compiled in `cargo test` (`schema::tests::language_doc_examples_compile_with_zero_errors_and_zero_warnings`) with 0 errors and 0 warnings.
8. **VS Code extension builds with Bun only**: `editors/vscode` bundles `dist/extension.js` via `bun build` and packages via `bunx @vscode/vsce package --no-dependencies` (no `npm` dependency). Never break Oniguruma compatibility in `syntaxes/realmspec.tmLanguage.json` (avoid variable-length lookbehinds).

## Pre-Commit Verification

Run all checks matching `.github/workflows/ci.yml` before committing:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -- check baseline/config --deny-warnings
cargo run -- fmt --check baseline/config
cargo run -- verify baseline/config --deny-warnings --skip-if-missing
python3 -c 'import json, glob; [json.load(open(p)) for p in glob.glob("editors/vscode/**/*.json", recursive=True)]'
```
