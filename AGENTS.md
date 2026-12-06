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

1. **Strongly-typed domain NewTypes**: Always use the NewTypes in `crates/hir/src/ids.rs` (`RealmName`, `ClientId`, `RoleName`, `GroupPath`, `FlowAlias`, `ScopeName`, `IdpAlias`, `VarName`, `TfAddr`) instead of bare `String` keys.
2. **Typed enums over `&str` for closed sets (parse, don't validate)**: Never model closed sets (block kinds, client archetypes, IdP kinds, sync modes, mapper sources, attribute names/types, etc.) as bare `&str`/`String` or `match s { "smtp" | ... }` inside HIR, LSP, or CLI. Parse `&str` once at lexer/CLI boundaries into strongly-typed enums (`BlockKind`, `ClientArchetype`, `IdpKind`, `SyncMode`, `AttrId`, `<X>Attr::from_path(...)`) and carry enums everywhere internally so `rustc` enforces exhaustiveness and keeps HIR lowering, `W101` suggestions, LSP completion/hover/semantic tokens, and `realmspec schema` strictly in sync. Every DSL block's attributes must live in `crates/hir/src/attrs/defs.rs` as a `define_attrs!` enum with an `AttrType`.
3. **Idiomatic standard Rust traits**: Implement `std::fmt::Display`, `From`/`Into`, `TryFrom`/`FromStr`, or return `Cow<'static, str>` directly on domain types rather than writing free `format_x() -> String` helpers full of repeated `.to_string()` arms.
4. **Ecosystem crates before hand-rolled plumbing**: Before reimplementing generic infrastructure (protocol types/framing, CLI parsing, diagnostic rendering, edit distances, etc.), prefer standard, well-maintained crates (`clap`, `serde`, `lsp-types`, `lsp-server`, `ariadne`, `strsim`, etc.) unless domain constraints (like balanced `hcl {}` lexing) genuinely require custom code.
5. **Refactor over accretion (Single Source of Truth)**: Whenever a structural refactor is clearly coherent — e.g. replacing parallel `match` tables with a declarative macro (`define_blocks!`/`define_attrs!`), collapsing identical AST variants behind a tag enum, moving shared catalogues/helpers to a single owner, or extending the parser/AST instead of adding text heuristics — propose and execute the clean refactor rather than stacking local patches.
6. **Coherent file sizes**: Keep Rust modules modular and focused (~150–650 lines). Split by domain rather than growing monolithic files.
7. **Raw HCL escape hatches**: Always use balanced-brace `hcl { ... }` / `hcl_resource { ... }` (never `<<-HCL` heredocs).
8. **Diagnostic standards**:
   - Every semantic lint (`E2xx`/`W2xx`/`W3xx`/`W4xx`/`I2xx`) must explain *what* happened, *why* Keycloak cares, and provide an actionable `.with_help(...)`.
   - Register every new diagnostic code in `crates/source/src/codes.rs` (`DIAGNOSTIC_CODES`) and document a matching `### <CODE>` section in `book/src/diagnostics.md` so LSP `codeDescription.href` and SARIF `helpUri` links resolve.
9. **Anonymized public baseline**: Never put real private domains or production application names in `baseline/`, tests, or docs. Keep `baseline/generated/*.gen.tf` in sync with `baseline/config/*.realm` (`baseline_e2e` asserts byte-for-byte equality and 0 warnings).
10. **Compiler-verified docs**: Every ```` ```realmspec ```` block in `README.md`, `docs/LANGUAGE.md`, and `book/src/*.md` is compiled in `cargo test` (`schema::tests::language_doc_examples_compile_with_zero_errors_and_zero_warnings`) with 0 errors and 0 warnings.
11. **VS Code extension builds with Bun only**: `editors/vscode` bundles `dist/extension.js` via `bun build` and packages via `bunx @vscode/vsce package --no-dependencies` (no `npm` dependency). Never break Oniguruma compatibility in `syntaxes/realmspec.tmLanguage.json` (avoid variable-length lookbehinds).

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
