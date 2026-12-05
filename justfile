# Dev shortcuts for realmspec

default:
  @just --list

test:
  cargo test --workspace

check:
  cargo run --quiet -- check baseline/config --deny-warnings

build-baseline:
  cargo run --quiet -- build baseline/config -o baseline/generated --clean

fmt-baseline:
  cargo run --quiet -- fmt baseline/config

tofu-validate:
  cargo run --quiet -- verify baseline/config --deny-warnings
  cargo run --quiet -- verify tests/fixtures/full_coverage --deny-warnings

# Run full E2E apply + zero-drift idempotence check against ephemeral Docker Keycloak 26
e2e-keycloak suite="all":
  cargo build --quiet -p realmspec-cli
  tests/e2e/keycloak-apply.sh {{suite}}

# Generate LCOV test coverage report (`lcov.info`) with cargo-llvm-cov
coverage:
  cargo llvm-cov --workspace --lcov --output-path lcov.info
  cargo llvm-cov report --summary-only

# Generate browsable HTML coverage report in `coverage/`
coverage-html:
  cargo llvm-cov --workspace --html --output-dir coverage

# Run mutation testing on the compiler pipeline (configured in `.config/mutants.toml`)
mutants *args:
  cargo mutants {{args}}

# Build and install both the `realmspec` CLI binary and VS Code extension locally
install: install-cli vscode-install

install-cli:
  cargo install --path crates/cli --force

vscode-package:
  rm -f editors/vscode/realmspec-vscode-*.vsix
  cd editors/vscode && bun install && bun run package

vscode-install: vscode-package
  code --install-extension editors/vscode/realmspec-vscode-*.vsix --force

book:
  mdbook build book

book-serve:
  mdbook serve book --open

# Tag and push a new release (e.g. `just release 0.1.0`) to trigger GitHub Release binaries + VSIX
release version:
  git tag -a "v{{version}}" -m "Release v{{version}}"
  git push origin "v{{version}}"
