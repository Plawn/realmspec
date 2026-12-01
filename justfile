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

install:
  cargo install --path crates/cli --force

vscode-package:
  cd editors/vscode && bun install && bun run package

vscode-install: vscode-package
  code --install-extension editors/vscode/realmspec-vscode-*.vsix --force

book:
  mdbook build book

book-serve:
  mdbook serve book --open
