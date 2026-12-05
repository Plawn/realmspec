#!/usr/bin/env bash
# End-to-end test against a real ephemeral Keycloak container:
#   1. Starts quay.io/keycloak/keycloak (start-dev) on a local port
#   2. Compiles RealmSpec configs (`baseline/config` and/or `tests/fixtures/full_coverage`)
#   3. Runs `tofu init` -> `tofu apply -auto-approve`
#   4. Runs `tofu plan -detailed-exitcode` and asserts exit code 0 (zero drift / idempotent)
#   5. Runs `tofu destroy -auto-approve` and removes the container on exit.
#
# Usage:
#   tests/e2e/keycloak-apply.sh [baseline|full|all]
set -euo pipefail

SUITE="${1:-all}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KEYCLOAK_IMAGE="${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.5}"
KEYCLOAK_PORT="${KEYCLOAK_PORT:-18080}"
CONTAINER_NAME="realmspec-e2e-kc-$$"
TOFU_BIN="${TOFU_BIN:-tofu}"
REALMSPEC_BIN="${REALMSPEC_BIN:-}"

if [[ -z "$REALMSPEC_BIN" ]]; then
  if [[ -x "$REPO_ROOT/target/debug/realmspec" ]]; then
    REALMSPEC_BIN="$REPO_ROOT/target/debug/realmspec"
  elif command -v realmspec >/dev/null 2>&1; then
    REALMSPEC_BIN="$(command -v realmspec)"
  else
    echo "error: realmspec binary not found (build with \`cargo build\` or set REALMSPEC_BIN)" >&2
    exit 1
  fi
fi

if ! command -v "$TOFU_BIN" >/dev/null 2>&1; then
  echo "error: OpenTofu (\`$TOFU_BIN\`) not found in PATH" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker not found in PATH" >&2
  exit 1
fi

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/realmspec-e2e.XXXXXX")"

# Mount a minimal stub for `acme-theme` (referenced by baseline/config) so baseline
# applies unmodified against a stock Keycloak image.
mkdir -p "${WORK_ROOT}/themes/acme-theme/login" \
         "${WORK_ROOT}/themes/acme-theme/account" \
         "${WORK_ROOT}/themes/acme-theme/email"
printf 'parent=keycloak.v2\n' > "${WORK_ROOT}/themes/acme-theme/login/theme.properties"
printf 'parent=keycloak.v3\n' > "${WORK_ROOT}/themes/acme-theme/account/theme.properties"
printf 'parent=base\n' > "${WORK_ROOT}/themes/acme-theme/email/theme.properties"
chmod -R a+rX "${WORK_ROOT}/themes"

cleanup() {
  local status=$?
  echo "==> Cleaning up container ${CONTAINER_NAME} and ${WORK_ROOT}"
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK_ROOT"
  exit "$status"
}
trap cleanup EXIT

echo "==> Starting ephemeral Keycloak (${KEYCLOAK_IMAGE}) on http://127.0.0.1:${KEYCLOAK_PORT}"
docker run -d --rm \
  --name "$CONTAINER_NAME" \
  -p "127.0.0.1:${KEYCLOAK_PORT}:8080" \
  -v "${WORK_ROOT}/themes:/opt/keycloak/themes:ro" \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin \
  -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  -e KC_HTTP_ENABLED=true \
  -e KC_HEALTH_ENABLED=true \
  "$KEYCLOAK_IMAGE" \
  start-dev >/dev/null

echo "==> Waiting for Keycloak to become ready..."
READY=0
for attempt in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:${KEYCLOAK_PORT}/realms/master" >/dev/null 2>&1; then
    READY=1
    break
  fi
  if ! docker ps --format '{{.Names}}' | grep -qx "$CONTAINER_NAME"; then
    echo "error: Keycloak container exited prematurely:" >&2
    docker logs "$CONTAINER_NAME" >&2 || true
    exit 1
  fi
  sleep 1
done

if [[ "$READY" -ne 1 ]]; then
  echo "error: Keycloak did not become ready within 90s:" >&2
  docker logs "$CONTAINER_NAME" >&2 || true
  exit 1
fi
echo "==> Keycloak is ready!"

run_suite() {
  local name="$1"
  local cfg_dir="$2"
  shift 2
  local tf_dir="${WORK_ROOT}/${name}"
  mkdir -p "$tf_dir"

  echo ""
  echo "=================================================================="
  echo "==> Suite: ${name} (${cfg_dir})"
  echo "=================================================================="

  "$REALMSPEC_BIN" check "$cfg_dir" --deny-warnings
  "$REALMSPEC_BIN" build "$cfg_dir" -o "$tf_dir" --clean

  # Override local backend path (if any) to keep state inside temp dir
  if grep -q 'backend "local"' "${tf_dir}/providers.gen.tf"; then
    sed -i 's|path = .*|path = "terraform.tfstate"|' "${tf_dir}/providers.gen.tf"
  fi

  (
    cd "$tf_dir"
    export TF_IN_AUTOMATION=1
    export TF_VAR_keycloak_url="http://127.0.0.1:${KEYCLOAK_PORT}"
    export TF_VAR_admin_username="admin"
    export TF_VAR_admin_password="admin"
    for kv in "$@"; do
      export "$kv"
    done

    echo "--> ${TOFU_BIN} init"
    "$TOFU_BIN" init -input=false -no-color

    echo "--> ${TOFU_BIN} validate"
    "$TOFU_BIN" validate -no-color

    echo "--> ${TOFU_BIN} apply -auto-approve"
    "$TOFU_BIN" apply -auto-approve -input=false -no-color

    echo "--> ${TOFU_BIN} plan -detailed-exitcode (asserting zero drift / idempotence)"
    set +e
    "$TOFU_BIN" plan -detailed-exitcode -input=false -no-color
    plan_rc=$?
    set -e
    if [[ "$plan_rc" -ne 0 ]]; then
      echo "error: suite \`${name}\` is NOT idempotent (second \`tofu plan\` exited with ${plan_rc})" >&2
      exit 1
    fi
    echo "ok: suite \`${name}\` applied cleanly with ZERO drift!"

    echo "--> ${TOFU_BIN} destroy -auto-approve"
    "$TOFU_BIN" destroy -auto-approve -input=false -no-color
  )
}

case "$SUITE" in
  baseline)
    run_suite "baseline" "$REPO_ROOT/baseline/config" \
      'TF_VAR_client_secrets={"forge-bot":"e2e-forge","gitea":"e2e-gitea","grafana":"e2e-grafana","portainer":"e2e-portainer","victoriametrics":"e2e-vm","wg-portal":"e2e-wg"}' \
      'TF_VAR_access_gate_enforced=true'
    ;;
  full)
    run_suite "full_coverage" "$REPO_ROOT/tests/fixtures/full_coverage"
    ;;
  all)
    run_suite "baseline" "$REPO_ROOT/baseline/config" \
      'TF_VAR_client_secrets={"forge-bot":"e2e-forge","gitea":"e2e-gitea","grafana":"e2e-grafana","portainer":"e2e-portainer","victoriametrics":"e2e-vm","wg-portal":"e2e-wg"}' \
      'TF_VAR_access_gate_enforced=true'
    run_suite "full_coverage" "$REPO_ROOT/tests/fixtures/full_coverage"
    ;;
  *)
    echo "usage: $0 [baseline|full|all]" >&2
    exit 2
    ;;
esac

echo ""
echo "ALL E2E KEYCLOAK SUITES PASSED!"
