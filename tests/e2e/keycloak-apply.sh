#!/usr/bin/env bash
# End-to-end test against a real ephemeral Keycloak container:
#   1. Starts quay.io/keycloak/keycloak (start-dev) on a local port
#   2. Compiles RealmSpec configs (`baseline/config` and/or `tests/fixtures/full_coverage`)
#   3. Runs `tofu init` -> `tofu apply -auto-approve`
#   4. Runs `tofu plan -detailed-exitcode` and asserts exit code 0 (zero drift / idempotent)
#   5. On `baseline`: applies Day-2 update (`access_gate_enforced`: false -> true) and re-asserts zero drift
#   6. On `full_coverage`: runs a real OAuth2 `client_credentials` JWT smoke test verifying claims & roles
#   7. Runs `tofu destroy -auto-approve` and removes the container on exit.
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

if ! command -v curl >/dev/null 2>&1; then
  echo "error: curl not found in PATH" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 not found in PATH" >&2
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

assert_zero_drift() {
  local label="$1"
  echo "--> ${TOFU_BIN} plan -detailed-exitcode (${label})"
  set +e
  "$TOFU_BIN" plan -detailed-exitcode -input=false -no-color
  local plan_rc=$?
  set -e
  if [[ "$plan_rc" -ne 0 ]]; then
    echo "error: ${label} is NOT idempotent (second \`tofu plan\` exited with ${plan_rc})" >&2
    exit 1
  fi
  echo "ok: ${label} applied cleanly with ZERO drift!"
}

verify_full_coverage_jwt() {
  local token_url="http://127.0.0.1:${KEYCLOAK_PORT}/realms/full/protocol/openid-connect/token"
  echo "--> OAuth2 client_credentials JWT smoke test (${token_url})"

  local tmp_body="${WORK_ROOT}/token-response.json"
  local http_code
  http_code="$(curl -sS -o "$tmp_body" -w '%{http_code}' -X POST "$token_url" \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    -d 'grant_type=client_credentials' \
    -d 'client_id=service' \
    -d 'client_secret=service-secret')"

  if [[ "$http_code" -ne 200 ]]; then
    echo "error: expected HTTP 200 from token endpoint, got ${http_code}:" >&2
    cat "$tmp_body" >&2 || true
    exit 1
  fi

  python3 - "$tmp_body" <<'PY'
import base64
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    body = json.load(fh)

token = body.get("access_token")
if not isinstance(token, str) or not token:
    sys.exit("error: missing or empty access_token in token response")

parts = token.split(".")
if len(parts) != 3:
    sys.exit(f"error: access_token is not a 3-part JWT (got {len(parts)} parts)")

payload_b64 = parts[1]
payload_b64 += "=" * (-len(payload_b64) % 4)
payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))

azp = payload.get("azp")
if azp != "service":
    sys.exit(f"error: expected azp=='service', got {azp!r}")

realm_roles = set(payload.get("realm_access", {}).get("roles", []))
for expected in ("admin", "reader", "writer"):
    if expected not in realm_roles:
        sys.exit(
            f"error: expected realm role {expected!r} in realm_access.roles, got {sorted(realm_roles)}"
        )

api_roles = set(payload.get("resource_access", {}).get("api", {}).get("roles", []))
if "access" not in api_roles:
    sys.exit(
        f"error: expected client role 'access' in resource_access.api.roles, got {sorted(api_roles)}"
    )

rm_roles = set(
    payload.get("resource_access", {}).get("realm-management", {}).get("roles", [])
)
if "view-users" not in rm_roles:
    sys.exit(
        f"error: expected builtin role 'view-users' in resource_access.realm-management.roles, got {sorted(rm_roles)}"
    )

print(
    f"ok: JWT verified (azp={azp}, realm_roles={sorted(realm_roles)}, "
    f"api_roles={sorted(api_roles)}, realm_management_roles={sorted(rm_roles)})"
)
PY
}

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

    assert_zero_drift "suite \`${name}\`"

    if [[ "$name" == "baseline" ]]; then
      echo "--> Day-2 update: enabling TF_VAR_access_gate_enforced=true"
      export TF_VAR_access_gate_enforced=true
      "$TOFU_BIN" apply -auto-approve -input=false -no-color
      assert_zero_drift "suite \`${name}\` (day-2 update, access_gate_enforced=true)"
    fi

    if [[ "$name" == "full_coverage" ]]; then
      verify_full_coverage_jwt
    fi

    echo "--> ${TOFU_BIN} destroy -auto-approve"
    "$TOFU_BIN" destroy -auto-approve -input=false -no-color
  )
}

case "$SUITE" in
  baseline)
    run_suite "baseline" "$REPO_ROOT/baseline/config" \
      'TF_VAR_client_secrets={"forge-bot":"e2e-forge","gitea":"e2e-gitea","grafana":"e2e-grafana","portainer":"e2e-portainer","victoriametrics":"e2e-vm","wg-portal":"e2e-wg"}' \
      'TF_VAR_access_gate_enforced=false'
    ;;
  full)
    run_suite "full_coverage" "$REPO_ROOT/tests/fixtures/full_coverage"
    ;;
  all)
    run_suite "baseline" "$REPO_ROOT/baseline/config" \
      'TF_VAR_client_secrets={"forge-bot":"e2e-forge","gitea":"e2e-gitea","grafana":"e2e-grafana","portainer":"e2e-portainer","victoriametrics":"e2e-vm","wg-portal":"e2e-wg"}' \
      'TF_VAR_access_gate_enforced=false'
    run_suite "full_coverage" "$REPO_ROOT/tests/fixtures/full_coverage"
    ;;
  *)
    echo "usage: $0 [baseline|full|all]" >&2
    exit 2
    ;;
esac

echo ""
echo "ALL E2E KEYCLOAK SUITES PASSED!"
