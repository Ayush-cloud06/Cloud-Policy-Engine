#!/usr/bin/env bash
# Plans both fixtures with mock credentials and checks the policies against them:
#   insecure -> decision "fail" and every line of expected-findings.txt reported
#   secure   -> decision "pass" with no active findings
# A gate that has never been shown to fail proves nothing, so this runs in CI.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OPA="${OPA:-opa}"
TERRAFORM="${TERRAFORM:-terraform}"
OUT="${OUT:-$ROOT/output}"
INIT_ARGS=(-input=false)
[[ -n "${TF_PLUGIN_DIR:-}" ]] && INIT_ARGS+=("-plugin-dir=$TF_PLUGIN_DIR")

plan() {
  local name="$1" dir="$ROOT/fixtures/terraform/$1"
  "$TERRAFORM" -chdir="$dir" init "${INIT_ARGS[@]}" >/dev/null
  "$TERRAFORM" -chdir="$dir" plan -input=false -refresh=false -lock=false -out="$OUT/$name.tfplan" >/dev/null
  "$TERRAFORM" -chdir="$dir" show -json "$OUT/$name.tfplan" >"$OUT/$name.plan.json"
}

evaluate() {
  local name="$1" code=0
  python3 "$ROOT/scripts/evaluate.py" "$OUT/$name.plan.json" --out "$OUT/$name" --opa "$OPA" >/dev/null || code=$?
  [[ $code -le 2 ]] || { echo "FAIL: $name evaluation errored (exit $code)"; exit 1; }
}

mkdir -p "$OUT"
status=0

plan insecure
evaluate insecure
decision=$(jq -r .decision "$OUT/insecure/report.json")
[[ "$decision" == "fail" ]] || { echo "FAIL: insecure fixture decision is $decision, expected fail"; status=1; }
while read -r rule resource; do
  [[ -z "$rule" || "$rule" == \#* ]] && continue
  if ! jq -e --arg r "$rule" --arg a "$resource" \
      'any(.findings[]; .id == $r and .resource == $a)' "$OUT/insecure/report.json" >/dev/null; then
    echo "FAIL: expected $rule on $resource, not reported"
    status=1
  fi
done <"$ROOT/fixtures/terraform/insecure/expected-findings.txt"

plan secure
evaluate secure
decision=$(jq -r .decision "$OUT/secure/report.json")
active=$(jq '.findings | length' "$OUT/secure/report.json")
if [[ "$decision" != "pass" || "$active" != "0" ]]; then
  echo "FAIL: secure fixture decision is $decision with $active active findings, expected pass with 0"
  jq -r '.findings[] | "  \(.id) \(.resource)"' "$OUT/secure/report.json"
  status=1
fi

[[ $status -eq 0 ]] && echo "OK: insecure fixture fails with all $(grep -cv '^#' "$ROOT/fixtures/terraform/insecure/expected-findings.txt") expected findings; secure fixture passes"
exit $status
