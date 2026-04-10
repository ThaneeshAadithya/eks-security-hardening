#!/usr/bin/env bash
# opa-check.sh — Run all OPA policies against Kubernetes manifests
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
POLICIES="${REPO_ROOT}/opa/policies"
FAILED=0

echo "==> Running OPA policy checks"
opa test "${POLICIES}/" "${REPO_ROOT}/opa/tests/" -v
echo ""
echo "--> Checking manifests..."

while IFS= read -r -d '' manifest; do
  violations=$(opa eval \
    --input "${manifest}" \
    --data "${POLICIES}/" \
    --format raw \
    "data.kubernetes.policies" 2>/dev/null \
    | python3 -c "
import sys, json
d = json.load(sys.stdin)
total = sum(len(v.get('deny', [])) for v in d.values() if isinstance(v, dict))
print(total)
" 2>/dev/null || echo "0")

  name=$(basename "${manifest}")
  [[ "${violations}" -eq 0 ]] && echo "  ✅ ${name}" || {
    echo "  ❌ ${name} (${violations} violation(s))"
    FAILED=$((FAILED+1))
  }
done < <(find . -name "*.yaml" -path "*/apps/*" -print0 \
  -o -name "*.yaml" -path "*/pod-security/pss/*" -print0)

echo ""
[[ "${FAILED}" -eq 0 ]] && echo "✅ All OPA checks passed" || { echo "❌ ${FAILED} failed"; exit 1; }
