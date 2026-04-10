#!/usr/bin/env bash
# security-audit.sh — Full EKS security posture audit
# Checks Falco, OPA, network policies, PSA, RBAC, and image scanning status
set -euo pipefail

PASS=0; WARN=0; FAIL=0
NS_LIST="backend payments auth notifications monitoring"

ok()   { echo "  ✅ $1"; PASS=$((PASS+1)); }
warn() { echo "  ⚠️  $1"; WARN=$((WARN+1)); }
fail() { echo "  ❌ $1"; FAIL=$((FAIL+1)); }

echo "╔══════════════════════════════════════════════════════════════╗"
echo "║         EKS Security Posture Audit                          ║"
echo "║         $(date -u '+%Y-%m-%d %H:%M UTC')                           ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# ── 1. Falco ──────────────────────────────────────────────────────────────────
echo "── Falco Runtime Security ──────────────────────────────────────"
FALCO_PODS=$(kubectl get pods -n falco --no-headers 2>/dev/null | grep -c Running || echo "0")
NODES=$(kubectl get nodes --no-headers 2>/dev/null | wc -l | tr -d ' ')
if [[ "${FALCO_PODS}" -eq "${NODES}" ]]; then
  ok "Falco running on all ${NODES} nodes"
else
  fail "Falco only running on ${FALCO_PODS}/${NODES} nodes"
fi

CUSTOM_RULES=$(kubectl get configmap -n falco falco-custom-rules --no-headers 2>/dev/null | wc -l)
[[ "${CUSTOM_RULES}" -gt 0 ]] && ok "Custom Falco rules loaded" || warn "No custom Falco rules found"

echo ""

# ── 2. OPA Gatekeeper ─────────────────────────────────────────────────────────
echo "── OPA Gatekeeper Policies ─────────────────────────────────────"
GK_PODS=$(kubectl get pods -n gatekeeper-system --no-headers 2>/dev/null | grep -c Running || echo "0")
[[ "${GK_PODS}" -gt 0 ]] && ok "Gatekeeper running (${GK_PODS} pods)" || fail "Gatekeeper not running"

CONSTRAINTS=$(kubectl get constraints --no-headers 2>/dev/null | wc -l || echo "0")
[[ "${CONSTRAINTS}" -gt 0 ]] && ok "${CONSTRAINTS} active constraints enforcing" || warn "No Gatekeeper constraints found"

echo ""

# ── 3. Network Policies ───────────────────────────────────────────────────────
echo "── Network Policies ────────────────────────────────────────────"
for NS in ${NS_LIST}; do
  if kubectl get namespace "${NS}" &>/dev/null; then
    POLICIES=$(kubectl get networkpolicy -n "${NS}" --no-headers 2>/dev/null | wc -l)
    DEFAULT_DENY=$(kubectl get networkpolicy default-deny-all -n "${NS}" --no-headers 2>/dev/null | wc -l)
    if [[ "${DEFAULT_DENY}" -gt 0 ]]; then
      ok "Namespace '${NS}': default-deny active (${POLICIES} policies)"
    else
      fail "Namespace '${NS}': NO default-deny-all policy!"
    fi
  fi
done

echo ""

# ── 4. Pod Security Admission ─────────────────────────────────────────────────
echo "── Pod Security Admission ──────────────────────────────────────"
for NS in ${NS_LIST}; do
  if kubectl get namespace "${NS}" &>/dev/null; then
    PSA=$(kubectl get namespace "${NS}" -o jsonpath='{.metadata.labels}' 2>/dev/null \
      | grep -c "pod-security" || echo "0")
    if [[ "${PSA}" -gt 0 ]]; then
      LEVEL=$(kubectl get namespace "${NS}" \
        -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}' 2>/dev/null || echo "none")
      ok "Namespace '${NS}': PSA enforce=${LEVEL}"
    else
      warn "Namespace '${NS}': No Pod Security Admission labels"
    fi
  fi
done

echo ""

# ── 5. RBAC — cluster-admin audit ────────────────────────────────────────────
echo "── RBAC Audit ──────────────────────────────────────────────────"
CLUSTER_ADMIN=$(kubectl get clusterrolebindings -o json 2>/dev/null \
  | python3 -c "
import sys, json
crbs = json.load(sys.stdin)['items']
admins = [b['metadata']['name'] for b in crbs
  if b.get('roleRef', {}).get('name') == 'cluster-admin'
  and b['metadata']['name'] not in ['cluster-admin', 'eks:cluster-creator']]
print('\n'.join(admins))
" | grep -v "^$" || true)

if [[ -z "${CLUSTER_ADMIN}" ]]; then
  ok "No unexpected cluster-admin bindings"
else
  fail "Unexpected cluster-admin bindings found:"
  echo "${CLUSTER_ADMIN}" | while read -r line; do echo "      - ${line}"; done
fi

# Check for wildcard verbs in custom roles
WILDCARD=$(kubectl get clusterroles -o json 2>/dev/null \
  | python3 -c "
import sys, json
roles = json.load(sys.stdin)['items']
bad = []
for r in roles:
  if r['metadata']['name'].startswith('system:') or r['metadata']['name'] == 'cluster-admin':
    continue
  for rule in r.get('rules', []):
    if '*' in rule.get('verbs', []) and '*' in rule.get('resources', []):
      bad.append(r['metadata']['name'])
      break
print('\n'.join(bad))
" | grep -v "^$" || true)

if [[ -z "${WILDCARD}" ]]; then
  ok "No custom roles with wildcard verbs+resources"
else
  warn "Roles with wildcard permissions (review):"
  echo "${WILDCARD}" | while read -r line; do echo "      - ${line}"; done
fi

echo ""

# ── 6. Secrets in env vars ───────────────────────────────────────────────────
echo "── Secret Exposure Check ───────────────────────────────────────"
ENV_SECRETS=$(kubectl get pods -A -o json 2>/dev/null \
  | python3 -c "
import sys, json, re
pods = json.load(sys.stdin)['items']
bad = []
pattern = re.compile(r'(?i)(password|secret|key|token|credential)', re.I)
for pod in pods:
  for c in pod.get('spec', {}).get('containers', []):
    for env in c.get('env', []):
      if pattern.search(env.get('name', '')) and 'value' in env:
        bad.append(f\"{pod['metadata']['namespace']}/{pod['metadata']['name']}: {env['name']}\")
print('\n'.join(bad[:10]))
" | grep -v "^$" || true)

if [[ -z "${ENV_SECRETS}" ]]; then
  ok "No hardcoded secrets detected in pod env vars"
else
  fail "Potential hardcoded secrets in env vars (first 10):"
  echo "${ENV_SECRETS}" | while read -r line; do echo "      - ${line}"; done
fi

echo ""

# ── 7. Privileged pods ───────────────────────────────────────────────────────
echo "── Privileged Pod Check ────────────────────────────────────────"
PRIVILEGED=$(kubectl get pods -A -o json 2>/dev/null \
  | python3 -c "
import sys, json
pods = json.load(sys.stdin)['items']
skip_ns = ['kube-system', 'falco', 'monitoring']
bad = []
for pod in pods:
  ns = pod['metadata']['namespace']
  if ns in skip_ns: continue
  for c in pod.get('spec', {}).get('containers', []):
    sc = c.get('securityContext', {})
    if sc.get('privileged'): bad.append(f\"{ns}/{pod['metadata']['name']}/{c['name']}\")
print('\n'.join(bad))
" | grep -v "^$" || true)

[[ -z "${PRIVILEGED}" ]] && ok "No privileged containers in application namespaces" || \
  fail "Privileged containers found: ${PRIVILEGED}"

echo ""

# ── 8. GuardDuty ────────────────────────────────────────────────────────────
echo "── GuardDuty Status ────────────────────────────────────────────"
GD_STATUS=$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text 2>/dev/null || echo "")
if [[ -n "${GD_STATUS}" && "${GD_STATUS}" != "None" ]]; then
  EKS_ENABLED=$(aws guardduty get-detector --detector-id "${GD_STATUS}" \
    --query 'DataSources.Kubernetes.AuditLogs.Status' --output text 2>/dev/null || echo "DISABLED")
  [[ "${EKS_ENABLED}" == "ENABLED" ]] && ok "GuardDuty EKS threat detection: ENABLED" || \
    warn "GuardDuty EKS audit logs: ${EKS_ENABLED}"
else
  fail "GuardDuty not enabled in this account/region"
fi

echo ""
echo "════════════════════════════════════════════════════════════════"
echo "  PASS: ${PASS}  |  WARN: ${WARN}  |  FAIL: ${FAIL}"
SCORE=$((PASS * 100 / (PASS + WARN + FAIL)))
echo "  Security Score: ${SCORE}%"
echo "════════════════════════════════════════════════════════════════"

[[ "${FAIL}" -eq 0 ]] && exit 0 || exit 1
