# EKS Security Hardening Guide

## Security Layer Overview

### Layer 1 — Supply Chain (Trivy)
Every image built in CI is scanned before push to ECR.
CRITICAL CVEs block the push. Results appear in GitHub Security tab.

```bash
# Manually scan any image
trivy image ECR_REGISTRY/myapp:v1.2.3 --severity CRITICAL,HIGH
```

### Layer 2 — Admission Control (OPA Gatekeeper)
Every manifest submitted to the API server is evaluated against constraints.
Non-compliant manifests are REJECTED before any pods are created.

```bash
# Check current constraint violations
kubectl get constraints -o json | python3 -c "
import sys, json
constraints = json.load(sys.stdin)['items']
for c in constraints:
  violations = c.get('status', {}).get('totalViolations', 0)
  if violations: print(f\"{c['metadata']['name']}: {violations} violations\")
"
```

### Layer 3 — Runtime Security (Falco)
Falco runs as a DaemonSet and watches every syscall on every node.
Alerts are sent to Slack (#security-alerts) and PagerDuty for CRITICAL events.

```bash
# View live Falco alerts
kubectl logs -n falco -l app.kubernetes.io/name=falco -f | grep -i critical

# Check Falco is running on all nodes
kubectl get pods -n falco -o wide
```

### Layer 4 — Network Policies
Every namespace has a default-deny-all policy. Only explicitly allowed traffic passes.

```bash
# Verify default-deny is applied
kubectl get networkpolicy -A | grep default-deny

# Test connectivity (should fail)
kubectl run test --image=busybox --restart=Never --rm -it \
  -n backend -- wget -T5 http://payments.payments.svc.cluster.local
```

### Layer 5 — Pod Security Standards
PSA enforces security context requirements at the namespace level.
Pods violating the standard are rejected before they start.

```bash
# Check PSA labels on namespaces
kubectl get namespaces -o json | python3 -c "
import sys, json
ns = json.load(sys.stdin)['items']
for n in ns:
  labels = n.get('metadata', {}).get('labels', {})
  psa = {k: v for k, v in labels.items() if 'pod-security' in k}
  if psa: print(f\"{n['metadata']['name']}: {psa}\")
"
```

## Common Security Mistakes to Avoid

| Mistake | Risk | Fix |
|---------|------|-----|
| No default-deny NetworkPolicy | Any pod can reach any pod | Apply default-deny-all first |
| Secrets in env vars | Exposed in logs, kubectl describe | Use volume mounts |
| latest image tag | Cannot audit what's running | Pin to SHA digest |
| runAsRoot: true | Container escape is easier | runAsNonRoot: true |
| No resource limits | Noisy neighbour, OOM cascade | Always set limits |
| cluster-admin for apps | Full cluster compromise | Namespace-scoped roles only |
| hostPID/hostNetwork | Can see host processes/network | Never in application pods |

## Incident Response — Security Events

If Falco fires a CRITICAL alert:
1. Identify the pod: `kubectl get pod POD -n NS -o yaml`
2. Capture logs: `kubectl logs POD -n NS --previous > /tmp/incident-logs.txt`
3. Isolate the pod (add NetworkPolicy to deny all traffic)
4. Preserve evidence before deleting
5. Follow security runbook: `docs/security-incident-runbook.md`
