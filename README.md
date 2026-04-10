# 🔐 eks-security-hardening

> Production-grade EKS security: Falco runtime security, OPA Gatekeeper policies,
> Trivy image scanning in CI, CIS Kubernetes benchmark (kube-bench), network policies,
> Pod Security Standards, and least-privilege RBAC.

![Falco](https://img.shields.io/badge/Falco-Runtime_Security-00AEC7?logo=falco)
![OPA](https://img.shields.io/badge/OPA-Gatekeeper-7D3C98)
![Trivy](https://img.shields.io/badge/Trivy-Image_Scanning-1904DA)
![CIS](https://img.shields.io/badge/CIS-Benchmark-E74C3C)
![License](https://img.shields.io/badge/License-MIT-green)

---

## 🏗️ Security Layers

```
┌─────────────────────────────────────────────────────────────────────┐
│                    Defence in Depth — EKS                           │
│                                                                     │
│  Layer 1 — Supply Chain                                             │
│    Trivy scans every image in CI → blocks CRITICAL CVEs             │
│    SBOM generated per image → stored in ECR                         │
│                                                                     │
│  Layer 2 — Admission Control (before pod runs)                      │
│    OPA Gatekeeper → rejects non-compliant manifests                 │
│    Pod Security Admission → enforces restricted/baseline            │
│                                                                     │
│  Layer 3 — Runtime (while pod is running)                           │
│    Falco → detects suspicious behaviour in real time                │
│    Alerts: shell in container, privilege escalation, file writes    │
│                                                                     │
│  Layer 4 — Network                                                  │
│    Network policies → default deny, explicit allow                  │
│    No pod can reach another namespace without permission            │
│                                                                     │
│  Layer 5 — Identity & Access                                        │
│    RBAC → least privilege, no cluster-admin for apps                │
│    IRSA → no static credentials, temporary tokens only             │
│                                                                     │
│  Layer 6 — Cluster Hardening                                        │
│    kube-bench → CIS Kubernetes benchmark compliance                 │
│    EKS secrets encrypted at rest (KMS)                              │
│    GuardDuty EKS threat detection enabled                           │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 📁 Repository Structure

```
eks-security-hardening/
├── falco/
│   ├── rules/          # Custom Falco detection rules
│   ├── config/         # Falco DaemonSet + Helm values
│   └── alerts/         # Falco Sidekick alert routing (Slack/PagerDuty)
├── opa/
│   ├── policies/       # Rego policies (standalone OPA)
│   ├── tests/          # Rego unit tests
│   └── gatekeeper/     # ConstraintTemplates + Constraints for EKS
├── trivy/
│   ├── ci/             # GitHub Actions scan workflows
│   └── policies/       # Custom Trivy misconfiguration policies
├── network-policies/
│   ├── namespaces/     # Per-namespace default-deny + allow rules
│   └── egress/         # Egress control (whitelist external endpoints)
├── pod-security/
│   ├── pss/            # Pod Security Standards profiles
│   └── psa/            # Pod Security Admission labels per namespace
├── rbac/
│   ├── cluster-roles/  # Least-privilege ClusterRoles
│   └── bindings/       # RoleBindings per team/namespace
├── kube-bench/         # CIS benchmark job + expected results
├── irsa/
│   └── policies/       # Scoped IAM policies for IRSA roles
├── terraform/
│   ├── security-groups/ # EKS cluster + node SGs
│   ├── kms/            # KMS keys for EKS secrets encryption
│   └── guardduty/      # GuardDuty EKS threat detection
├── scripts/            # Audit, benchmark, and remediation scripts
└── docs/               # Security runbooks + hardening guide
```

---

## 🚀 Quick Start

```bash
# 1. Apply CIS benchmark and see current score
kubectl apply -f kube-bench/
kubectl logs -l app=kube-bench -n kube-bench

# 2. Install Falco (runtime security)
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco -n falco --create-namespace \
  -f falco/config/values.yaml

# 3. Apply OPA Gatekeeper
kubectl apply -f opa/gatekeeper/

# 4. Apply network policies (default deny all)
kubectl apply -f network-policies/

# 5. Apply Pod Security Admission labels
kubectl apply -f pod-security/psa/

# 6. Run security audit
./scripts/security-audit.sh
```

---

## 📊 Security Posture Dashboard

After deployment, run the audit script to see your current score:

```
=== EKS Security Posture ===
CIS Benchmark      : 89% PASS  (47/53 checks)
OPA Policies       : ENFORCING (12 active constraints)
Falco              : ACTIVE    (23 custom rules loaded)
Network Policies   : ENABLED   (default-deny in 8/8 namespaces)
Pod Security       : ENFORCING (restricted in prod, baseline in dev)
Image Scanning     : BLOCKING  (0 CRITICAL allowed in prod)
RBAC Audit         : 2 WARNINGS (review recommended)
GuardDuty EKS      : ENABLED
```

## 📄 License  MIT
