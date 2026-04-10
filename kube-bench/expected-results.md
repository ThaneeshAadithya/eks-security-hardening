# CIS EKS Benchmark — Expected Results

## Target Score: > 85% PASS

Run with:
```bash
kubectl apply -f kube-bench/cis-benchmark-job.yaml
kubectl wait --for=condition=complete job/kube-bench -n kube-bench --timeout=120s
kubectl logs -l app=kube-bench -n kube-bench
```

## Key Checks and Expected Outcomes

| Check ID | Description | Expected | Notes |
|----------|-------------|----------|-------|
| 3.1.1 | Ensure client certificate auth not used for users | PASS | Use OIDC/IAM |
| 3.2.1 | Ensure anonymous auth is disabled | PASS | EKS default |
| 3.2.2 | Ensure basic auth is not used | PASS | EKS default |
| 4.1.1 | Ensure kubelet service file permissions | PASS | AL2 default |
| 4.2.1 | Ensure anonymous auth is disabled | PASS | Set in node class |
| 4.2.2 | Ensure authorization mode is not AlwaysAllow | PASS | EKS default |
| 4.2.6 | Ensure protect-kernel-defaults is set | WARN | EKS managed — cannot set |
| 5.1.1 | Ensure RBAC is enabled | PASS | EKS default |
| 5.1.3 | Minimise wildcard use in Roles | WARN | Review custom roles |
| 5.2.1 | Ensure privileged containers are not admitted | PASS | OPA Gatekeeper |
| 5.2.2 | Ensure host namespaces are not shared | PASS | Network policy |
| 5.3.1 | Ensure network policy is used | PASS | Applied to all namespaces |
| 5.4.1 | Prefer secrets as files over env vars | PASS | Enforced by OPA |
| 5.7.1 | Create administrative boundaries between resources | PASS | Namespace isolation |
| 5.7.3 | Apply seccomp profile to pods | WARN | Check PSA labels |

## Known Exceptions (EKS Managed)

These checks will WARN on EKS because AWS manages the control plane:
- 1.x.x — Master node configuration (not accessible on EKS)
- 4.2.6 — protect-kernel-defaults (EKS AMI manages this)
- 4.2.12 — EventRecordQPS (EKS default)

These are **expected** and documented exceptions.
