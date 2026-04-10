# OPA unit tests — run with: opa test opa/policies/ opa/tests/ -v
package kubernetes.policies_test

import data.kubernetes.policies.no_privileged.deny as priv_deny
import data.kubernetes.policies.require_resources.deny as res_deny
import data.kubernetes.policies.approved_registries.deny as reg_deny
import data.kubernetes.policies.security_context.deny as sec_deny

# Helper: compliant deployment base
compliant_deployment := {
  "kind": "Deployment",
  "metadata": {"name": "test-app", "namespace": "backend", "labels": {"app": "test", "environment": "prod", "owner": "team-a", "team": "platform"}},
  "spec": {
    "template": {
      "metadata": {"labels": {"app": "test", "environment": "prod", "owner": "team-a", "team": "platform"}},
      "spec": {
        "securityContext": {"runAsNonRoot": true, "runAsUser": 1000},
        "hostPID": false, "hostNetwork": false, "hostIPC": false,
        "containers": [{
          "name": "app",
          "image": "ECR_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com/myapp:v1.2.3",
          "resources": {
            "requests": {"cpu": "100m", "memory": "128Mi"},
            "limits": {"cpu": "500m", "memory": "512Mi"}
          },
          "securityContext": {
            "privileged": false,
            "readOnlyRootFilesystem": true,
            "allowPrivilegeEscalation": false,
            "runAsNonRoot": true,
            "capabilities": {"drop": ["ALL"]}
          }
        }]
      }
    }
  }
}

# ── PASS: compliant deployment has no violations ──────────────────────────────
test_compliant_deployment_passes if {
  count(priv_deny) == 0 with input as compliant_deployment
  count(res_deny) == 0 with input as compliant_deployment
  count(reg_deny) == 0 with input as compliant_deployment
  count(sec_deny) == 0 with input as compliant_deployment
}

# ── FAIL: privileged container ────────────────────────────────────────────────
test_deny_privileged_container if {
  bad := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/privileged", "value": true}])
  count(priv_deny) > 0 with input as bad
}

# ── FAIL: hostPID ─────────────────────────────────────────────────────────────
test_deny_host_pid if {
  bad := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/hostPID", "value": true}])
  count(priv_deny) > 0 with input as bad
}

# ── FAIL: no memory limit ─────────────────────────────────────────────────────
test_deny_no_memory_limit if {
  bad := {"kind": "Deployment", "metadata": {"name": "x", "namespace": "y"},
    "spec": {"template": {"metadata": {"labels": {}}, "spec": {"securityContext": {},
      "containers": [{"name": "app", "image": "ECR_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com/x:v1",
        "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "500m"}},
        "securityContext": {"privileged": false, "readOnlyRootFilesystem": true, "allowPrivilegeEscalation": false}}]}}}}
  count(res_deny) > 0 with input as bad
}

# ── FAIL: unapproved registry ─────────────────────────────────────────────────
test_deny_unapproved_registry if {
  bad := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "docker.io/someuser/myapp:v1"}])
  count(reg_deny) > 0 with input as bad
}

# ── FAIL: latest tag ──────────────────────────────────────────────────────────
test_deny_latest_tag if {
  bad := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "ECR_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com/myapp:latest"}])
  count(reg_deny) > 0 with input as bad
}

# ── FAIL: running as root ─────────────────────────────────────────────────────
test_deny_running_as_root if {
  bad := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/securityContext/runAsUser", "value": 0}])
  count(sec_deny) > 0 with input as bad
}

# ── FAIL: writable root filesystem ───────────────────────────────────────────
test_deny_writable_root_fs if {
  bad := json.patch(compliant_deployment, [{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/readOnlyRootFilesystem", "value": false}])
  count(sec_deny) > 0 with input as bad
}
