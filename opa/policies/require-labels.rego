# OPA Policy: Required labels on all Kubernetes resources
# Every workload must have: app, environment, owner, team
package kubernetes.policies.require_labels

import future.keywords.contains
import future.keywords.if
import future.keywords.in

required_labels := {"app", "environment", "owner", "team"}

workload_kinds := {
  "Deployment", "StatefulSet", "DaemonSet",
  "Job", "CronJob", "ReplicaSet"
}

deny contains msg if {
  input.kind in workload_kinds
  existing := {k | input.metadata.labels[k]}
  missing  := required_labels - existing
  count(missing) > 0
  msg := sprintf(
    "POLICY [require-labels]: %v '%v' in namespace '%v' is missing required labels: %v",
    [input.kind, input.metadata.name, input.metadata.namespace, missing]
  )
}

deny contains msg if {
  input.kind in workload_kinds
  existing := {k | input.spec.template.metadata.labels[k]}
  missing  := required_labels - existing
  count(missing) > 0
  msg := sprintf(
    "POLICY [require-labels]: %v '%v' pod template is missing required labels: %v",
    [input.kind, input.metadata.name, missing]
  )
}
