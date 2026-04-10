# OPA Policy: All containers must have CPU and memory requests + limits
package kubernetes.policies.require_resources

import future.keywords.contains
import future.keywords.if

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  not container.resources.limits.memory
  msg := sprintf(
    "POLICY [require-resources]: Container '%v' has no memory limit. Set resources.limits.memory.",
    [container.name]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  not container.resources.limits.cpu
  msg := sprintf(
    "POLICY [require-resources]: Container '%v' has no CPU limit. Set resources.limits.cpu.",
    [container.name]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  not container.resources.requests.memory
  msg := sprintf(
    "POLICY [require-resources]: Container '%v' has no memory request. Set resources.requests.memory.",
    [container.name]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  not container.resources.requests.cpu
  msg := sprintf(
    "POLICY [require-resources]: Container '%v' has no CPU request. Set resources.requests.cpu.",
    [container.name]
  )
}
