# OPA Policy: Enforce secure pod and container security contexts
package kubernetes.policies.security_context

import future.keywords.contains
import future.keywords.if

deny contains msg if {
  not input.spec.template.spec.securityContext.runAsNonRoot
  not input.spec.template.spec.securityContext.runAsUser
  msg := sprintf(
    "POLICY [security-context]: %v '%v' must set runAsNonRoot: true in pod securityContext.",
    [input.kind, input.metadata.name]
  )
}

deny contains msg if {
  input.spec.template.spec.securityContext.runAsUser == 0
  msg := sprintf(
    "POLICY [security-context]: %v '%v' sets runAsUser: 0 (root). Use a non-zero UID.",
    [input.kind, input.metadata.name]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  not container.securityContext.readOnlyRootFilesystem
  msg := sprintf(
    "POLICY [security-context]: Container '%v' does not set readOnlyRootFilesystem: true.",
    [container.name]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  not container.securityContext.allowPrivilegeEscalation == false
  msg := sprintf(
    "POLICY [security-context]: Container '%v' must explicitly set allowPrivilegeEscalation: false.",
    [container.name]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  cap := container.securityContext.capabilities
  cap.add[_] != "NET_BIND_SERVICE"
  msg := sprintf(
    "POLICY [security-context]: Container '%v' adds capabilities. Only NET_BIND_SERVICE is permitted.",
    [container.name]
  )
}

warn contains msg if {
  not input.spec.template.spec.securityContext.seccompProfile
  msg := sprintf(
    "WARNING [security-context]: %v '%v' has no seccompProfile set. Set RuntimeDefault.",
    [input.kind, input.metadata.name]
  )
}
