# OPA Policy: No privileged containers, no hostPID/hostNetwork, no host paths
package kubernetes.policies.no_privileged

import future.keywords.contains
import future.keywords.if

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  container.securityContext.privileged == true
  msg := sprintf(
    "POLICY [no-privileged]: Container '%v' in %v '%v' runs as privileged. This is not permitted.",
    [container.name, input.kind, input.metadata.name]
  )
}

deny contains msg if {
  input.spec.template.spec.hostPID == true
  msg := sprintf(
    "POLICY [no-privileged]: %v '%v' uses hostPID which allows reading host process credentials.",
    [input.kind, input.metadata.name]
  )
}

deny contains msg if {
  input.spec.template.spec.hostNetwork == true
  msg := sprintf(
    "POLICY [no-privileged]: %v '%v' uses hostNetwork which bypasses network policies.",
    [input.kind, input.metadata.name]
  )
}

deny contains msg if {
  input.spec.template.spec.hostIPC == true
  msg := sprintf(
    "POLICY [no-privileged]: %v '%v' uses hostIPC.",
    [input.kind, input.metadata.name]
  )
}

deny contains msg if {
  volume := input.spec.template.spec.volumes[_]
  volume.hostPath
  not startswith(volume.hostPath.path, "/var/log")
  msg := sprintf(
    "POLICY [no-privileged]: %v '%v' mounts hostPath '%v'. Only /var/log is permitted.",
    [input.kind, input.metadata.name, volume.hostPath.path]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  container.securityContext.allowPrivilegeEscalation == true
  msg := sprintf(
    "POLICY [no-privileged]: Container '%v' allows privilege escalation.",
    [container.name]
  )
}
