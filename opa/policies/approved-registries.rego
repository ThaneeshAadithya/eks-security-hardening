# OPA Policy: Images must come from approved registries only
package kubernetes.policies.approved_registries

import future.keywords.contains
import future.keywords.if
import future.keywords.in

approved_registries := {
  "ECR_ACCOUNT_ID.dkr.ecr.us-east-1.amazonaws.com",
  "registry.k8s.io",
  "public.ecr.aws",
  "quay.io/prometheus",
  "docker.io/grafana"
}

is_approved(image) if {
  some registry in approved_registries
  startswith(image, registry)
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  not is_approved(container.image)
  msg := sprintf(
    "POLICY [approved-registries]: Container '%v' uses unapproved image '%v'. Only ECR and approved public registries are allowed.",
    [container.name, container.image]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  endswith(container.image, ":latest")
  msg := sprintf(
    "POLICY [approved-registries]: Container '%v' uses ':latest' tag. Pin to a specific digest or version tag.",
    [container.name]
  )
}

deny contains msg if {
  container := input.spec.template.spec.containers[_]
  not contains(container.image, ":")
  msg := sprintf(
    "POLICY [approved-registries]: Container '%v' image '%v' has no tag. Images must be pinned.",
    [container.name, container.image]
  )
}
