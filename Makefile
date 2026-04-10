.PHONY: help audit opa-test deploy-falco deploy-gatekeeper benchmark

help:
	@echo "Targets:"
	@echo "  audit              Full security posture audit"
	@echo "  opa-test           Run OPA unit tests"
	@echo "  opa-check          Check all manifests against OPA policies"
	@echo "  deploy-falco       Install Falco via Helm"
	@echo "  deploy-gatekeeper  Apply OPA Gatekeeper constraints"
	@echo "  network-policies   Apply default-deny to all namespaces"
	@echo "  psa-labels         Apply Pod Security Admission labels"
	@echo "  benchmark          Run kube-bench CIS scan"

audit:
	./scripts/security-audit.sh

opa-test:
	opa test opa/policies/ opa/tests/ -v

opa-check:
	./scripts/opa-check.sh

deploy-falco:
	helm repo add falcosecurity https://falcosecurity.github.io/charts && helm repo update
	kubectl create namespace falco --dry-run=client -o yaml | kubectl apply -f -
	kubectl create configmap falco-custom-rules \
	  --from-file=falco/rules/custom-rules.yaml \
	  -n falco --dry-run=client -o yaml | kubectl apply -f -
	helm upgrade --install falco falcosecurity/falco -n falco \
	  -f falco/config/values.yaml --wait

deploy-gatekeeper:
	kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/release-3.14/deploy/gatekeeper.yaml
	sleep 30
	kubectl apply -f opa/gatekeeper/constraint-templates.yaml
	sleep 10
	kubectl apply -f opa/gatekeeper/constraints.yaml

network-policies:
	kubectl apply -f network-policies/namespaces/
	kubectl apply -f network-policies/egress/

psa-labels:
	kubectl apply -f pod-security/psa/

benchmark:
	kubectl create namespace kube-bench --dry-run=client -o yaml | kubectl apply -f -
	kubectl apply -f kube-bench/cis-benchmark-job.yaml
	kubectl wait --for=condition=complete job/kube-bench -n kube-bench --timeout=180s
	kubectl logs -l job-name=kube-bench -n kube-bench
