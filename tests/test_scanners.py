"""Unit tests for Kubernetes YAML and repository/ENV/CI secret scanners."""

from app.models.nhi import NHISource, NHIType
from app.scanners.dispatcher import scan_content
from app.scanners.k8s_scanner import scan_k8s_manifest
from app.scanners.secret_scanner import scan_secrets_text, shannon_entropy


def test_k8s_scanner_detects_cluster_admin_service_account_and_secret() -> None:
    manifest = """
apiVersion: v1
kind: ServiceAccount
metadata:
  name: tiller-sa
  namespace: kube-system
  labels:
    owner: platform-sre
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: tiller-cluster-admin
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: tiller-sa
    namespace: kube-system
---
apiVersion: v1
kind: Secret
metadata:
  name: db-credentials
  namespace: prod
type: Opaque
stringData:
  API_TOKEN: supersecretvalue123456
"""
    findings = scan_k8s_manifest(manifest, filename="rbac.yaml")
    assert len(findings) == 2

    sa = next(f for f in findings if f.nhi_type == NHIType.SERVICE_ACCOUNT)
    assert sa.name == "kube-system/tiller-sa"
    assert sa.source == NHISource.KUBERNETES
    assert sa.owner == "platform-sre"
    assert "cluster-admin" in sa.permissions

    sec = next(f for f in findings if f.name == "prod/db-credentials")
    assert sec.is_hardcoded is True
    assert sec.nhi_type == NHIType.OAUTH_TOKEN
    assert sec.secret_preview == "supe****"


def test_k8s_scanner_resolves_custom_role_with_wildcard() -> None:
    manifest = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-admin
  namespace: payments
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: bind-secret-admin
  namespace: payments
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: secret-admin
subjects:
  - kind: ServiceAccount
    name: billing-sa
    namespace: payments
"""
    findings = scan_k8s_manifest(manifest, filename="payments.yaml")
    assert len(findings) == 1
    assert findings[0].name == "payments/billing-sa"
    assert "secrets:*" in findings[0].permissions


def test_secret_scanner_detects_regex_and_high_entropy_and_ignores_placeholders() -> None:
    env_content = """
# Safe placeholders
SAFE_VAR=${{ secrets.MY_TOKEN }}
DB_PASS=changeme

# Hardcoded leaks
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwx
CUSTOM_SIGNING_SECRET=Kx9mP2vQ8zL4nR7wT1yB6cF3hJ5dN0sA
"""
    findings = scan_secrets_text(env_content, filename=".env.prod")
    assert len(findings) == 3

    names = [f.name for f in findings]
    assert any("aws_access_key" in n for n in names)
    assert any("github_pat" in n for n in names)
    assert "CUSTOM_SIGNING_SECRET" in names
    assert all(f.is_hardcoded for f in findings)
    assert all("****" in (f.secret_preview or "") for f in findings)


def test_shannon_entropy_distinguishes_random_from_repetitive() -> None:
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("Kx9mP2vQ8zL4nR7wT1yB6cF3hJ5dN0sA") > 4.0


def test_dispatcher_routes_k8s_and_cicd_files() -> None:
    ci_yaml = """
name: Deploy
jobs:
  deploy:
    steps:
      - run: echo "using key"
        env:
          STRIPE_KEY: sk-live-9876543210abcdefghijklmnop
"""
    scanner_used, findings = scan_content(ci_yaml, filename=".github/workflows/deploy.yml")
    assert scanner_used == "cicd-secret-scanner"
    assert len(findings) == 1
    assert findings[0].source == NHISource.CICD
    assert findings[0].nhi_type == NHIType.API_KEY
