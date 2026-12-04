"""Realistic demo data generator (28 NHIs across GitHub, Kubernetes, Vault, CI/CD)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.engine.risk_engine import apply_risk_assessment
from app.models.database import SessionLocal, init_db
from app.models.nhi import AuditLog, NHISource, NHIType, NonHumanIdentity


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def build_demo_nhi_specs(now: datetime | None = None) -> list[dict]:
    """Return 28 realistic NHI specifications spanning all sources, types, and risk levels."""
    ref = now or _utcnow()

    return [
        # --- Kubernetes (7) ---
        {
            "name": "kube-system/legacy-helm-tiller",
            "nhi_type": NHIType.SERVICE_ACCOUNT.value,
            "source": NHISource.KUBERNETES.value,
            "owner": None,
            "permissions": ["cluster-admin", "*"],
            "created_at": ref - timedelta(days=540),
            "last_used_at": ref - timedelta(days=180),
            "expires_at": None,
            "is_hardcoded": False,
            "source_location": "k8s/kube-system/tiller-rbac.yaml",
            "secret_preview": "sa_k8s****91a0",
        },
        {
            "name": "prod-payments/billing-worker-sa",
            "nhi_type": NHIType.SERVICE_ACCOUNT.value,
            "source": NHISource.KUBERNETES.value,
            "owner": "team-payments",
            "permissions": ["read:secrets", "write:pods"],
            "created_at": ref - timedelta(days=60),
            "last_used_at": ref - timedelta(days=1),
            "expires_at": ref + timedelta(days=30),
            "is_hardcoded": False,
            "source_location": "k8s/prod-payments/billing-sa.yaml",
            "secret_preview": "sa_k8s****3b21",
        },
        {
            "name": "ingress-nginx/wildcard-tls-cert",
            "nhi_type": NHIType.TLS_CERT.value,
            "source": NHISource.KUBERNETES.value,
            "owner": "platform-sre",
            "permissions": ["tls:terminate"],
            "created_at": ref - timedelta(days=400),
            "last_used_at": ref - timedelta(hours=2),
            "expires_at": ref + timedelta(days=400),
            "is_hardcoded": True,
            "source_location": "k8s/ingress/wildcard-secret.yaml",
            "secret_preview": "LS0t****LS0t",
        },
        {
            "name": "monitoring/prometheus-scraper-sa",
            "nhi_type": NHIType.SERVICE_ACCOUNT.value,
            "source": NHISource.KUBERNETES.value,
            "owner": "observability-team",
            "permissions": ["read-only"],
            "created_at": ref - timedelta(days=45),
            "last_used_at": ref - timedelta(minutes=15),
            "expires_at": ref + timedelta(days=45),
            "is_hardcoded": False,
            "source_location": "k8s/monitoring/prometheus-sa.yaml",
            "secret_preview": "sa_k8s****88fe",
        },
        {
            "name": "argocd/argocd-application-controller",
            "nhi_type": NHIType.SERVICE_ACCOUNT.value,
            "source": NHISource.KUBERNETES.value,
            "owner": "devops-platform",
            "permissions": ["cluster-admin"],
            "created_at": ref - timedelta(days=200),
            "last_used_at": ref - timedelta(days=2),
            "expires_at": None,
            "is_hardcoded": False,
            "source_location": "k8s/argocd/controller-crb.yaml",
            "secret_preview": "sa_k8s****44cd",
        },
        {
            "name": "staging/debug-ssh-bastion-key",
            "nhi_type": NHIType.SSH_KEY.value,
            "source": NHISource.KUBERNETES.value,
            "owner": None,
            "permissions": ["admin", "ssh:connect"],
            "created_at": ref - timedelta(days=310),
            "last_used_at": ref - timedelta(days=125),
            "expires_at": None,
            "is_hardcoded": True,
            "source_location": "k8s/staging/bastion-secret.yaml",
            "secret_preview": "-----****KEY-----",
        },
        {
            "name": "prod-auth/oidc-gateway-cert",
            "nhi_type": NHIType.TLS_CERT.value,
            "source": NHISource.KUBERNETES.value,
            "owner": "iam-core",
            "permissions": ["tls:sign"],
            "created_at": ref - timedelta(days=20),
            "last_used_at": ref - timedelta(hours=1),
            "expires_at": ref + timedelta(days=70),
            "is_hardcoded": False,
            "source_location": "k8s/prod-auth/oidc-cert.yaml",
            "secret_preview": "cert****77aa",
        },
        # --- GitHub (7) ---
        {
            "name": "org/core-backend-deploy-pat",
            "nhi_type": NHIType.OAUTH_TOKEN.value,
            "source": NHISource.GITHUB.value,
            "owner": "alice.ivanova",
            "permissions": ["admin", "repo:write"],
            "created_at": ref - timedelta(days=420),
            "last_used_at": ref - timedelta(days=5),
            "expires_at": None,
            "is_hardcoded": True,
            "source_location": "github.com/acme/core-api/.env.prod",
            "secret_preview": "ghp_****91f2",
        },
        {
            "name": "org/renovate-bot-token",
            "nhi_type": NHIType.OAUTH_TOKEN.value,
            "source": NHISource.GITHUB.value,
            "owner": "platform-sre",
            "permissions": ["repo:pull_request", "read:packages"],
            "created_at": ref - timedelta(days=30),
            "last_used_at": ref - timedelta(hours=6),
            "expires_at": ref + timedelta(days=60),
            "is_hardcoded": False,
            "source_location": "github.com/acme/settings/apps/renovate",
            "secret_preview": "ghs_****40bc",
        },
        {
            "name": "repo/ml-pipeline-aws-key",
            "nhi_type": NHIType.API_KEY.value,
            "source": NHISource.GITHUB.value,
            "owner": None,
            "permissions": ["write:all", "aws:s3:*"],
            "created_at": ref - timedelta(days=280),
            "last_used_at": ref - timedelta(days=110),
            "expires_at": None,
            "is_hardcoded": True,
            "source_location": "github.com/acme/ml-train/config/aws.json",
            "secret_preview": "AKIA****7X9Q",
        },
        {
            "name": "org/docs-preview-oauth",
            "nhi_type": NHIType.OAUTH_TOKEN.value,
            "source": NHISource.GITHUB.value,
            "owner": "devrel-team",
            "permissions": ["read-only"],
            "created_at": ref - timedelta(days=15),
            "last_used_at": ref - timedelta(days=1),
            "expires_at": ref + timedelta(days=75),
            "is_hardcoded": False,
            "source_location": "github.com/acme/docs-site",
            "secret_preview": "gho_****21de",
        },
        {
            "name": "repo/legacy-etl-ssh-deploy",
            "nhi_type": NHIType.SSH_KEY.value,
            "source": NHISource.GITHUB.value,
            "owner": None,
            "permissions": ["read:repo"],
            "created_at": ref - timedelta(days=600),
            "last_used_at": ref - timedelta(days=240),
            "expires_at": None,
            "is_hardcoded": False,
            "source_location": "github.com/acme/legacy-etl/deploy-keys",
            "secret_preview": "ssh-****8812",
        },
        {
            "name": "repo/stripe-webhook-secret",
            "nhi_type": NHIType.API_KEY.value,
            "source": NHISource.GITHUB.value,
            "owner": "team-payments",
            "permissions": ["write:webhooks"],
            "created_at": ref - timedelta(days=100),
            "last_used_at": ref - timedelta(days=3),
            "expires_at": None,
            "is_hardcoded": True,
            "source_location": "github.com/acme/checkout/tests/.env",
            "secret_preview": "sk_l****9901",
        },
        {
            "name": "org/security-scanner-ro",
            "nhi_type": NHIType.OAUTH_TOKEN.value,
            "source": NHISource.GITHUB.value,
            "owner": "appsec-team",
            "permissions": ["read-only", "security_events:read"],
            "created_at": ref - timedelta(days=40),
            "last_used_at": ref - timedelta(hours=3),
            "expires_at": ref + timedelta(days=50),
            "is_hardcoded": False,
            "source_location": "github.com/acme/appsec-audit",
            "secret_preview": "github_pat_****55ab",
        },
        # --- HashiCorp Vault (7) ---
        {
            "name": "vault/root-breakglass-token",
            "nhi_type": NHIType.OAUTH_TOKEN.value,
            "source": NHISource.VAULT.value,
            "owner": "secops-lead",
            "permissions": ["root", "*"],
            "created_at": ref - timedelta(days=500),
            "last_used_at": ref - timedelta(days=150),
            "expires_at": None,
            "is_hardcoded": False,
            "source_location": "vault://auth/token/root",
            "secret_preview": "hvs.****0001",
        },
        {
            "name": "vault/approle-orders-service",
            "nhi_type": NHIType.SERVICE_ACCOUNT.value,
            "source": NHISource.VAULT.value,
            "owner": "orders-backend",
            "permissions": ["read:kv/orders"],
            "created_at": ref - timedelta(days=25),
            "last_used_at": ref - timedelta(minutes=30),
            "expires_at": ref + timedelta(days=65),
            "is_hardcoded": False,
            "source_location": "vault://auth/approle/role/orders",
            "secret_preview": "hvs.****72bc",
        },
        {
            "name": "vault/kv-admin-migration-token",
            "nhi_type": NHIType.API_KEY.value,
            "source": NHISource.VAULT.value,
            "owner": None,
            "permissions": ["secrets:*", "admin"],
            "created_at": ref - timedelta(days=210),
            "last_used_at": ref - timedelta(days=95),
            "expires_at": None,
            "is_hardcoded": False,
            "source_location": "vault://auth/token/migration",
            "secret_preview": "hvs.****3e9a",
        },
        {
            "name": "vault/pki-internal-ca-cert",
            "nhi_type": NHIType.TLS_CERT.value,
            "source": NHISource.VAULT.value,
            "owner": "platform-sre",
            "permissions": ["pki:issue"],
            "created_at": ref - timedelta(days=90),
            "last_used_at": ref - timedelta(days=1),
            "expires_at": ref + timedelta(days=180),
            "is_hardcoded": False,
            "source_location": "vault://pki_int/ca",
            "secret_preview": "pki_****11ff",
        },
        {
            "name": "vault/db-postgres-dynamic-role",
            "nhi_type": NHIType.SERVICE_ACCOUNT.value,
            "source": NHISource.VAULT.value,
            "owner": "data-engineering",
            "permissions": ["read:database/creds/analytics"],
            "created_at": ref - timedelta(days=10),
            "last_used_at": ref - timedelta(hours=4),
            "expires_at": ref + timedelta(days=20),
            "is_hardcoded": False,
            "source_location": "vault://database/roles/analytics-ro",
            "secret_preview": "v_db****62cd",
        },
        {
            "name": "vault/ssh-otp-signer-key",
            "nhi_type": NHIType.SSH_KEY.value,
            "source": NHISource.VAULT.value,
            "owner": "infra-sec",
            "permissions": ["ssh:sign"],
            "created_at": ref - timedelta(days=120),
            "last_used_at": ref - timedelta(days=12),
            "expires_at": ref + timedelta(days=245),
            "is_hardcoded": False,
            "source_location": "vault://ssh-client-signer/config/ca",
            "secret_preview": "ssh_****90aa",
        },
        {
            "name": "vault/old-consul-snapshot-key",
            "nhi_type": NHIType.API_KEY.value,
            "source": NHISource.VAULT.value,
            "owner": None,
            "permissions": ["read:consul/snapshot"],
            "created_at": ref - timedelta(days=480),
            "last_used_at": ref - timedelta(days=200),
            "expires_at": None,
            "is_hardcoded": False,
            "source_location": "vault://kv/infra/consul-backup",
            "secret_preview": "cons****4419",
        },
        # --- CI/CD (7) ---
        {
            "name": "cicd/jenkins-prod-k8s-kubeconfig",
            "nhi_type": NHIType.SERVICE_ACCOUNT.value,
            "source": NHISource.CICD.value,
            "owner": "release-eng",
            "permissions": ["cluster-admin", "write:all"],
            "created_at": ref - timedelta(days=380),
            "last_used_at": ref - timedelta(days=2),
            "expires_at": None,
            "is_hardcoded": True,
            "source_location": "Jenkinsfile.prod",
            "secret_preview": "kube****1002",
        },
        {
            "name": "cicd/gitlab-runner-docker-registry",
            "nhi_type": NHIType.API_KEY.value,
            "source": NHISource.CICD.value,
            "owner": "devops-platform",
            "permissions": ["write:registry"],
            "created_at": ref - timedelta(days=55),
            "last_used_at": ref - timedelta(hours=5),
            "expires_at": ref + timedelta(days=35),
            "is_hardcoded": False,
            "source_location": ".gitlab-ci.yml",
            "secret_preview": "glrt****8a3c",
        },
        {
            "name": "cicd/gh-actions-terraform-oidc",
            "nhi_type": NHIType.OAUTH_TOKEN.value,
            "source": NHISource.CICD.value,
            "owner": "cloud-infra",
            "permissions": ["write:infra"],
            "created_at": ref - timedelta(days=12),
            "last_used_at": ref - timedelta(hours=12),
            "expires_at": ref + timedelta(days=18),
            "is_hardcoded": False,
            "source_location": ".github/workflows/terraform.yml",
            "secret_preview": "oidc****551e",
        },
        {
            "name": "cicd/sonar-publish-api-key",
            "nhi_type": NHIType.API_KEY.value,
            "source": NHISource.CICD.value,
            "owner": "qa-automation",
            "permissions": ["write:reports"],
            "created_at": ref - timedelta(days=190),
            "last_used_at": ref - timedelta(days=10),
            "expires_at": ref + timedelta(days=400),
            "is_hardcoded": False,
            "source_location": ".github/workflows/sonar.yml",
            "secret_preview": "sqp_****71d4",
        },
        {
            "name": "cicd/ansible-prod-ssh-key",
            "nhi_type": NHIType.SSH_KEY.value,
            "source": NHISource.CICD.value,
            "owner": None,
            "permissions": ["admin", "ssh:prod"],
            "created_at": ref - timedelta(days=450),
            "last_used_at": ref - timedelta(days=130),
            "expires_at": None,
            "is_hardcoded": False,
            "source_location": "ansible/inventory/group_vars/all.yml",
            "secret_preview": "ssh_****6c0e",
        },
        {
            "name": "cicd/slack-release-notifier",
            "nhi_type": NHIType.OAUTH_TOKEN.value,
            "source": NHISource.CICD.value,
            "owner": "release-eng",
            "permissions": ["write:messages"],
            "created_at": ref - timedelta(days=40),
            "last_used_at": ref - timedelta(days=1),
            "expires_at": ref + timedelta(days=50),
            "is_hardcoded": False,
            "source_location": ".github/workflows/release.yml",
            "secret_preview": "xoxb****92fa",
        },
        {
            "name": "cicd/artifact-signing-tls-cert",
            "nhi_type": NHIType.TLS_CERT.value,
            "source": NHISource.CICD.value,
            "owner": "appsec-team",
            "permissions": ["sign:artifacts"],
            "created_at": ref - timedelta(days=30),
            "last_used_at": ref - timedelta(days=4),
            "expires_at": ref + timedelta(days=150),
            "is_hardcoded": False,
            "source_location": ".github/workflows/cosign.yml",
            "secret_preview": "cosi****31b8",
        },
    ]


def seed_database(db: Session, force: bool = False) -> int:
    """Populate the database with 28 realistic NHIs and initial audit logs if empty."""
    existing_count = db.query(NonHumanIdentity).count()
    if existing_count > 0 and not force:
        return 0

    if force:
        db.query(AuditLog).delete()
        db.query(NonHumanIdentity).delete()
        db.commit()

    now = _utcnow()
    specs = build_demo_nhi_specs(now=now)
    created_count = 0

    for spec in specs:
        nhi = NonHumanIdentity(**spec, status="active")
        apply_risk_assessment(nhi, now=now)
        db.add(nhi)
        db.flush()

        db.add(
            AuditLog(
                timestamp=nhi.created_at,
                event_type="DISCOVERY",
                nhi_id=nhi.id,
                nhi_name=nhi.name,
                actor="agentless-discovery",
                source=nhi.source,
                risk_score_snapshot=nhi.risk_score,
                details=(
                    f"Первичная инвентаризация NHI '{nhi.name}' ({nhi.nhi_type}) "
                    f"из источника {nhi.source}. Risk Score: {nhi.risk_score} ({nhi.risk_level})."
                ),
            )
        )
        created_count += 1

    db.commit()
    return created_count


def main() -> None:
    """CLI entrypoint for seeding the SQLite database."""
    init_db()
    with SessionLocal() as db:
        count = seed_database(db, force=True)
        print(f"Seeded {count} Non-Human Identities into the database.")


if __name__ == "__main__":
    main()
