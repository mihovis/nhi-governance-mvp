"""Read-only parser for Kubernetes YAML manifests (ServiceAccount, RoleBinding, ClusterRoleBinding, Secret)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import yaml

from app.models.nhi import NHISource, NHIType

BUILTIN_ROLE_PERMISSIONS: dict[str, list[str]] = {
    "cluster-admin": ["cluster-admin", "*"],
    "admin": ["admin", "write:all"],
    "edit": ["write:workloads", "read:workloads"],
    "view": ["read-only"],
}

K8S_KINDS = {
    "ServiceAccount",
    "ClusterRoleBinding",
    "RoleBinding",
    "ClusterRole",
    "Role",
    "Secret",
}


@dataclass
class DiscoveredNHI:
    """Intermediate representation of an NHI discovered by a scanner."""

    name: str
    nhi_type: NHIType
    source: NHISource
    owner: str | None = None
    permissions: list[str] = field(default_factory=list)
    is_hardcoded: bool = False
    source_location: str | None = None
    secret_preview: str | None = None


def _extract_owner(metadata: dict[str, Any]) -> str | None:
    labels = metadata.get("labels") or {}
    annotations = metadata.get("annotations") or {}
    for container in (annotations, labels):
        if isinstance(container, dict):
            for key in ("owner", "team", "app.kubernetes.io/part-of", "maintainer"):
                val = container.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return None


def _extract_role_permissions(role_doc: dict[str, Any]) -> list[str]:
    rules = role_doc.get("rules") or []
    perms: list[str] = []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        verbs = rule.get("verbs") or []
        resources = rule.get("resources") or []
        if "*" in verbs and "*" in resources:
            perms.append("*")
        elif "*" in verbs:
            for res in resources:
                perms.append(f"{res}:*")
        elif "secrets" in resources and any(v in verbs for v in ("get", "list", "watch", "*")):
            perms.append("secrets:read" if "*" not in verbs else "secrets:*")
        else:
            for verb in verbs:
                for res in resources:
                    perms.append(f"{verb}:{res}")
    return list(dict.fromkeys(perms)) or ["read-only"]


def is_kubernetes_manifest(content: str) -> bool:
    """Return True if YAML content contains at least one Kubernetes resource."""
    try:
        docs = list(yaml.safe_load_all(content))
    except yaml.YAMLError:
        return False
    for doc in docs:
        if isinstance(doc, dict) and doc.get("apiVersion") and doc.get("kind"):
            return True
    return False


def scan_k8s_manifest(content: str, filename: str = "manifest.yaml") -> list[DiscoveredNHI]:
    """Parse Kubernetes YAML manifest(s) and return discovered NHIs with permissions."""
    try:
        docs = [d for d in yaml.safe_load_all(content) if isinstance(d, dict)]
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in {filename}: {exc}") from exc

    roles_map: dict[tuple[str, str], list[str]] = {}
    service_accounts: dict[tuple[str, str], DiscoveredNHI] = {}
    findings: list[DiscoveredNHI] = []

    # Pass 1: Collect Roles, ClusterRoles, and ServiceAccounts
    for doc in docs:
        kind = doc.get("kind")
        metadata = doc.get("metadata") or {}
        name = str(metadata.get("name") or "unnamed")
        namespace = str(metadata.get("namespace") or "default")

        if kind in ("ClusterRole", "Role"):
            ns_key = "" if kind == "ClusterRole" else namespace
            roles_map[(kind, f"{ns_key}/{name}")] = _extract_role_permissions(doc)
        elif kind == "ServiceAccount":
            sa_key = (namespace, name)
            service_accounts[sa_key] = DiscoveredNHI(
                name=f"{namespace}/{name}",
                nhi_type=NHIType.SERVICE_ACCOUNT,
                source=NHISource.KUBERNETES,
                owner=_extract_owner(metadata),
                permissions=["read-only"],
                is_hardcoded=False,
                source_location=f"{filename} (ServiceAccount {namespace}/{name})",
            )

    # Pass 2: Resolve RoleBindings and ClusterRoleBindings
    for doc in docs:
        kind = doc.get("kind")
        if kind not in ("ClusterRoleBinding", "RoleBinding"):
            continue
        metadata = doc.get("metadata") or {}
        binding_name = str(metadata.get("name") or "unnamed-binding")
        binding_ns = str(metadata.get("namespace") or "default")
        role_ref = doc.get("roleRef") or {}
        role_kind = str(role_ref.get("kind") or "ClusterRole")
        role_name = str(role_ref.get("name") or "")

        ns_key = "" if role_kind == "ClusterRole" else binding_ns
        resolved_perms = (
            roles_map.get((role_kind, f"{ns_key}/{role_name}"))
            or BUILTIN_ROLE_PERMISSIONS.get(role_name.lower())
            or [f"role:{role_name}"] if role_name else ["read-only"]
        )

        subjects = doc.get("subjects") or []
        for subj in subjects:
            if not isinstance(subj, dict) or subj.get("kind") != "ServiceAccount":
                continue
            sa_name = str(subj.get("name") or "default")
            sa_ns = str(subj.get("namespace") or binding_ns)
            sa_key = (sa_ns, sa_name)
            if sa_key not in service_accounts:
                service_accounts[sa_key] = DiscoveredNHI(
                    name=f"{sa_ns}/{sa_name}",
                    nhi_type=NHIType.SERVICE_ACCOUNT,
                    source=NHISource.KUBERNETES,
                    owner=_extract_owner(metadata),
                    permissions=list(resolved_perms),
                    is_hardcoded=False,
                    source_location=f"{filename} ({kind} {binding_name})",
                )
            else:
                existing = service_accounts[sa_key]
                merged = [p for p in existing.permissions if p != "read-only"] + list(resolved_perms)
                existing.permissions = list(dict.fromkeys(merged)) or ["read-only"]

    findings.extend(service_accounts.values())

    # Pass 3: Inspect K8s Secret manifests for hardcoded credentials
    for doc in docs:
        if doc.get("kind") != "Secret":
            continue
        metadata = doc.get("metadata") or {}
        name = str(metadata.get("name") or "unnamed-secret")
        namespace = str(metadata.get("namespace") or "default")
        secret_type = str(doc.get("type") or "Opaque")
        data = doc.get("stringData") or doc.get("data") or {}
        if not isinstance(data, dict) or not data:
            continue

        if secret_type == "kubernetes.io/tls" or "tls.key" in data:
            nhi_type = NHIType.TLS_CERT
        elif secret_type == "kubernetes.io/ssh-auth" or "ssh-privatekey" in data:
            nhi_type = NHIType.SSH_KEY
        elif any("token" in k.lower() for k in data):
            nhi_type = NHIType.OAUTH_TOKEN
        else:
            nhi_type = NHIType.API_KEY

        first_val = str(next(iter(data.values()), ""))
        preview = f"{first_val[:4]}****" if len(first_val) >= 4 else "****"
        findings.append(
            DiscoveredNHI(
                name=f"{namespace}/{name}",
                nhi_type=nhi_type,
                source=NHISource.KUBERNETES,
                owner=_extract_owner(metadata),
                permissions=["secrets:read"],
                is_hardcoded=True,
                source_location=f"{filename} (Secret {namespace}/{name})",
                secret_preview=preview,
            )
        )

    return findings
