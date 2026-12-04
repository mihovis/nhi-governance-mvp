"""Unified scanner dispatcher for uploaded configuration files."""

from __future__ import annotations

from app.scanners.k8s_scanner import (
    DiscoveredNHI,
    is_kubernetes_manifest,
    scan_k8s_manifest,
)
from app.scanners.secret_scanner import scan_secrets_text


def scan_content(content: str, filename: str) -> tuple[str, list[DiscoveredNHI]]:
    """Select appropriate read-only scanner(s) based on file format and return findings."""
    lower = filename.lower()
    is_yaml = lower.endswith((".yaml", ".yml"))

    if is_yaml and is_kubernetes_manifest(content):
        k8s_findings = scan_k8s_manifest(content, filename=filename)
        secret_findings = scan_secrets_text(content, filename=filename)
        # Merge without duplicating identical names
        existing_names = {f.name for f in k8s_findings}
        merged = list(k8s_findings)
        for sf in secret_findings:
            if sf.name not in existing_names:
                merged.append(sf)
        return "kubernetes+secret-scanner", merged

    findings = scan_secrets_text(content, filename=filename)
    scanner_name = "cicd-secret-scanner" if is_yaml else "repo-env-secret-scanner"
    return scanner_name, findings
