"""Read-only scanners package."""

from app.scanners.dispatcher import scan_content
from app.scanners.k8s_scanner import (
    DiscoveredNHI,
    is_kubernetes_manifest,
    scan_k8s_manifest,
)
from app.scanners.secret_scanner import mask_secret, scan_secrets_text, shannon_entropy

__all__ = [
    "DiscoveredNHI",
    "is_kubernetes_manifest",
    "mask_secret",
    "scan_content",
    "scan_k8s_manifest",
    "scan_secrets_text",
    "shannon_entropy",
]
