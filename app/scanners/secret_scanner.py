"""Read-only scanner for .env, CI/CD configs, JSON, and repository files."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from app.models.nhi import NHISource, NHIType
from app.scanners.k8s_scanner import DiscoveredNHI

PLACEHOLDER_PATTERNS = (
    re.compile(r"^\$\{\{.*\}\}?$"),
    re.compile(r"^\$\{.*\}?$"),
    re.compile(r"^<.*>?$"),
    re.compile(r"^(changeme|placeholder|example|dummy|test|none|null|xxx+)$", re.IGNORECASE),
)

SECRET_PATTERNS: list[tuple[str, NHIType, re.Pattern[str], list[str]]] = [
    (
        "aws_access_key",
        NHIType.API_KEY,
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        ["write:all", "aws:iam"],
    ),
    (
        "github_pat",
        NHIType.OAUTH_TOKEN,
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        ["admin", "repo:write"],
    ),
    (
        "slack_token",
        NHIType.OAUTH_TOKEN,
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
        ["write:messages"],
    ),
    (
        "private_key_pem",
        NHIType.SSH_KEY,
        re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"),
        ["admin", "ssh:connect"],
    ),
    (
        "sk_api_key",
        NHIType.API_KEY,
        re.compile(r"\b(sk-(?:live-|test-|proj-)?[A-Za-z0-9_-]{20,})\b"),
        ["write:api"],
    ),
    (
        "jwt_token",
        NHIType.OAUTH_TOKEN,
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        ["read-only"],
    ),
]

KV_SECRET_RE = re.compile(
    r"""(?ix)
    (?:^|[\s"'`{,])
    ([A-Za-z0-9_.-]*(?:api[_-]?key|secret[_-]?key|secret|token|password|passwd|auth|private[_-]?key)[A-Za-z0-9_.-]*)
    \s*[:=]\s*
    ["']?([^\s"'`,}#]{12,})["']?
    """
)

ENTROPY_THRESHOLD = 3.4


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_secret(secret: str) -> str:
    """Return a safely masked preview of a secret value."""
    clean = secret.strip()
    if len(clean) <= 8:
        return "****"
    return f"{clean[:4]}****{clean[-4:]}"


def _is_placeholder(value: str) -> bool:
    val = value.strip()
    return any(p.match(val) for p in PLACEHOLDER_PATTERNS)


def _infer_source(filename: str) -> NHISource:
    lower = filename.lower()
    if any(k in lower for k in (".github", "gitlab-ci", "jenkins", "ci.", "cd.", "pipeline")):
        return NHISource.CICD
    if "vault" in lower:
        return NHISource.VAULT
    return NHISource.GITHUB


def scan_secrets_text(content: str, filename: str = ".env") -> list[DiscoveredNHI]:
    """Scan .env, CI/CD YAML, JSON, or source text for hardcoded secrets using regex & entropy."""
    source = _infer_source(filename)
    findings: list[DiscoveredNHI] = []
    seen_previews: set[str] = set()

    lines = content.splitlines()
    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # 1. Explicit high-confidence regex patterns
        matched_on_line = False
        for rule_name, nhi_type, pattern, default_perms in SECRET_PATTERNS:
            for match in pattern.finditer(line):
                secret_val = match.group(1)
                preview = mask_secret(secret_val)
                if preview in seen_previews:
                    continue
                seen_previews.add(preview)
                matched_on_line = True
                findings.append(
                    DiscoveredNHI(
                        name=f"{rule_name}_{filename}_{line_no}",
                        nhi_type=nhi_type,
                        source=source,
                        owner=None,
                        permissions=list(default_perms),
                        is_hardcoded=True,
                        source_location=f"{filename}:L{line_no}",
                        secret_preview=preview,
                    )
                )

        if matched_on_line:
            continue

        # 2. Key-value assignment + Shannon entropy check
        for kv_match in KV_SECRET_RE.finditer(line):
            key_name, val = kv_match.group(1), kv_match.group(2)
            if _is_placeholder(val):
                continue
            entropy = shannon_entropy(val)
            if entropy >= ENTROPY_THRESHOLD:
                preview = mask_secret(val)
                if preview in seen_previews:
                    continue
                seen_previews.add(preview)
                nhi_type = (
                    NHIType.OAUTH_TOKEN
                    if "token" in key_name.lower()
                    else NHIType.SSH_KEY
                    if "ssh" in key_name.lower() or "private" in key_name.lower()
                    else NHIType.API_KEY
                )
                perms = (
                    ["admin"]
                    if any(w in key_name.lower() for w in ("admin", "root", "master"))
                    else ["write:secrets"]
                )
                findings.append(
                    DiscoveredNHI(
                        name=key_name,
                        nhi_type=nhi_type,
                        source=source,
                        owner=None,
                        permissions=perms,
                        is_hardcoded=True,
                        source_location=f"{filename}:L{line_no}",
                        secret_preview=preview,
                    )
                )

    return findings
