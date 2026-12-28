"""
payloads/ssrf_patterns.py
Valhalla Security Labs

SSRF signature library — content matchers for stage 9. Mirrors the
sqli_patterns.py contract: pure functions, no side effects, no I/O.

Matchers cover:
  - Cloud metadata fingerprints (AWS / GCP / Azure / Alibaba / DO / Oracle)
  - Local file read fingerprints (/etc/passwd, /proc environ)
  - Internal-service fingerprints (Redis, SSH, Elasticsearch, MongoDB, ...)
  - Connection-error signatures (the "app tried to fetch and failed" signal)
"""

from __future__ import annotations

import re
from typing import Optional


# -----------------------------------------------------------------------------
# Cloud metadata fingerprints — the strongest possible SSRF signal.
# Each key names the provider; each list of regexes is scanned against the
# response body. Specificity ordering matters: AWS before generic.
# -----------------------------------------------------------------------------
CLOUD_METADATA_PATTERNS: dict[str, list[re.Pattern]] = {
    "aws": [
        re.compile(rb"\bami-id\b", re.IGNORECASE),
        re.compile(rb"\binstance-id\b", re.IGNORECASE),
        re.compile(rb"\bsecurity-credentials\b", re.IGNORECASE),
        re.compile(rb"\bplacement/availability-zone\b", re.IGNORECASE),
        re.compile(rb"\breservation-id\b", re.IGNORECASE),
        re.compile(rb"\bpublic-ipv4\b", re.IGNORECASE),
        re.compile(rb"\blocal-ipv4\b", re.IGNORECASE),
        re.compile(rb"\biam/info\b", re.IGNORECASE),
    ],
    "gcp": [
        re.compile(rb"computeMetadata", re.IGNORECASE),
        re.compile(rb"\bproject-id\b", re.IGNORECASE),
        re.compile(rb"\bservice-accounts\b", re.IGNORECASE),
        re.compile(rb"\bnumeric-project-id\b", re.IGNORECASE),
        re.compile(rb"instance/service-accounts", re.IGNORECASE),
    ],
    "azure": [
        re.compile(rb"Microsoft\.Compute", re.IGNORECASE),
        re.compile(rb'"vmId"\s*:', re.IGNORECASE),
        re.compile(rb"\bsubscriptionId\b", re.IGNORECASE),
        re.compile(rb"\bresourceGroupName\b", re.IGNORECASE),
        re.compile(rb'"osType"\s*:\s*"(Linux|Windows)"', re.IGNORECASE),
    ],
    "alibaba": [
        re.compile(rb"\binstance-id\b", re.IGNORECASE),
        re.compile(rb"\bregion-id\b", re.IGNORECASE),
        re.compile(rb"\bimage-id\b", re.IGNORECASE),
        re.compile(rb"ram/security-credentials", re.IGNORECASE),
    ],
    "digitalocean": [
        re.compile(rb'"droplet_id"\s*:', re.IGNORECASE),
        re.compile(rb'"public_keys"\s*:', re.IGNORECASE),
        re.compile(rb"metadata/v1", re.IGNORECASE),
    ],
    "oracle": [
        re.compile(rb"/opc/v1/", re.IGNORECASE),
        re.compile(rb"\bcanonical-region\b", re.IGNORECASE),
        re.compile(rb"oci-[a-z0-9-]+", re.IGNORECASE),
    ],
}


# -----------------------------------------------------------------------------
# Local file-read fingerprints — the file:// protocol signal.
# -----------------------------------------------------------------------------
FILE_CONTENT_PATTERNS: dict[str, list[re.Pattern]] = {
    "etc_passwd": [
        re.compile(rb"root:x?:\d+:\d+:", re.IGNORECASE),
        re.compile(rb"daemon:x?:\d+:\d+:", re.IGNORECASE),
        re.compile(rb"nobody:x?:\d+:\d+:", re.IGNORECASE),
    ],
    "proc_environ": [
        re.compile(rb"PATH=[^\s\x00]+"),
        re.compile(rb"HOSTNAME=[^\s\x00]+"),
        re.compile(rb"USER=[^\s\x00]+"),
    ],
    "etc_hostname": [
        re.compile(rb"^[a-z0-9][a-z0-9\-]{2,62}$", re.MULTILINE),
    ],
    "etc_hosts": [
        re.compile(rb"127\.0\.0\.1\s+localhost"),
        re.compile(rb"::1\s+localhost"),
    ],
    "ssh_private_key": [
        re.compile(rb"-----BEGIN [A-Z ]+PRIVATE KEY-----"),
    ],
}


# -----------------------------------------------------------------------------
# Internal-service fingerprints — ports that responded with something
# identifiable. Confirms SSRF reached the internal network, even if the
# service is unauthenticated.
# -----------------------------------------------------------------------------
INTERNAL_SERVICE_PATTERNS: dict[str, list[re.Pattern]] = {
    "redis": [
        re.compile(rb"redis_version:\d", re.IGNORECASE),
        re.compile(rb"# Server\s+redis_version", re.IGNORECASE),
    ],
    "ssh": [
        re.compile(rb"SSH-2\.\d-", re.IGNORECASE),
    ],
    "elasticsearch": [
        re.compile(rb'"name"\s*:\s*"[^"]+",\s*"cluster_name"', re.IGNORECASE),
        re.compile(rb"tagline.*You Know, for Search", re.IGNORECASE),
    ],
    "mongodb": [
        re.compile(rb"MongoDB", re.IGNORECASE),
    ],
    "memcached": [
        re.compile(rb"STAT pid \d+", re.IGNORECASE),
    ],
    "docker_api": [
        re.compile(rb'"ApiVersion"\s*:', re.IGNORECASE),
        re.compile(rb'"DockerRootDir"\s*:', re.IGNORECASE),
    ],
    "kubernetes": [
        re.compile(rb'"kind"\s*:\s*"APIVersions"', re.IGNORECASE),
        re.compile(rb'"gitVersion"\s*:\s*"v1\.', re.IGNORECASE),
    ],
}


# -----------------------------------------------------------------------------
# Connection-error signatures — the "app tried to fetch and failed" signal.
# These are NOT proof of SSRF; they're proof the app ATTEMPTED a fetch.
# Weighted as medium confidence in the payload cases.
# -----------------------------------------------------------------------------
CONNECTION_ERROR_PATTERNS: dict[str, list[re.Pattern]] = {
    "connection_refused": [
        re.compile(rb"connection\s+refused", re.IGNORECASE),
        re.compile(rb"ECONNREFUSED", re.IGNORECASE),
        re.compile(rb"connect: connection refused", re.IGNORECASE),
    ],
    "connection_timeout": [
        re.compile(rb"connection\s+timed\s+out", re.IGNORECASE),
        re.compile(rb"operation\s+timed\s+out", re.IGNORECASE),
        re.compile(rb"ETIMEDOUT", re.IGNORECASE),
        re.compile(rb"timeout\s+exceeded", re.IGNORECASE),
    ],
    "network_unreachable": [
        re.compile(rb"network\s+is\s+unreachable", re.IGNORECASE),
        re.compile(rb"no\s+route\s+to\s+host", re.IGNORECASE),
        re.compile(rb"EHOSTUNREACH", re.IGNORECASE),
        re.compile(rb"ENETUNREACH", re.IGNORECASE),
    ],
    "dns_failure": [
        re.compile(rb"could\s+not\s+resolve\s+host", re.IGNORECASE),
        re.compile(rb"name\s+or\s+service\s+not\s+known", re.IGNORECASE),
        re.compile(rb"ENOTFOUND", re.IGNORECASE),
        re.compile(rb"getaddrinfo\s+failed", re.IGNORECASE),
    ],
}


def _scan(patterns: dict[str, list[re.Pattern]], data: bytes) -> Optional[str]:
    """Return the first key whose patterns match, or None."""
    if not data:
        return None
    for key, pats in patterns.items():
        for pat in pats:
            if pat.search(data):
                return key
    return None


def match_cloud_metadata(body: bytes) -> Optional[str]:
    """Return the cloud provider key ('aws', 'gcp', ...) or None."""
    return _scan(CLOUD_METADATA_PATTERNS, body)


def match_file_content(body: bytes) -> Optional[str]:
    """Return the file-content kind ('etc_passwd', 'ssh_private_key', ...) or None."""
    return _scan(FILE_CONTENT_PATTERNS, body)


def match_internal_service(body: bytes) -> Optional[str]:
    """Return the internal-service key ('redis', 'ssh', 'elasticsearch', ...) or None."""
    return _scan(INTERNAL_SERVICE_PATTERNS, body)


def match_connection_error(body: bytes) -> Optional[str]:
    """Return the connection-error key ('connection_refused', 'connection_timeout', ...) or None."""
    return _scan(CONNECTION_ERROR_PATTERNS, body)


def match_any(body: bytes) -> Optional[str]:
    """
    Convenience: run every matcher in descending signal strength and return
    a single prefixed label. Used for the quick-scan case in stage 9.
    """
    for fn, prefix in (
        (match_cloud_metadata, "cloud_metadata"),
        (match_file_content, "file_content"),
        (match_internal_service, "internal_service"),
        (match_connection_error, "connection_error"),
    ):
        hit = fn(body)
        if hit:
            return f"{prefix}:{hit}"
    return None
