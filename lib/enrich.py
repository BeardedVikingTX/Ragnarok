"""
Ragnarök — lib/enrich.py
Valhalla Security Labs

IP geolocation / ASN enrichment for Stages 2-3 (country, city, region, ISP,
org, ASN). Stdlib-only (urllib), batched, rate-limited, cached per run, and
fully fail-open: any network/parse error yields {} and the pipeline proceeds.

Default provider is ip-api.com's free batch endpoint (no key, up to 100 IPs per
request, ~45 req/min). PRIVACY: that sends target IPs to a third party over
HTTP. Honor the user's config — provider "none" disables all outbound lookups
and leaves stages to rely on the ASN/country httpx & nmap already return.

Private / loopback / link-local IPs are never looked up (they'd fail anyway and
could leak internal addressing). Results are cached in-process so the same IP is
never queried twice in a run.

Public API:
    geo_lookup(ips, cfg) -> dict[str, dict]     # {ip: {country, city, asn, org, ...}}
    geo_summary(geo) -> str                      # "US / California / AS13335 Cloudflare"
    GeoCache                                      # optional reusable per-run cache
"""

from __future__ import annotations

import ipaddress
import json
import time
import urllib.error
import urllib.request
from typing import Any, Optional


_FIELDS = "status,message,country,countryCode,regionName,city,isp,org,as,asname,query"


def _is_public_ip(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (obj.is_private or obj.is_loopback or obj.is_link_local
                or obj.is_multicast or obj.is_reserved or obj.is_unspecified)


def _geo_cfg(cfg: Optional[dict]) -> dict:
    return ((cfg or {}).get("enrich", {}) or {}).get("geo", {}) or {}


def _enabled(cfg: Optional[dict]) -> bool:
    g = _geo_cfg(cfg)
    return bool(g.get("enabled", True)) and str(g.get("provider", "ip-api")).lower() == "ip-api"


class GeoCache:
    """Per-run cache so repeated IPs across stages are looked up once."""

    def __init__(self) -> None:
        self._cache: dict[str, dict] = {}

    def get(self, ip: str) -> Optional[dict]:
        return self._cache.get(ip)

    def update(self, data: dict[str, dict]) -> None:
        self._cache.update(data)

    def lookup(self, ips: list[str], cfg: Optional[dict]) -> dict[str, dict]:
        missing = [ip for ip in ips if ip not in self._cache]
        if missing:
            self.update(geo_lookup(missing, cfg))
        return {ip: self._cache[ip] for ip in ips if ip in self._cache}


def _post_batch(endpoint: str, ips: list[str], timeout: float) -> list[dict]:
    """POST a batch of IPs to ip-api.com; return the parsed list or []."""
    payload = json.dumps([{"query": ip, "fields": _FIELDS} for ip in ips]).encode("utf-8")
    req = urllib.request.Request(
        endpoint, data=payload, method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        data = json.loads(body)
        return data if isinstance(data, list) else []
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            json.JSONDecodeError, OSError, ValueError):
        return []


def geo_lookup(ips: list[str], cfg: Optional[dict] = None) -> dict[str, dict]:
    """
    Resolve a list of IPs to geo/ASN records. Returns {ip: record}. Always
    fail-open: provider disabled, no public IPs, or any network error → {}.
    """
    if not _enabled(cfg):
        return {}

    g = _geo_cfg(cfg)
    endpoint = str(g.get("endpoint", "http://ip-api.com/batch"))
    batch_size = max(1, min(100, int(g.get("batch_size", 100))))
    timeout = float(g.get("request_timeout_seconds", 15))
    interval = float(g.get("min_interval_seconds", 1.5))
    skip_private = bool(g.get("skip_private", True))

    # Dedupe + filter to public IPs
    seen: set[str] = set()
    targets: list[str] = []
    for ip in ips:
        ip = (ip or "").strip()
        if not ip or ip in seen:
            continue
        seen.add(ip)
        if skip_private and not _is_public_ip(ip):
            continue
        targets.append(ip)

    out: dict[str, dict] = {}
    for i in range(0, len(targets), batch_size):
        batch = targets[i:i + batch_size]
        if i > 0 and interval > 0:
            time.sleep(interval)                 # respect the free-tier rate limit
        for rec in _post_batch(endpoint, batch, timeout):
            if not isinstance(rec, dict):
                continue
            ip = rec.get("query")
            if not ip or rec.get("status") != "success":
                continue
            out[ip] = {
                "ip": ip,
                "country": rec.get("country"),
                "country_code": rec.get("countryCode"),
                "region": rec.get("regionName"),
                "city": rec.get("city"),
                "isp": rec.get("isp"),
                "org": rec.get("org"),
                "asn": rec.get("as"),          # e.g. "AS13335 Cloudflare, Inc."
                "as_name": rec.get("asname"),
            }
    return out


def geo_summary(geo: Optional[dict]) -> str:
    """Compact one-line geo string for logs / Telegram / AI facts."""
    if not geo:
        return "unknown"
    bits: list[str] = []
    if geo.get("country_code") or geo.get("country"):
        bits.append(str(geo.get("country_code") or geo.get("country")))
    if geo.get("city"):
        loc = geo["city"]
        if geo.get("region") and geo["region"] != geo["city"]:
            loc = f"{geo['city']}, {geo['region']}"
        bits.append(loc)
    asn = geo.get("asn") or geo.get("org") or geo.get("isp")
    if asn:
        bits.append(str(asn))
    return " / ".join(b for b in bits if b) or "unknown"
