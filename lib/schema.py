"""
Ragnarok — lib/schema.py
Valhalla Security Labs

Pydantic v2 models for every artifact that flows through the pipeline.

Why pydantic and not plain dataclasses:
1. Validation on construction — a stage that emits a malformed record
   fails loudly at the source, not silently three stages later.
2. JSON serialization is free (model_dump / model_dump_json), and
   round-trip (model_validate_json) is the contract between stages.
3. Field-level types mean the JSON files on disk are self-documenting.

Contract between stages (this is the load-bearing part):

  Pre-stage manifests (materialized by ragnarok.py before Stage 1):
    scope.json        -> ScopeSnapshot
    domains.json      -> DomainsManifest

  Stages 1-7 (recon):
    full_scope.txt    -> list[str]           (one domain per line)
    live_scope.json   -> list[LiveHost]
    nmap/<host>.json  -> NmapResult
    ffuf/<host>.json  -> FfufResult
    nikto/<host>.json -> NiktoResult
    nuclei/<host>.jsonl -> list[NucleiFinding]
    zap/<host>.json   -> ZapResult

  Stages 8-15 (findings) — the finding layer:
    <stage>/<safe_host>_path_<stage>_vulnerability.json -> HostFindingArtifact
    <stage>_result.json                                 -> StageResult

    Where <stage> ∈ {sqli, ssrf, xss, idor, rce,
                     business_logic_flaw, bfla, oath_misconfiguration}

  Audit trail (emitted by Runner):
    events.jsonl      -> list[EventRecord]

Install:  pip install pydantic
"""

from __future__ import annotations

import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any, Literal, Optional, Union

from pydantic import BaseModel, Field, field_validator


# -----------------------------------------------------------------------------
# Type aliases
# -----------------------------------------------------------------------------

FindingStatus     = Literal["CONFIRMED", "MEDIUM", "FALSE"]
Confidence        = Literal["high", "medium", "low", "none"]
Severity          = Literal["critical", "high", "medium", "low", "informational"]
InjectionLocation = Literal["url_query", "form_body", "cookie", "header", "parameter"]

# Stage name literals — used as `stage` field values
StageName = Literal[
    "sqli", "ssrf", "xss", "idor", "rce",
    "business_logic_flaw", "bfla", "oath_misconfiguration",
]


# =============================================================================
# Base classes
# =============================================================================

class Artifact(BaseModel):
    """Common fields every RECON per-host artifact carries (stages 1–7)."""
    model_config = {"extra": "allow"}

    host: str
    generated_at: float = Field(default_factory=time.time)
    generated_iso: str = Field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S")
    )

    @field_validator("host", mode="before")
    @classmethod
    def _strip_host(cls, v: Any) -> str:
        if v is None:
            return ""
        return str(v).strip().lower().rstrip(".")


class FindingArtifact(BaseModel):
    """Base for stages 8-15 finding artifacts."""
    model_config = {"extra": "allow"}

    schema_version: str = "1.0"
    stage: str = ""
    host: str = ""
    base_url: str = ""
    generated_at_iso: str = Field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S")
    )
    generated_at_epoch: float = Field(default_factory=time.time)


# =============================================================================
# Pre-stage manifests (unchanged from previous version — preserved verbatim)
# =============================================================================

class RejectedHost(BaseModel):
    model_config = {"extra": "allow"}
    raw: str
    normalized: str
    reason: str


class DomainsManifest(BaseModel):
    model_config = {"extra": "allow"}
    schema_version: str = "1.0"
    source_file: str
    target_slug: str = "target"
    policy_enforced: bool = False
    wildcards: list[str] = Field(default_factory=list)
    literals: list[str] = Field(default_factory=list)
    rejected_by_policy: list[RejectedHost] = Field(default_factory=list)
    invalid_entries: list[str] = Field(default_factory=list)
    total_input: int = 0
    total_accepted: int = 0
    generated_at: float = Field(default_factory=time.time)
    generated_iso: str = Field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S")
    )

    @property
    def wildcard_bases(self) -> list[str]:
        out: list[str] = []
        for w in self.wildcards:
            base = w[2:] if w.startswith("*.") else w
            if base and base not in out:
                out.append(base)
        return out

    @property
    def all_accepted(self) -> list[str]:
        return [*self.wildcards, *self.literals]


class ScopeSnapshot(BaseModel):
    model_config = {"extra": "allow"}
    schema_version: str = "2.0"
    enforced: bool = False
    human_reviewed: Optional[bool] = None
    automated_tools_allowed: Optional[bool] = None
    program_name: Optional[str] = None
    target_slug: str = "target"
    source_file: Optional[str] = None
    resolved_path: Optional[str] = None
    requires_research_header: Optional[str] = None
    safe_harbor_present: bool = False
    in_scope_hosts: list[str] = Field(default_factory=list)
    out_of_scope_hosts: list[str] = Field(default_factory=list)
    asset_restrictions: dict[str, list[str]] = Field(default_factory=dict)
    in_scope: list[dict[str, Any]] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    rules: dict[str, list[str]] = Field(
        default_factory=lambda: {"must": [], "must_not": []}
    )
    rewards: dict[str, Any] = Field(default_factory=dict)
    generated_at: float = Field(default_factory=time.time)
    generated_iso: str = Field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S")
    )


# =============================================================================
# Stages 1-7 (recon) — preserved verbatim
# =============================================================================

class ScopeEntry(BaseModel):
    model_config = {"extra": "allow"}
    raw: str
    normalized: str
    is_wildcard: bool = False
    expanded: list[str] = Field(default_factory=list)

    @field_validator("normalized", mode="before")
    @classmethod
    def _norm(cls, v: str) -> str:
        return str(v).strip().lower().rstrip(".")


class ScopeResult(BaseModel):
    model_config = {"extra": "allow"}
    domains_file: str
    input_scope: list[ScopeEntry] = Field(default_factory=list)
    full_scope: list[str] = Field(default_factory=list)
    generated_at: float = Field(default_factory=time.time)


class LiveHost(BaseModel):
    model_config = {"extra": "allow"}

    url: str
    status_code: Optional[int] = None
    title: Optional[str] = None
    final_url: Optional[str] = None
    input: Optional[str] = None
    host: Optional[str] = None
    port: Optional[str] = None
    scheme: Optional[str] = None
    webserver: Optional[str] = None
    content_length: Optional[int] = None
    content_type: Optional[str] = None
    location: Optional[str] = None
    tech: list[str] = Field(default_factory=list)
    cdn_name: Optional[str] = None
    cdn_type: Optional[str] = None
    cname: list[str] = Field(default_factory=list)
    host_ip: Optional[str] = None
    tls_subject_cn: Optional[str] = None
    tls_issuer: Optional[str] = None
    tls_expiry: Optional[str] = None
    favicon_hash: Optional[str] = None
    first_seen: float = Field(default_factory=time.time)

    @field_validator("url", mode="before")
    @classmethod
    def _norm_url(cls, v: str) -> str:
        s = str(v).strip()
        if not s:
            return ""
        if "://" not in s:
            s = "https://" + s
        return s

    @field_validator("status_code", mode="before")
    @classmethod
    def _norm_code(cls, v: Any) -> Optional[int]:
        if v is None or v == "":
            return None
        try:
            return int(v)
        except (TypeError, ValueError):
            return None


class NmapPort(BaseModel):
    model_config = {"extra": "allow"}
    port: int
    protocol: str
    state: str
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    scripts: dict[str, str] = Field(default_factory=dict)


class NmapResult(Artifact):
    model_config = {"extra": "allow"}
    ip: str = ""
    hostname: Optional[str] = None
    os_matches: list[str] = Field(default_factory=list)
    ports: list[NmapPort] = Field(default_factory=list)
    raw_xml_path: Optional[str] = None

    @property
    def open_ports(self) -> list[NmapPort]:
        return [p for p in self.ports if p.state == "open"]


class FfufHit(BaseModel):
    model_config = {"extra": "allow"}
    url: str
    status: int
    length: Optional[int] = None
    words: Optional[int] = None
    lines: Optional[int] = None
    content_type: Optional[str] = None
    redirect_location: Optional[str] = None
    duration: Optional[float] = None
    resultfile: Optional[str] = None


class KatanaUrl(BaseModel):
    model_config = {"extra": "allow"}
    url: str
    method: str = "GET"
    status: Optional[int] = None
    source: Optional[str] = None
    depth: Optional[int] = None


class FfufResult(Artifact):
    model_config = {"extra": "allow"}
    base_url: str = ""
    hits: list[FfufHit] = Field(default_factory=list)
    crawled_urls: list[KatanaUrl] = Field(default_factory=list)
    parameters: list[str] = Field(default_factory=list)
    all_urls: list[str] = Field(default_factory=list)

    @property
    def total_urls(self) -> int:
        return len(self.all_urls)


class NiktoFinding(BaseModel):
    model_config = {"extra": "allow"}
    id: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None
    msg: Optional[str] = None
    references: Optional[str] = None


class NiktoResult(Artifact):
    model_config = {"extra": "allow"}
    base_url: str = ""
    findings: list[NiktoFinding] = Field(default_factory=list)
    scan_duration_seconds: Optional[float] = None
    raw_output_path: Optional[str] = None


class NucleiFinding(BaseModel):
    model_config = {"extra": "allow"}
    template_id: Optional[str] = None
    template_path: Optional[str] = None
    info_name: Optional[str] = None
    severity: Optional[str] = None
    host: Optional[str] = None
    matched_at: Optional[str] = None
    type: Optional[str] = None
    matcher_name: Optional[str] = None
    extracted_results: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    timestamp: Optional[str] = None
    raw: dict[str, Any] = Field(default_factory=dict)


class ZapAlert(BaseModel):
    model_config = {"extra": "allow"}
    plugin_id: Optional[str] = None
    alert: Optional[str] = None
    name: Optional[str] = None
    risk: Optional[str] = None
    confidence: Optional[str] = None
    url: Optional[str] = None
    method: Optional[str] = None
    param: Optional[str] = None
    attack: Optional[str] = None
    evidence: Optional[str] = None
    description: Optional[str] = None
    solution: Optional[str] = None
    reference: Optional[str] = None
    cwe_id: Optional[int] = None
    wasc_id: Optional[int] = None


class ZapResult(Artifact):
    model_config = {"extra": "allow"}
    base_url: str = ""
    alerts: list[ZapAlert] = Field(default_factory=list)
    scan_duration_seconds: Optional[float] = None
    raw_report_path: Optional[str] = None


# =============================================================================
# FINDING LAYER — Common base models (stages 8-15)
# =============================================================================

class InjectionPoint(BaseModel):
    """Where a payload was sent. Common across all finding stages."""
    model_config = {"extra": "allow"}

    location: str = ""
    name: str = ""
    original_value: str = ""
    display: str = ""


class PayloadRecord(BaseModel):
    """Base payload record — every stage extends via subclassing."""
    model_config = {"extra": "allow"}

    raw: str = ""
    case_id: Optional[str] = None
    case_name: Optional[str] = None
    category: Optional[str] = None
    tier: int = 1
    description: str = ""


class EvidencePair(BaseModel):
    """One side (baseline or injected) of a differential response."""
    model_config = {"extra": "allow"}

    status: Optional[int] = None
    length: int = 0
    duration: Optional[float] = None
    body_snippet: str = ""


class PiiDiff(BaseModel):
    """IDOR-specific PII differential."""
    model_config = {"extra": "allow"}

    new_pii: dict[str, list[str]] = Field(default_factory=dict)
    removed_pii: dict[str, list[str]] = Field(default_factory=dict)
    different: bool = False
    high_signal: bool = False
    summary: str = ""


class FindingEvidence(BaseModel):
    """Base evidence block — stages extend via subclassing."""
    model_config = {"extra": "allow"}

    baseline: EvidencePair = Field(default_factory=EvidencePair)
    injected: EvidencePair = Field(default_factory=EvidencePair)
    indicators: list[str] = Field(default_factory=list)
    evidence_snippet: str = ""


class Classification(BaseModel):
    """Base classification — every finding carries one."""
    model_config = {"extra": "allow"}

    vulnerability: str = ""
    cwe: str = ""
    crt_category: str = ""
    confidence: Confidence = "none"
    severity: Optional[Severity] = None
    probability: float = 0.0
    ai_confidence: Optional[Confidence] = None


class RewardEstimate(BaseModel):
    model_config = {"extra": "allow"}

    available: bool = False
    currency: Optional[str] = None
    severity: Optional[Severity] = None
    min: Optional[int] = None
    max: Optional[int] = None
    reason: Optional[str] = None
    notes: Optional[str] = None


class AiAnalysis(BaseModel):
    model_config = {"extra": "allow"}

    used: bool = False
    verdict: Optional[str] = None


class DomXssSurface(BaseModel):
    model_config = {"extra": "allow"}

    url: str = ""
    sources: list[str] = Field(default_factory=list)
    sinks: list[str] = Field(default_factory=list)
    host: Optional[str] = None


class Finding(BaseModel):
    """Base finding — every stage extends via subclassing."""
    model_config = {"extra": "allow"}

    finding_id: str = ""
    status: FindingStatus = "FALSE"
    url: Optional[str] = None
    url_clean: Optional[str] = None
    method: str = "GET"
    injection_point: InjectionPoint = Field(default_factory=InjectionPoint)
    payload: PayloadRecord = Field(default_factory=PayloadRecord)
    evidence: FindingEvidence = Field(default_factory=FindingEvidence)
    classification: Classification = Field(default_factory=Classification)
    estimated_reward: Optional[RewardEstimate] = None
    ai_analysis: AiAnalysis = Field(default_factory=AiAnalysis)
    timestamp: float = Field(default_factory=time.time)


class HostFindingArtifact(FindingArtifact):
    """Base per-host finding artifact — stages extend via subclassing."""
    model_config = {"extra": "allow"}

    summary: dict[str, Any] = Field(default_factory=dict)
    url_inventory_sources: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[dict[str, Any]] = Field(default_factory=list)
    dom_xss_surface: list[DomXssSurface] = Field(default_factory=list)

    @property
    def confirmed(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "CONFIRMED"]

    @property
    def medium(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "MEDIUM"]

    @property
    def false_positives(self) -> list[Finding]:
        return [f for f in self.findings if f.status == "FALSE"]


class HostSummary(BaseModel):
    """Base host summary — stages extend via subclassing."""
    model_config = {"extra": "allow"}

    host: str = ""
    findings_confirmed: int = 0
    findings_medium: int = 0
    findings_total: int = 0
    gated_denials: int = 0
    duration_seconds: float = 0.0
    artifact: str = ""


class PayloadLibraryInfo(BaseModel):
    """Base payload library info."""
    model_config = {"extra": "allow"}
    path: str = ""
    destructive_patterns: int = 0


class StageResult(BaseModel):
    """Base run-level stage result — stages extend via subclassing."""
    model_config = {"extra": "allow"}

    schema_version: str = "1.0"
    stage: str = ""
    generated_at_iso: str = Field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S")
    )
    generated_at_epoch: float = Field(default_factory=time.time)

    hosts_in_live_scope: int = 0
    hosts_processed: int = 0
    allowed_hosts_gated: int = 0
    duration_seconds: float = 0.0

    totals: dict[str, Any] = Field(default_factory=dict)
    payload_library: dict[str, Any] = Field(default_factory=dict)

    profile: str = "balanced"
    scope_policy_enforced: bool = False

    hosts: list[HostSummary] = Field(default_factory=list)
    errors: list[dict[str, Any]] = Field(default_factory=list)
    dom_xss_surface: list[DomXssSurface] = Field(default_factory=list)


# =============================================================================
# STAGE 8 — SQLi
# =============================================================================

class SqliPayload(PayloadRecord):
    """SQLi payload — encodes raw payload + pair for boolean-blind."""
    encoded: str = ""
    pair_false_payload: Optional[str] = None


class SqliEvidence(FindingEvidence):
    """SQLi evidence — includes pair response for boolean-blind comparison."""
    pair_response: Optional[EvidencePair] = None


class SqliClassification(Classification):
    """SQLi classification adds the DBMS detected (from indicators)."""
    dbms: Optional[str] = None  # mysql | postgresql | mssql | oracle | sqlite | generic


class SqliFinding(Finding):
    payload: SqliPayload = Field(default_factory=SqliPayload)
    evidence: SqliEvidence = Field(default_factory=SqliEvidence)
    classification: SqliClassification = Field(default_factory=SqliClassification)


class SqliHostArtifact(HostFindingArtifact):
    findings: list[SqliFinding] = Field(default_factory=list)


class SqliTotals(BaseModel):
    model_config = {"extra": "allow"}
    injection_points_tested: int = 0
    payloads_sent: int = 0
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    ai_calls_used: int = 0
    ai_calls_budget: int = 0


class SqliPayloadLibrary(PayloadLibraryInfo):
    cases_enabled: int = 0


class SqliStageResult(StageResult):
    totals: SqliTotals = Field(default_factory=SqliTotals)  # type: ignore[assignment]
    payload_library: SqliPayloadLibrary = Field(default_factory=SqliPayloadLibrary)  # type: ignore[assignment]


# =============================================================================
# STAGE 9 — SSRF
# =============================================================================

class SsrfPayload(PayloadRecord):
    """SSRF payload — base shape is sufficient (tier/category already in base)."""


class SsrfEvidence(FindingEvidence):
    """SSRF evidence — indicators carry cloud_metadata:X / file_content:X etc."""


class SsrfClassification(Classification):
    """SSRF classification adds cloud provider + file kind + service kind."""
    cloud_provider: Optional[str] = None       # aws | gcp | azure | alibaba | digitalocean | oracle
    file_kind: Optional[str] = None            # etc_passwd | proc_environ | ssh_private_key | etc_hostname | etc_hosts
    internal_service_kind: Optional[str] = None  # redis | ssh | elasticsearch | mongodb | memcached | docker_api | kubernetes
    connection_error_kind: Optional[str] = None  # connection_refused | connection_timeout | network_unreachable | dns_failure


class SsrfFinding(Finding):
    payload: SsrfPayload = Field(default_factory=SsrfPayload)
    evidence: SsrfEvidence = Field(default_factory=SsrfEvidence)
    classification: SsrfClassification = Field(default_factory=SsrfClassification)


class SsrfHostArtifact(HostFindingArtifact):
    findings: list[SsrfFinding] = Field(default_factory=list)


class SsrfTotals(BaseModel):
    model_config = {"extra": "allow"}
    injection_points_tested: int = 0
    payloads_sent: int = 0
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    ai_calls_used: int = 0
    ai_calls_budget: int = 0


class SsrfPayloadLibrary(PayloadLibraryInfo):
    tier0_cases: int = 0
    tier1_cases: int = 0


class SsrfStageResult(StageResult):
    totals: SsrfTotals = Field(default_factory=SsrfTotals)  # type: ignore[assignment]
    payload_library: SsrfPayloadLibrary = Field(default_factory=SsrfPayloadLibrary)  # type: ignore[assignment]


# =============================================================================
# STAGE 10 — XSS
# =============================================================================

class XssPayload(PayloadRecord):
    """XSS payload — nonce anchor + injection context."""
    nonce: str = ""
    context: str = ""  # html_text | attribute | js_string | url | polyglot | any


class XssEvidence(FindingEvidence):
    """XSS evidence — includes encoding detection details."""


class XssClassification(Classification):
    """XSS classification adds the reflection type detected."""
    reflection_type: Optional[str] = None  # verbatim | partial | encoded | none


class XssFinding(Finding):
    payload: XssPayload = Field(default_factory=XssPayload)
    evidence: XssEvidence = Field(default_factory=XssEvidence)
    classification: XssClassification = Field(default_factory=XssClassification)


class XssHostArtifact(HostFindingArtifact):
    findings: list[XssFinding] = Field(default_factory=list)
    # dom_xss_surface inherited from base


class XssTotals(BaseModel):
    model_config = {"extra": "allow"}
    injection_points_tested: int = 0
    reflective_points_found: int = 0
    payloads_sent: int = 0
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    dom_xss_surface_count: int = 0
    ai_calls_used: int = 0
    ai_calls_budget: int = 0


class XssPayloadLibrary(PayloadLibraryInfo):
    canary_cases: int = 0
    tier1_cases: int = 0


class XssStageResult(StageResult):
    totals: XssTotals = Field(default_factory=XssTotals)  # type: ignore[assignment]
    payload_library: XssPayloadLibrary = Field(default_factory=XssPayloadLibrary)  # type: ignore[assignment]
    # dom_xss_surface inherited from base


# =============================================================================
# STAGE 11 — IDOR
# =============================================================================

class IdorPayload(PayloadRecord):
    """IDOR payload — mutated ID + the format we recognized it as."""
    id_format: str = ""  # numeric | uuid | md5 | sha1 | sha256 | email | base64 | hex_short | unknown


class IdorEvidence(FindingEvidence):
    """IDOR evidence — includes the PII differential."""
    pii_diff: Optional[PiiDiff] = None


class IdorClassification(Classification):
    """IDOR classification adds the PII leaked categories."""
    pii_leaked: list[str] = Field(default_factory=list)  # e.g. ["email", "phone_us"]


class IdorFinding(Finding):
    payload: IdorPayload = Field(default_factory=IdorPayload)
    evidence: IdorEvidence = Field(default_factory=IdorEvidence)
    classification: IdorClassification = Field(default_factory=IdorClassification)


class IdorHostArtifact(HostFindingArtifact):
    findings: list[IdorFinding] = Field(default_factory=list)


class IdorTotals(BaseModel):
    model_config = {"extra": "allow"}
    id_params_tested: int = 0
    mutations_sent: int = 0
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    ai_calls_used: int = 0
    ai_calls_budget: int = 0


class IdorPayloadLibrary(PayloadLibraryInfo):
    tier0_cases: int = 0
    tier1_cases: int = 0


class IdorStageResult(StageResult):
    totals: IdorTotals = Field(default_factory=IdorTotals)  # type: ignore[assignment]
    payload_library: IdorPayloadLibrary = Field(default_factory=IdorPayloadLibrary)  # type: ignore[assignment]


# =============================================================================
# STAGE 12 — RCE (proposed — will be confirmed when stage12_rce.py is built)
# =============================================================================

class RcePayload(PayloadRecord):
    """RCE payload — the injected command + its syntax family."""
    command: str = ""         # the command itself (e.g. "id", "sleep 5", "{{7*7}}")
    command_type: str = ""    # shell | os | template | expression | deserialization
    injection_context: str = ""  # url_query | form_body | header | json_body | cookie


class RceEvidence(FindingEvidence):
    """RCE evidence — command output / timing / callback signals."""
    command_output: str = ""             # actual output found in response body
    timing_delta: Optional[float] = None  # baseline_time -> response_time in seconds
    callback_received: bool = False       # OAST/DNS callback arrived


class RceClassification(Classification):
    """RCE classification adds the command type + output marker."""
    command_type: Optional[str] = None
    output_extracted: bool = False


class RceFinding(Finding):
    payload: RcePayload = Field(default_factory=RcePayload)
    evidence: RceEvidence = Field(default_factory=RceEvidence)
    classification: RceClassification = Field(default_factory=RceClassification)


class RceHostArtifact(HostFindingArtifact):
    findings: list[RceFinding] = Field(default_factory=list)


class RceTotals(BaseModel):
    model_config = {"extra": "allow"}
    injection_points_tested: int = 0
    payloads_sent: int = 0
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    ai_calls_used: int = 0
    ai_calls_budget: int = 0


class RcePayloadLibrary(PayloadLibraryInfo):
    cases_enabled: int = 0


class RceStageResult(StageResult):
    totals: RceTotals = Field(default_factory=RceTotals)  # type: ignore[assignment]
    payload_library: RcePayloadLibrary = Field(default_factory=RcePayloadLibrary)  # type: ignore[assignment]


# =============================================================================
# STAGE 13 — Business Logic Flaw (proposed)
# =============================================================================

class BlfPayload(PayloadRecord):
    """BLF payload — the mutation and what business field it targets."""
    mutation_type: str = ""   # price_change | quantity_change | workflow_skip | race_condition | discount_abuse | negative_value | ...
    target_field: str = ""    # e.g. "price", "quantity", "user_role", "discount_code"
    original_value: str = ""
    mutated_value: str = ""


class BlfEvidence(FindingEvidence):
    """BLF evidence — before/after state + business rule violated."""
    business_rule_violated: str = ""
    before_state: dict[str, Any] = Field(default_factory=dict)
    after_state: dict[str, Any] = Field(default_factory=dict)
    financial_impact_usd: Optional[float] = None


class BlfClassification(Classification):
    business_rule: Optional[str] = None


class BlfFinding(Finding):
    payload: BlfPayload = Field(default_factory=BlfPayload)
    evidence: BlfEvidence = Field(default_factory=BlfEvidence)
    classification: BlfClassification = Field(default_factory=BlfClassification)


class BlfHostArtifact(HostFindingArtifact):
    findings: list[BlfFinding] = Field(default_factory=list)


class BlfTotals(BaseModel):
    model_config = {"extra": "allow"}
    flows_tested: int = 0
    mutations_sent: int = 0
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    ai_calls_used: int = 0
    ai_calls_budget: int = 0


class BlfPayloadLibrary(PayloadLibraryInfo):
    cases_enabled: int = 0


class BlfStageResult(StageResult):
    totals: BlfTotals = Field(default_factory=BlfTotals)  # type: ignore[assignment]
    payload_library: BlfPayloadLibrary = Field(default_factory=BlfPayloadLibrary)  # type: ignore[assignment]


# =============================================================================
# STAGE 14 — BFLA (Broken Function Level Authorization) — proposed
# =============================================================================

class BflaPayload(PayloadRecord):
    """BFLA payload — function-level access probe."""
    function_path: str = ""
    function_method: str = "GET"
    role_required: str = ""     # admin | superuser | privileged
    role_used: str = ""         # the role actually used (admin/user/anonymous)
    privilege_escalation: bool = False
    original_path: str = ""     # the path the user CAN access


class BflaEvidence(FindingEvidence):
    """BFLA evidence — did the privileged function actually execute?"""
    function_executed: bool = False
    privileged_data_returned: bool = False
    admin_action_performed: bool = False


class BflaClassification(Classification):
    privilege_escalation: Optional[bool] = None


class BflaFinding(Finding):
    payload: BflaPayload = Field(default_factory=BflaPayload)
    evidence: BflaEvidence = Field(default_factory=BflaEvidence)
    classification: BflaClassification = Field(default_factory=BflaClassification)


class BflaHostArtifact(HostFindingArtifact):
    findings: list[BflaFinding] = Field(default_factory=list)


class BflaTotals(BaseModel):
    model_config = {"extra": "allow"}
    functions_tested: int = 0
    probes_sent: int = 0
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    ai_calls_used: int = 0
    ai_calls_budget: int = 0


class BflaPayloadLibrary(PayloadLibraryInfo):
    cases_enabled: int = 0


class BflaStageResult(StageResult):
    totals: BflaTotals = Field(default_factory=BflaTotals)  # type: ignore[assignment]
    payload_library: BflaPayloadLibrary = Field(default_factory=BflaPayloadLibrary)  # type: ignore[assignment]


# =============================================================================
# STAGE 15 — OAuth Misconfiguration (proposed)
# =============================================================================

class OauthPayload(PayloadRecord):
    """OAuth payload — the flow step + parameter manipulations."""
    oauth_flow_step: str = ""   # redirect_uri_manipulation | state_missing | scope_escalation | pkce_bypass | token_leak | code_interception | response_type_confusion
    client_id: str = ""
    redirect_uri_original: str = ""
    redirect_uri_mutated: str = ""
    scope_requested: str = ""
    scope_granted: str = ""
    state_param: str = ""


class OauthEvidence(FindingEvidence):
    """OAuth evidence — did the flow bypass actually land?"""
    token_leaked: bool = False
    code_leaked: bool = False
    state_bypassed: bool = False
    scope_escalated: bool = False
    redirect_achieved: bool = False


class OauthClassification(Classification):
    oauth_flow_step: Optional[str] = None


class OauthFinding(Finding):
    payload: OauthPayload = Field(default_factory=OauthPayload)
    evidence: OauthEvidence = Field(default_factory=OauthEvidence)
    classification: OauthClassification = Field(default_factory=OauthClassification)


class OauthHostArtifact(HostFindingArtifact):
    findings: list[OauthFinding] = Field(default_factory=list)


class OauthTotals(BaseModel):
    model_config = {"extra": "allow"}
    oauth_endpoints_found: int = 0
    flow_steps_tested: int = 0
    probes_sent: int = 0
    findings_total: int = 0
    findings_by_status: dict[str, int] = Field(default_factory=dict)
    ai_calls_used: int = 0
    ai_calls_budget: int = 0


class OauthPayloadLibrary(PayloadLibraryInfo):
    cases_enabled: int = 0


class OauthStageResult(StageResult):
    totals: OauthTotals = Field(default_factory=OauthTotals)  # type: ignore[assignment]
    payload_library: OauthPayloadLibrary = Field(default_factory=OauthPayloadLibrary)  # type: ignore[assignment]


# =============================================================================
# Union types — "any finding" / "any artifact" / "any result"
# =============================================================================

AnyFinding = Union[
    SqliFinding, SsrfFinding, XssFinding, IdorFinding,
    RceFinding, BlfFinding, BflaFinding, OauthFinding,
]

AnyHostArtifact = Union[
    SqliHostArtifact, SsrfHostArtifact, XssHostArtifact, IdorHostArtifact,
    RceHostArtifact, BlfHostArtifact, BflaHostArtifact, OauthHostArtifact,
]

AnyStageResult = Union[
    SqliStageResult, SsrfStageResult, XssStageResult, IdorStageResult,
    RceStageResult, BlfStageResult, BflaStageResult, OauthStageResult,
]

# Stage-name → model trio mapping (used by typed loaders below)
STAGE_MODELS: dict[str, dict[str, type]] = {
    "sqli":                  {"finding": SqliFinding, "host_artifact": SqliHostArtifact, "stage_result": SqliStageResult},
    "ssrf":                  {"finding": SsrfFinding, "host_artifact": SsrfHostArtifact, "stage_result": SsrfStageResult},
    "xss":                   {"finding": XssFinding,  "host_artifact": XssHostArtifact,  "stage_result": XssStageResult},
    "idor":                  {"finding": IdorFinding, "host_artifact": IdorHostArtifact, "stage_result": IdorStageResult},
    "rce":                   {"finding": RceFinding,  "host_artifact": RceHostArtifact,  "stage_result": RceStageResult},
    "business_logic_flaw":   {"finding": BlfFinding,  "host_artifact": BlfHostArtifact,  "stage_result": BlfStageResult},
    "bfla":                  {"finding": BflaFinding, "host_artifact": BflaHostArtifact, "stage_result": BflaStageResult},
    "oath_misconfiguration": {"finding": OauthFinding, "host_artifact": OauthHostArtifact, "stage_result": OauthStageResult},
}


# =============================================================================
# Event record
# =============================================================================

class EventRecord(BaseModel):
    model_config = {"extra": "allow"}

    ts: float
    iso: str
    stage: str
    host: str
    status: str
    cmd: Optional[list[str]] = None
    returncode: Optional[int] = None
    duration: Optional[float] = None
    error: Optional[str] = None


# =============================================================================
# Artifact registry
# =============================================================================

ARTIFACTS = {
    # --- Pre-stage manifests -------------------------------------------------
    "scope_policy":      "scope.json",
    "domains_input":     "domains.json",

    # --- Stage 1 -------------------------------------------------------------
    "scope_result":      "scope_result.json",
    "input_scope":       "input_scope.txt",
    "full_scope":        "full_scope.txt",

    # --- Stage 2 -------------------------------------------------------------
    "live_scope":        "live_scope.json",

    # --- Stages 3-7 — recon tool dirs ----------------------------------------
    "nmap_dir":          "nmap",
    "ffuf_dir":          "ffuf",
    "nikto_dir":         "nikto",
    "nuclei_dir":        "nuclei",
    "zap_dir":           "zap",

    # --- Stages 8-15 — finding stage dirs ------------------------------------
    "sqli_dir":                  "sqli",
    "ssrf_dir":                  "ssrf",
    "xss_dir":                   "xss",
    "idor_dir":                  "idor",
    "rce_dir":                   "rce",
    "business_logic_flaw_dir":   "business_logic_flaw",
    "bfla_dir":                  "bfla",
    "oath_misconfiguration_dir": "oath_misconfiguration",

    # --- Stages 8-15 — run-level result files --------------------------------
    "sqli_result":                  "sqli_result.json",
    "ssrf_result":                  "ssrf_result.json",
    "xss_result":                   "xss_result.json",
    "idor_result":                  "idor_result.json",
    "rce_result":                   "rce_result.json",
    "business_logic_flaw_result":   "business_logic_flaw_result.json",
    "bfla_result":                  "bfla_result.json",
    "oath_misconfiguration_result": "oath_misconfiguration_result.json",

    # --- Audit trail (Runner) ------------------------------------------------
    "events":            "events.jsonl",
    "human_log":         "ragnarok.log",
}


# =============================================================================
# Path helpers — recon
# =============================================================================

def scope_policy_path(run_dir: Path | str) -> Path:
    return Path(run_dir) / ARTIFACTS["scope_policy"]


def domains_input_path(run_dir: Path | str) -> Path:
    return Path(run_dir) / ARTIFACTS["domains_input"]


def nmap_path(run_dir: Path | str, host: str) -> Path:
    return Path(run_dir) / ARTIFACTS["nmap_dir"] / f"{host}.json"


def ffuf_path(run_dir: Path | str, host: str) -> Path:
    return Path(run_dir) / ARTIFACTS["ffuf_dir"] / f"{host}.json"


def nikto_path(run_dir: Path | str, host: str) -> Path:
    return Path(run_dir) / ARTIFACTS["nikto_dir"] / f"{host}.json"


def nuclei_path(run_dir: Path | str, host: str) -> Path:
    return Path(run_dir) / ARTIFACTS["nuclei_dir"] / f"{host}.jsonl"


def zap_path(run_dir: Path | str, host: str) -> Path:
    return Path(run_dir) / ARTIFACTS["zap_dir"] / f"{host}.json"


# =============================================================================
# Path helpers — findings (stages 8-15)
# =============================================================================

def _safe_token(s: str) -> str:
    """Filesystem-safe token. Matches the _safe_token helper in each stage."""
    return (
        re.sub(r"[^A-Za-z0-9._\-]+", "_", (s or "").strip().lower()).strip("._")
        or "unknown"
    )


def stage_finding_dir(run_dir: Path | str, stage: str) -> Path:
    key = f"{stage}_dir"
    dir_name = ARTIFACTS.get(key, stage)
    return Path(run_dir) / dir_name


def stage_finding_host_path(run_dir: Path | str, stage: str, host: str) -> Path:
    """Path to the per-host finding artifact for a stage."""
    safe_host = _safe_token(host)
    return (
        stage_finding_dir(run_dir, stage)
        / f"{safe_host}_path_{stage}_vulnerability.json"
    )


def stage_result_path(run_dir: Path | str, stage: str) -> Path:
    """Path to the run-level result file for a stage."""
    key = f"{stage}_result"
    filename = ARTIFACTS.get(key, f"{stage}_result.json")
    return Path(run_dir) / filename


# =============================================================================
# Loading helpers — generic (base types)
# =============================================================================

def load_host_findings(
    run_dir: Path | str, stage: str, host: str
) -> Optional[HostFindingArtifact]:
    """Load a per-host finding artifact. Uses stage-specific subclass when
    registered, else the base `HostFindingArtifact`. Returns None if missing."""
    path = stage_finding_host_path(run_dir, stage, host)
    if not path.exists():
        return None
    models = STAGE_MODELS.get(stage)
    cls = models["host_artifact"] if models else HostFindingArtifact
    return cls.model_validate_json(path.read_text(encoding="utf-8"))


def load_stage_result(
    run_dir: Path | str, stage: str
) -> Optional[StageResult]:
    """Load a run-level stage result. Uses stage-specific subclass when
    registered, else the base `StageResult`. Returns None if missing."""
    path = stage_result_path(run_dir, stage)
    if not path.exists():
        return None
    models = STAGE_MODELS.get(stage)
    cls = models["stage_result"] if models else StageResult
    return cls.model_validate_json(path.read_text(encoding="utf-8"))


def iter_stage_findings(
    run_dir: Path | str, stage: str
) -> list[Finding]:
    """Return all findings across all host artifacts for a stage."""
    result = load_stage_result(run_dir, stage)
    if result is None:
        return []

    findings: list[Finding] = []
    for host_summary in result.hosts:
        artifact = load_host_findings(run_dir, stage, host_summary.host)
        if artifact is not None:
            findings.extend(artifact.findings)
    return findings


def load_all_stage_findings(run_dir: Path | str) -> dict[str, list[Finding]]:
    """Return {stage_name: [findings]} across all 8 finding stages present."""
    out: dict[str, list[Finding]] = {}
    for stage in STAGE_MODELS.keys():
        findings = iter_stage_findings(run_dir, stage)
        if findings:
            out[stage] = findings
    return out


# =============================================================================
# Atomic write helper
# =============================================================================

def write_model_atomic(path: Path | str, model: BaseModel) -> Path:
    """Atomically write a Pydantic model as formatted JSON (fsync + replace)."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = model.model_dump_json(indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return dest
