import hashlib
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from sentinel_cbom.analysis.cbom import build_cbom_assets, classify_obsolescence
from sentinel_cbom.analysis.evidence import (
    DiscardedEvidence,
    EvidenceRecord,
    HostEvidence,
    PortEvidence,
)
from sentinel_cbom.analysis.models import (
    CBOMAsset,
    CryptoInventoryItem,
    ScoreBreakdownItem,
)
from sentinel_cbom.scanners.httpx import HTTPXAnalysis
from sentinel_cbom.scanners.tls import TLSAnalysis
from sentinel_cbom.scanners.zap import ZAPAlert, ZAPAnalysis


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ControlMapping(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    framework: str
    control_id: str
    title: str
    rationale: str


class RiskFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str
    title: str
    severity: Severity
    base_score: int = Field(ge=0, le=100)
    description: str
    asset: tuple[str, ...]
    port: int = Field(ge=0, le=65535)
    protocol: str
    service: str | None = None
    observed_version: str | None = None
    controls: tuple[ControlMapping, ...]
    evidence_source: Literal["tls_probe", "httpx_probe", "nmap_xml", "zap_report"]
    verification_status: Literal["confirmed", "inferred"]
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


CryptoScoreBreakdownItem = ScoreBreakdownItem


class RiskReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    findings: tuple[RiskFinding, ...]
    crypto_posture_score: int = Field(default=0, ge=0, le=100)
    crypto_posture_label: Literal[
        "Quantum-Ready",
        "Transitional",
        "Transitional-Legacy",
        "HNDL-Exposed",
        "Critical-Legacy",
    ] | None = None
    crypto_posture_assessed: bool = False
    crypto_inventory: tuple[CryptoInventoryItem, ...] = ()
    cbom_assets: tuple[CBOMAsset, ...] = ()
    score_breakdown: tuple[ScoreBreakdownItem, ...] = ()
    crypto_agility_score: int = Field(default=0, ge=0, le=100)
    crypto_agility_label: Literal[
        "High-Agility", "Moderate-Agility", "Rigid-Legacy"
    ] = "Rigid-Legacy"
    crypto_agility_assessed: bool = False
    agility_breakdown: tuple[ScoreBreakdownItem, ...] = ()
    discarded_evidence: tuple[DiscardedEvidence, ...] = ()


_NETWORK_CONTROLS = (
    ControlMapping(
        framework="ISO/IEC 27001:2022",
        control_id="A.8.20",
        title="Network security",
        rationale="Review whether the observed network service is necessary and appropriately protected.",
    ),
    ControlMapping(
        framework="ISO/IEC 27001:2022",
        control_id="A.8.21",
        title="Security of network services",
        rationale="Review the security requirements and configuration of the exposed service.",
    ),
)
_MISCONFIGURATION_CONTROL = ControlMapping(
    framework="OWASP Top 10:2021",
    control_id="A05:2021",
    title="Security Misconfiguration",
    rationale="Applicable if the listener is unnecessary or exposed beyond its intended boundary.",
)
_OUTDATED_COMPONENT_CONTROLS = (
    ControlMapping(
        framework="ISO/IEC 27001:2022",
        control_id="A.8.8",
        title="Management of technical vulnerabilities",
        rationale="Confirm the vendor support lifecycle and apply an upgrade if the component is unsupported.",
    ),
    ControlMapping(
        framework="OWASP Top 10:2021",
        control_id="A06:2021",
        title="Vulnerable and Outdated Components",
        rationale="Confirm the component is outside vendor support and remediate or document an exception.",
    ),
)

_PORT_RULES: dict[int, tuple[str, int, str]] = {
    21: (
        "ftp_cleartext_risk",
        65,
        "FTP is exposed. The scan does not establish whether TLS is required or anonymous access is enabled.",
    ),
    23: (
        "telnet_exposed",
        85,
        "Telnet is exposed and does not protect session contents with transport encryption.",
    ),
    445: (
        "smb_exposed",
        80,
        "SMB is exposed. Review network reachability, sharing permissions, and protocol configuration.",
    ),
    1433: (
        "database_listener_exposed",
        65,
        "A database listener is exposed. The scan does not establish whether transport encryption or access restrictions are configured.",
    ),
    1521: (
        "database_listener_exposed",
        65,
        "A database listener is exposed. The scan does not establish whether transport encryption or access restrictions are configured.",
    ),
    3306: (
        "database_listener_exposed",
        65,
        "A database listener is exposed. The scan does not establish whether transport encryption or access restrictions are configured.",
    ),
    5432: (
        "database_listener_exposed",
        65,
        "A database listener is exposed. The scan does not establish whether transport encryption or access restrictions are configured.",
    ),
    6379: (
        "database_listener_exposed",
        65,
        "A database listener is exposed. The scan does not establish whether transport encryption or access restrictions are configured.",
    ),
    27017: (
        "database_listener_exposed",
        65,
        "A database listener is exposed. The scan does not establish whether transport encryption or access restrictions are configured.",
    ),
    3389: (
        "rdp_exposed",
        75,
        "Remote Desktop is exposed. Review access restrictions and authentication protections.",
    ),
}

_LEGACY_VERSION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "openssh",
        re.compile(r"^6(?:\.\d+)+(?:[a-z]\d*)?$", re.IGNORECASE),
        "OpenSSH 6.x is an unsupported release family; verify the installed vendor build and upgrade status.",
    ),
    (
        "apache",
        re.compile(r"^2\.2(?:\.\d+)+(?:[-+._a-z0-9]*)?$", re.IGNORECASE),
        "Apache HTTP Server 2.2.x is an unsupported release family; verify the installed vendor build and upgrade status.",
    ),
    (
        "openssl",
        re.compile(r"^1\.0(?:\.\d+)+(?:[a-z]\d*)?$", re.IGNORECASE),
        "OpenSSL 1.0.x is an unsupported release family; verify the installed vendor build and upgrade status.",
    ),
)
_VERSION_TOKEN = re.compile(r"^v?(\d+(?:\.\d+)+(?:[a-z]\d*)?)", re.IGNORECASE)


class RiskEngine:
    """Deterministic, evidence-based risk rules; scores are not CVSS ratings."""

    def evaluate(
        self,
        evidence: EvidenceRecord,
        tls_analysis: TLSAnalysis | None = None,
        http_analysis: HTTPXAnalysis | None = None,
        zap_analysis: ZAPAnalysis | None = None,
        *,
        asset_criticality: Literal["high", "medium", "low"] = "medium",
        data_retention_years: int = 1,
        discarded_evidence: tuple[DiscardedEvidence, ...] = (),
    ) -> RiskReport:
        findings: list[RiskFinding] = []
        for host in evidence.normalized_output.hosts:
            findings.extend(
                self._evaluate_host(
                    host,
                    source_sha256=evidence.raw_xml_sha256,
                )
            )
        if tls_analysis is not None:
            findings.extend(
                self._evaluate_tls_analysis(
                    tls_analysis,
                    source_sha256=_artifact_sha256(tls_analysis),
                    elevate_pqc_severity=(
                        asset_criticality == "high" or data_retention_years >= 5
                    ),
                )
            )
        if http_analysis is not None:
            findings.extend(
                self._evaluate_http_analysis(
                    http_analysis,
                    source_sha256=_artifact_sha256(http_analysis),
                )
            )
        if zap_analysis is not None:
            findings.extend(self._evaluate_zap_analysis(zap_analysis))

        crypto_inventory = (
            _crypto_inventory(tls_analysis) if tls_analysis is not None else ()
        )
        cbom_assets = build_cbom_assets(crypto_inventory)
        crypto_score, crypto_label, score_breakdown = _crypto_posture(
            tls_analysis,
            crypto_inventory,
        )
        agility_score, agility_label, agility_breakdown = _crypto_agility(
            tls_analysis,
            crypto_inventory,
        )
        return RiskReport(
            target=evidence.target,
            findings=tuple(findings),
            crypto_posture_score=crypto_score,
            crypto_posture_label=crypto_label,
            crypto_posture_assessed=tls_analysis is not None,
            crypto_inventory=crypto_inventory,
            cbom_assets=cbom_assets,
            score_breakdown=score_breakdown,
            crypto_agility_score=agility_score,
            crypto_agility_label=agility_label,
            crypto_agility_assessed=tls_analysis is not None,
            agility_breakdown=agility_breakdown,
            discarded_evidence=discarded_evidence,
        )

    @staticmethod
    def _evaluate_http_analysis(
        analysis: HTTPXAnalysis,
        *,
        source_sha256: str,
    ) -> list[RiskFinding]:
        if analysis.status_code is None:
            return []

        headers = {
            header.name.casefold(): header
            for header in analysis.security_headers
        }
        content_security_policy = headers.get("content-security-policy")
        has_frame_ancestors = (
            content_security_policy is not None
            and content_security_policy.value is not None
            and any(
                directive.strip().casefold() == "frame-ancestors"
                or directive.strip().casefold().startswith("frame-ancestors ")
                for directive in content_security_policy.value.split(";")
            )
        )
        final_scheme = urlsplit(analysis.final_url).scheme
        missing_headers: list[tuple[str, str, Severity, int, str]] = []

        if final_scheme == "https" and not headers["strict-transport-security"].present:
            missing_headers.append(
                (
                    "http_missing_hsts",
                    "Strict-Transport-Security header missing",
                    Severity.MEDIUM,
                    55,
                    "The HTTPS response does not include Strict-Transport-Security.",
                )
            )
        if not headers["content-security-policy"].present:
            missing_headers.append(
                (
                    "http_missing_csp",
                    "Content-Security-Policy header missing",
                    Severity.MEDIUM,
                    55,
                    "The response does not include a Content-Security-Policy header.",
                )
            )
        if not headers["x-frame-options"].present and not has_frame_ancestors:
            missing_headers.append(
                (
                    "http_missing_frame_protection",
                    "Clickjacking protection header missing",
                    Severity.LOW,
                    30,
                    "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
                )
            )
        if not headers["x-content-type-options"].present:
            missing_headers.append(
                (
                    "http_missing_nosniff",
                    "X-Content-Type-Options header missing",
                    Severity.LOW,
                    30,
                    "The response does not include X-Content-Type-Options: nosniff.",
                )
            )
        if (
            urlsplit(analysis.initial_url).scheme == "http"
            and not any(
                redirect.followed
                and urlsplit(redirect.from_url).scheme == "http"
                and urlsplit(redirect.to_url).scheme == "https"
                for redirect in analysis.redirects
            )
        ):
            missing_headers.append(
                (
                    "http_no_https_redirect",
                    "HTTP does not redirect to HTTPS",
                    Severity.MEDIUM,
                    55,
                    "The observed HTTP response did not redirect the target to HTTPS.",
                )
            )

        final_parts = urlsplit(analysis.final_url)
        port = final_parts.port or (443 if final_scheme == "https" else 80)
        return [
            _web_finding(
                target=analysis.target,
                port=port,
                rule_id=rule_id,
                title=title,
                severity=severity,
                score=score,
                description=description,
                source_sha256=source_sha256,
            )
            for rule_id, title, severity, score, description in missing_headers
        ]

    @staticmethod
    def _evaluate_zap_analysis(analysis: ZAPAnalysis) -> list[RiskFinding]:
        return [
            _zap_finding(
                analysis.target,
                alert,
                source_sha256=analysis.raw_report_sha256,
            )
            for alert in analysis.alerts
        ]

    @staticmethod
    def _evaluate_tls_analysis(
        analysis: TLSAnalysis,
        *,
        source_sha256: str,
        elevate_pqc_severity: bool = False,
    ) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        observed_legacy_versions = set(_legacy_tls_versions(analysis))
        if observed_legacy_versions:
            legacy_version_list = ", ".join(sorted(observed_legacy_versions))
            findings.append(
                _tls_finding(
                    analysis,
                    rule_id="tls_legacy_protocol",
                    title="Legacy TLS protocol negotiated",
                    severity=Severity.HIGH,
                    score=80,
                    description=(
                        f"The endpoint negotiated {legacy_version_list}, a deprecated "
                        "protocol version that does not meet current transport-security "
                        "expectations."
                    ),
                    observed_version=legacy_version_list,
                    source_sha256=source_sha256,
                )
            )

        if analysis.certificate_expired is True:
            findings.append(
                _tls_finding(
                    analysis,
                    rule_id="tls_expired_certificate",
                    title="TLS certificate is expired",
                    severity=Severity.HIGH,
                    score=80,
                    description=(
                        "Certificate validation failed because the peer certificate "
                        "is outside its validity period."
                    ),
                    source_sha256=source_sha256,
                )
            )
        elif analysis.certificate_valid is False:
            findings.append(
                _tls_finding(
                    analysis,
                    rule_id="tls_invalid_certificate",
                    title="TLS certificate validation failed",
                    severity=Severity.HIGH,
                    score=80,
                    description=(
                        "The certificate chain or hostname did not pass the default "
                        "trust and identity checks."
                    ),
                    source_sha256=source_sha256,
                )
            )

        weak_cipher = _confirmed_weak_cipher(analysis)
        if weak_cipher is not None:
            findings.append(
                _tls_finding(
                    analysis,
                    rule_id="tls_weak_cipher",
                    title="Weak TLS cipher suite negotiated",
                    severity=Severity.MEDIUM,
                    score=60,
                    description=(
                        f"The negotiated cipher suite {weak_cipher} uses a "
                        "deprecated or weak cryptographic algorithm."
                    ),
                    observed_version=weak_cipher,
                    source_sha256=source_sha256,
                )
            )

        tls_service_confirmed = (
            analysis.tls_service_confirmed
            if analysis.tls_service_confirmed is not None
            else analysis.status in {"established", "certificate_invalid"}
        )
        if tls_service_confirmed and not _pqc_hybrid_confirmed(analysis):
            not_assessed = analysis.post_quantum_status in {
                "client_unavailable",
                "not_tested",
            }
            severity = Severity.INFO if not_assessed else Severity.LOW
            score = 0 if not_assessed else 20
            if (
                elevate_pqc_severity
                and tls_service_confirmed
                and analysis.post_quantum_status == "not_confirmed"
            ):
                severity = Severity.HIGH
                score = 80
            findings.append(
                _tls_finding(
                    analysis,
                    rule_id="tls_pq_group_unconfirmed",
                    title="Hybrid post-quantum TLS group not confirmed",
                    severity=severity,
                    score=score,
                    description=(
                        "The local OpenSSL client cannot test X25519MLKEM768; this says "
                        "nothing about the server's support."
                        if analysis.post_quantum_status == "client_unavailable"
                        else "The probe did not produce enough information to verify "
                        "X25519MLKEM768."
                        if analysis.post_quantum_status == "not_tested"
                        else "X25519MLKEM768 was not confirmed by this handshake; this "
                        "does not by itself prove the server lacks support."
                    ),
                    verification_status="inferred",
                    source_sha256=source_sha256,
                )
            )
        return findings

    def _evaluate_host(
        self,
        host: HostEvidence,
        *,
        source_sha256: str,
    ) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for port in host.ports:
            if port.state != "open":
                continue
            findings.extend(
                self._evaluate_port(host, port, source_sha256=source_sha256)
            )
        return findings

    @staticmethod
    def _evaluate_port(
        host: HostEvidence,
        port: PortEvidence,
        *,
        source_sha256: str,
    ) -> list[RiskFinding]:
        service_name = port.service.name if port.service is not None else None
        product = port.service.product if port.service is not None else None
        version = port.service.version if port.service is not None else None
        asset = host.hostnames or host.addresses

        rule = _PORT_RULES.get(port.port)
        if rule is None:
            findings = [
                RiskFinding(
                    rule_id="open_service_observed",
                    title="Open network service observed",
                    severity=Severity.INFO,
                    base_score=0,
                    description="The evidence reports this network port as open; review whether the service is expected.",
                    asset=asset,
                    port=port.port,
                    protocol=port.protocol,
                    service=service_name or product,
                    observed_version=version,
                    controls=_NETWORK_CONTROLS,
                    evidence_source="nmap_xml",
                    verification_status=(
                        "confirmed" if rule is None else "inferred"
                    ),
                    source_sha256=source_sha256,
                )
            ]
        else:
            rule_id, score, description = rule
            findings = [
                RiskFinding(
                    rule_id=rule_id,
                    title=_PORT_TITLES[rule_id],
                    severity=_severity_for_score(score),
                    base_score=score,
                    description=description,
                    asset=asset,
                    port=port.port,
                    protocol=port.protocol,
                    service=service_name or product,
                    observed_version=version,
                    controls=(*_NETWORK_CONTROLS, _MISCONFIGURATION_CONTROL),
                    evidence_source="nmap_xml",
                    verification_status="inferred",
                    source_sha256=source_sha256,
                )
            ]

        legacy_description = (
            _legacy_version_description(product, service_name, version)
            if version is not None
            else None
        )
        if legacy_description is not None:
            findings.append(
                RiskFinding(
                    rule_id="unsupported_service_version",
                    title="Potentially unsupported service version",
                    severity=Severity.HIGH,
                    base_score=80,
                    description=(
                        f"{legacy_description} "
                        "Nmap identification can be incomplete or vendor-backported; "
                        "verify the exact package and vendor support status."
                    ),
                    asset=asset,
                    port=port.port,
                    protocol=port.protocol,
                    service=product or service_name,
                    observed_version=version,
                    controls=_OUTDATED_COMPONENT_CONTROLS,
                    evidence_source="nmap_xml",
                    verification_status="inferred",
                    source_sha256=source_sha256,
                )
            )
        return findings


_PORT_TITLES = {
    "ftp_cleartext_risk": "FTP service exposed",
    "telnet_exposed": "Telnet service exposed",
    "smb_exposed": "SMB service exposed",
    "database_listener_exposed": "Database listener exposed",
    "rdp_exposed": "Remote Desktop service exposed",
}
_CRYPTOGRAPHY_CONTROLS = (
    ControlMapping(
        framework="ISO/IEC 27001:2022",
        control_id="A.8.24",
        title="Use of cryptography",
        rationale="Review cryptographic protocols, algorithms, and certificate validation against organizational policy.",
    ),
    ControlMapping(
        framework="ISO/IEC 27001:2022",
        control_id="A.8.21",
        title="Security of network services",
        rationale="Review transport security requirements for the exposed network service.",
    ),
)
_WEAK_CIPHER_TOKENS = {
    "RC4",
    "3DES",
    "DES",
    "NULL",
    "EXPORT",
    "MD5",
    "ANON",
    "ADH",
    "AECDH",
}
_WEB_CONTROLS = (
    ControlMapping(
        framework="ISO/IEC 27001:2022",
        control_id="A.8.21",
        title="Security of network services",
        rationale="Review secure transport and web-service configuration.",
    ),
    ControlMapping(
        framework="OWASP Top 10:2021",
        control_id="A05:2021",
        title="Security Misconfiguration",
        rationale="Review missing or unsafe web security configuration.",
    ),
)
_COOKIE_CONTROLS = (
    ControlMapping(
        framework="ISO/IEC 27001:2022",
        control_id="A.8.5",
        title="Secure authentication",
        rationale="Protect authentication and session cookies from unintended access.",
    ),
    ControlMapping(
        framework="OWASP Top 10:2021",
        control_id="A07:2021",
        title="Identification and Authentication Failures",
        rationale="Cookie flags help protect authenticated sessions.",
    ),
)


def _tls_finding(
    analysis: TLSAnalysis,
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    score: int,
    description: str,
    source_sha256: str,
    verification_status: Literal["confirmed", "inferred"] = "confirmed",
    observed_version: str | None = None,
) -> RiskFinding:
    return RiskFinding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        base_score=score,
        description=description,
        asset=tuple(dict.fromkeys((analysis.target, analysis.resolved_ip))),
        port=analysis.port,
        protocol="tcp",
        service="TLS",
        observed_version=observed_version or analysis.tls_version,
        controls=_CRYPTOGRAPHY_CONTROLS,
        evidence_source="tls_probe",
        verification_status=verification_status,
        source_sha256=source_sha256,
    )


def _crypto_inventory(analysis: TLSAnalysis) -> tuple[CryptoInventoryItem, ...]:
    status = (
        "confirmed"
        if _pqc_hybrid_confirmed(analysis)
        else "client_unavailable"
        if analysis.post_quantum_status == "client_unavailable"
        else "not_confirmed"
    )
    days_remaining: int | None = (
        analysis.crypto_inventory[0].cert_days_remaining
        if analysis.crypto_inventory
        else None
    )
    if not analysis.crypto_inventory and analysis.certificate_expires_at is not None:
        try:
            expires_at = datetime.fromisoformat(analysis.certificate_expires_at)
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            days_remaining = (expires_at - datetime.now(UTC)).days
        except (OverflowError, ValueError):
            days_remaining = None
    tls_version = analysis.tls_version
    status_label, reason, reference, recommendation = classify_obsolescence(
        "protocol",
        tls_version or "Unknown",
    )
    key_exchange_group = (
        analysis.post_quantum_group
        if status == "confirmed"
        else _observed_key_exchange_group(analysis)
    )
    return (
        CryptoInventoryItem(
            target=analysis.target,
            port=analysis.port,
            tls_version=tls_version,
            key_exchange_group=key_exchange_group,
            cipher_suite=analysis.cipher_suite,
            cert_signature_algorithm=analysis.cert_signature_algorithm,
            cert_public_key_algorithm=analysis.cert_public_key_algorithm,
            cert_public_key_size=analysis.cert_public_key_size,
            cert_valid_until=analysis.certificate_expires_at,
            cert_days_remaining=days_remaining,
            cert_expired=analysis.certificate_expired,
            pqc_hybrid_status=status,
            crypto_agility_ready=(
                days_remaining is not None and 0 <= days_remaining <= 90
            ),
            asset_type="protocol",
            obsolescence_status=status_label,
            obsolescence_reason=reason,
            standard_reference=reference,
            migration_recommendation=recommendation,
        ),
    )


def _observed_key_exchange_group(analysis: TLSAnalysis) -> str | None:
    if analysis.post_quantum_status != "not_confirmed":
        return None
    for note in analysis.probe_notes:
        match = re.search(
            r"negotiated tls1\.3 group:\s*([A-Za-z0-9._-]+)",
            note,
            re.IGNORECASE,
        )
        if match is not None:
            return match.group(1).rstrip(".,;:")
    return None


def _crypto_posture(
    analysis: TLSAnalysis | None,
    inventory: tuple[CryptoInventoryItem, ...],
) -> tuple[int, str | None, tuple[CryptoScoreBreakdownItem, ...]]:
    if analysis is None:
        return 0, None, ()
    inventory_item = inventory[0]
    breakdown: list[CryptoScoreBreakdownItem] = []
    score = 0
    if analysis.tls_version == "TLSv1.3":
        hybrid_confirmed = _pqc_hybrid_confirmed(analysis)
        points = 60 if hybrid_confirmed else 35
        reason = (
            "TLS 1.3 negotiated the X25519MLKEM768 hybrid group."
            if hybrid_confirmed
            else "TLS 1.3 was negotiated, but hybrid PQC was not confirmed."
        )
    else:
        points = 0
        reason = (
            f"{analysis.tls_version or 'No TLS version'} does not qualify for "
            "TLS 1.3 HNDL-resistance points."
        )
    score += points
    breakdown.append(
        CryptoScoreBreakdownItem(
            rule="tls_hndl_resistance",
            points_applied=points,
            reason=reason,
        )
    )

    days_remaining = inventory_item.cert_days_remaining
    if days_remaining is None:
        points = 10
        reason = "Certificate lifetime is unavailable; apply the neutral baseline."
    elif 0 <= days_remaining <= 90:
        points = 40
        reason = f"Certificate expires in {days_remaining} days (within 90 days)."
    elif 91 <= days_remaining <= 398:
        points = 20
        reason = f"Certificate expires in {days_remaining} days (within 398 days)."
    else:
        points = 0
        reason = (
            "Certificate is expired."
            if days_remaining < 0
            else f"Certificate lifetime exceeds 398 days ({days_remaining} days)."
        )
    score += points
    breakdown.append(
        CryptoScoreBreakdownItem(
            rule="certificate_crypto_agility",
            points_applied=points,
            reason=reason,
        )
    )

    legacy_versions = _legacy_tls_versions(analysis)
    if legacy_versions:
        score -= 20
        breakdown.append(
            CryptoScoreBreakdownItem(
                rule="legacy_tls_versions",
                points_applied=-20,
                reason=(
                    "Legacy TLS versions remain accepted: "
                    f"{', '.join(legacy_versions)}."
                ),
            )
        )

    weak_cipher = _confirmed_weak_cipher(analysis)
    if weak_cipher is not None:
        score -= 15
        breakdown.append(
            CryptoScoreBreakdownItem(
                rule="weak_cipher",
                points_applied=-15,
                reason=f"Weak cipher suite was confirmed: {weak_cipher}.",
            )
        )

    bounded_score = min(100, max(0, score))
    if bounded_score != score:
        breakdown.append(
            CryptoScoreBreakdownItem(
                rule="score_bounds",
                points_applied=bounded_score - score,
                reason="The score is bounded to the 0–100 range.",
            )
        )
    score = bounded_score

    if legacy_versions and score >= 55:
        label = "Transitional-Legacy"
    elif score >= 80:
        label = "Quantum-Ready"
    elif score >= 55:
        label = "Transitional"
    elif score >= 25:
        label = "HNDL-Exposed"
    else:
        label = "Critical-Legacy"
    return score, label, tuple(breakdown)


def _crypto_agility(
    analysis: TLSAnalysis | None,
    inventory: tuple[CryptoInventoryItem, ...],
) -> tuple[int, str, tuple[ScoreBreakdownItem, ...]]:
    if analysis is None:
        return 0, "Rigid-Legacy", ()

    item = inventory[0]
    breakdown: list[ScoreBreakdownItem] = []
    score = 0
    days_remaining = item.cert_days_remaining
    if days_remaining is not None and 0 <= days_remaining <= 90:
        rotation_points = 40
        rotation_reason = (
            f"Certificate expires in {days_remaining} days; within the 90-day "
            "rotation window."
        )
    elif days_remaining is not None and 91 <= days_remaining <= 398:
        rotation_points = 20
        rotation_reason = (
            f"Certificate expires in {days_remaining} days; within the 398-day "
            "maximum window."
        )
    else:
        rotation_points = 0
        rotation_reason = (
            "Certificate is expired."
            if days_remaining is not None and days_remaining < 0
            else "Certificate expires after 398 days or its remaining lifetime is unknown."
        )
    score += rotation_points
    breakdown.append(
        ScoreBreakdownItem(
            rule="certificate_rotation_window",
            points_applied=rotation_points,
            reason=rotation_reason,
        )
    )

    legacy_versions = _legacy_tls_versions(analysis)
    legacy_points = 0 if legacy_versions else 25
    legacy_reason = (
        f"Legacy TLS protocols are accepted: {', '.join(legacy_versions)}."
        if legacy_versions
        else "No TLS 1.0 or TLS 1.1 support was detected."
    )
    score += legacy_points
    breakdown.append(
        ScoreBreakdownItem(
            rule="legacy_protocol_support",
            points_applied=legacy_points,
            reason=legacy_reason,
        )
    )

    signature_algorithm = (analysis.cert_signature_algorithm or "").casefold()
    public_key_algorithm = (analysis.cert_public_key_algorithm or "").casefold()
    if (
        "ecdsa" in signature_algorithm
        or "ed25519" in signature_algorithm
        or "ed25519" in public_key_algorithm
        or "ecpublickey" in public_key_algorithm
    ):
        algorithm_points = 20
        algorithm_reason = "Certificate uses ECDSA or Ed25519."
    elif (
        ("rsa" in signature_algorithm or "rsa" in public_key_algorithm)
        and analysis.cert_public_key_size is not None
        and analysis.cert_public_key_size >= 2048
    ):
        algorithm_points = 10
        algorithm_reason = (
            f"Certificate uses RSA with a {analysis.cert_public_key_size}-bit public key."
        )
    else:
        algorithm_points = 0
        algorithm_reason = (
            "Certificate signing or public-key algorithm is unknown or below policy."
        )
    score += algorithm_points
    breakdown.append(
        ScoreBreakdownItem(
            rule="certificate_algorithm_modernity",
            points_applied=algorithm_points,
            reason=algorithm_reason,
        )
    )

    if _pqc_hybrid_confirmed(analysis):
        negotiation_points = 15
        negotiation_reason = "X25519MLKEM768 hybrid negotiation was confirmed."
    elif (
        analysis.tls_version == "TLSv1.3"
        and analysis.post_quantum_status == "not_confirmed"
    ):
        negotiation_points = 8
        negotiation_reason = "TLS 1.3 was negotiated without confirmed hybrid PQC."
    else:
        negotiation_points = 0
        negotiation_reason = "Modern or hybrid negotiation was not confirmed."
    score += negotiation_points
    breakdown.append(
        ScoreBreakdownItem(
            rule="modern_key_exchange",
            points_applied=negotiation_points,
            reason=negotiation_reason,
        )
    )

    if score >= 80:
        label = "High-Agility"
    elif score >= 50:
        label = "Moderate-Agility"
    else:
        label = "Rigid-Legacy"
    return score, label, tuple(breakdown)


def _web_finding(
    *,
    target: str,
    port: int,
    rule_id: str,
    title: str,
    severity: Severity,
    score: int,
    description: str,
    source_sha256: str,
) -> RiskFinding:
    return RiskFinding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        base_score=score,
        description=description,
        asset=(target,),
        port=port,
        protocol="tcp",
        service="HTTP",
        controls=_WEB_CONTROLS,
        evidence_source="httpx_probe",
        verification_status="confirmed",
        source_sha256=source_sha256,
    )


def _zap_finding(
    target: str,
    alert: ZAPAlert,
    *,
    source_sha256: str,
) -> RiskFinding:
    normalized_name = alert.name.casefold()
    if "cookie" in normalized_name and (
        "httponly" in normalized_name or "http only" in normalized_name
    ):
        rule_id = "zap_cookie_missing_httponly"
        controls = _COOKIE_CONTROLS
    elif "cookie" in normalized_name and "secure" in normalized_name:
        rule_id = "zap_cookie_missing_secure"
        controls = _COOKIE_CONTROLS
    elif any(
        marker in normalized_name
        for marker in (
            "information disclosure",
            "information exposure",
            "information leak",
        )
    ):
        rule_id = "zap_information_exposure"
        controls = _WEB_CONTROLS
    else:
        plugin_suffix = re.sub(r"[^a-z0-9]+", "_", (alert.plugin_id or "").casefold())
        rule_id = f"zap_alert_{plugin_suffix or 'reported'}"
        controls = _WEB_CONTROLS

    severity = Severity(alert.severity)
    score = {
        Severity.CRITICAL: 95,
        Severity.HIGH: 80,
        Severity.MEDIUM: 55,
        Severity.LOW: 30,
        Severity.INFO: 0,
    }[severity]
    port = 80
    if alert.url:
        parts = urlsplit(alert.url)
        port = parts.port or (443 if parts.scheme == "https" else 80)

    description = f"OWASP ZAP reported: {alert.description}"
    if alert.evidence:
        description = f"{description} Evidence: {alert.evidence}"
    if alert.solution:
        description = f"{description} Suggested solution: {alert.solution}"

    return RiskFinding(
        rule_id=rule_id,
        title=alert.name,
        severity=severity,
        base_score=score,
        description=description,
        asset=(target,),
        port=port,
        protocol="tcp",
        service="Web application",
        controls=controls,
        evidence_source="zap_report",
        verification_status="inferred",
        source_sha256=source_sha256,
    )


def _is_weak_cipher(cipher_suite: str | None) -> bool:
    if cipher_suite is None:
        return False
    cipher_tokens = set(re.split(r"[-_]", cipher_suite.upper()))
    return bool(cipher_tokens.intersection(_WEAK_CIPHER_TOKENS))


def _legacy_tls_versions(analysis: TLSAnalysis) -> tuple[str, ...]:
    legacy_versions = {"TLSv1", "TLSv1.0", "TLSv1.1"}
    observed = set(analysis.legacy_protocols_supported).intersection(legacy_versions)
    if analysis.tls_version in legacy_versions:
        observed.add(analysis.tls_version)
    return tuple(sorted(observed))


def _pqc_hybrid_confirmed(analysis: TLSAnalysis) -> bool:
    return (
        analysis.post_quantum_status == "negotiated"
        and analysis.post_quantum_group == "X25519MLKEM768"
    )


def _confirmed_weak_cipher(analysis: TLSAnalysis) -> str | None:
    cipher_suite = analysis.weak_cipher_suite
    if cipher_suite is None and analysis.status == "established":
        cipher_suite = analysis.cipher_suite
    return cipher_suite if _is_weak_cipher(cipher_suite) else None


def _artifact_sha256(artifact: BaseModel) -> str:
    return hashlib.sha256(artifact.model_dump_json().encode("utf-8")).hexdigest()


def _severity_for_score(score: int) -> Severity:
    if score >= 90:
        return Severity.CRITICAL
    if score >= 75:
        return Severity.HIGH
    if score >= 50:
        return Severity.MEDIUM
    if score >= 20:
        return Severity.LOW
    return Severity.INFO


def _legacy_version_description(
    product: str | None,
    service_name: str | None,
    version: str,
) -> str | None:
    product_identity = f"{product or ''} {service_name or ''}".casefold()
    version_match = _VERSION_TOKEN.match(version.strip())
    if version_match is None:
        return None

    normalized_version = version_match.group(1)
    for product_key, version_pattern, description in _LEGACY_VERSION_RULES:
        if product_key in product_identity and version_pattern.fullmatch(normalized_version):
            return description
    return None
