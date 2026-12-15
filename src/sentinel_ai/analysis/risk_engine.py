import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.analysis.evidence import EvidenceRecord, HostEvidence, PortEvidence
from sentinel_ai.scanners.httpx import HTTPXAnalysis
from sentinel_ai.scanners.tls import CryptoInventoryItem, TLSAnalysis
from sentinel_ai.scanners.zap import ZAPAlert, ZAPAnalysis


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


class RiskReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    findings: tuple[RiskFinding, ...]
    crypto_posture_score: int = Field(default=0, ge=0, le=100)
    crypto_posture_label: Literal[
        "Quantum-Ready", "Transitional", "HNDL-Exposed", "Critical-Legacy"
    ] | None = None
    crypto_posture_assessed: bool = False
    crypto_inventory: tuple[CryptoInventoryItem, ...] = ()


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
    ) -> RiskReport:
        findings: list[RiskFinding] = []
        for host in evidence.normalized_output.hosts:
            findings.extend(self._evaluate_host(host))
        if tls_analysis is not None:
            findings.extend(
                self._evaluate_tls_analysis(
                    tls_analysis,
                    elevate_pqc_severity=(
                        asset_criticality == "high" or data_retention_years >= 5
                    ),
                )
            )
        if http_analysis is not None:
            findings.extend(self._evaluate_http_analysis(http_analysis))
        if zap_analysis is not None:
            findings.extend(self._evaluate_zap_analysis(zap_analysis))

        crypto_inventory = (
            _crypto_inventory(tls_analysis) if tls_analysis is not None else ()
        )
        crypto_score, crypto_label = _crypto_posture(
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
        )

    @staticmethod
    def _evaluate_http_analysis(analysis: HTTPXAnalysis) -> list[RiskFinding]:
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
            )
            for rule_id, title, severity, score, description in missing_headers
        ]

    @staticmethod
    def _evaluate_zap_analysis(analysis: ZAPAnalysis) -> list[RiskFinding]:
        return [_zap_finding(analysis.target, alert) for alert in analysis.alerts]

    @staticmethod
    def _evaluate_tls_analysis(
        analysis: TLSAnalysis,
        *,
        elevate_pqc_severity: bool = False,
    ) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        legacy_versions = {"TLSv1", "TLSv1.0", "TLSv1.1"}
        observed_legacy_versions = set(analysis.legacy_protocols_supported)
        if analysis.tls_version in legacy_versions:
            observed_legacy_versions.add(analysis.tls_version)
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
                )
            )

        weak_cipher = analysis.weak_cipher_suite
        if weak_cipher is None and analysis.status == "established":
            weak_cipher = analysis.cipher_suite
        if _is_weak_cipher(weak_cipher):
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
                )
            )

        tls_service_confirmed = (
            analysis.tls_service_confirmed
            if analysis.tls_service_confirmed is not None
            else analysis.status in {"established", "certificate_invalid"}
        )
        if tls_service_confirmed and analysis.post_quantum_status != "negotiated":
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
                )
            )
        return findings

    def _evaluate_host(self, host: HostEvidence) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for port in host.ports:
            if port.state != "open":
                continue
            findings.extend(self._evaluate_port(host, port))
        return findings

    @staticmethod
    def _evaluate_port(host: HostEvidence, port: PortEvidence) -> list[RiskFinding]:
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
    )


def _crypto_inventory(analysis: TLSAnalysis) -> tuple[CryptoInventoryItem, ...]:
    if analysis.crypto_inventory:
        return analysis.crypto_inventory
    status = (
        "confirmed"
        if analysis.post_quantum_status == "negotiated"
        else "client_unavailable"
        if analysis.post_quantum_status == "client_unavailable"
        else "not_confirmed"
    )
    days_remaining: int | None = None
    if analysis.certificate_expires_at is not None:
        try:
            expires_at = datetime.fromisoformat(analysis.certificate_expires_at)
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=UTC)
            days_remaining = (expires_at - datetime.now(UTC)).days
        except (OverflowError, ValueError):
            days_remaining = None
    return (
        CryptoInventoryItem(
            target=analysis.target,
            port=analysis.port,
            tls_version=analysis.tls_version,
            key_exchange_group=(
                analysis.post_quantum_group if status == "confirmed" else None
            ),
            cipher_suite=analysis.cipher_suite,
            cert_signature_algorithm=analysis.cert_signature_algorithm,
            cert_public_key_algorithm=analysis.cert_public_key_algorithm,
            cert_valid_until=analysis.certificate_expires_at,
            cert_days_remaining=days_remaining,
            pqc_hybrid_status=status,
            crypto_agility_ready=(
                days_remaining is not None and 0 <= days_remaining <= 90
            ),
        ),
    )


def _crypto_posture(
    analysis: TLSAnalysis | None,
    inventory: tuple[CryptoInventoryItem, ...],
) -> tuple[int, str | None]:
    if analysis is None:
        return 0, None
    inventory_item = inventory[0]
    score = 0
    if analysis.tls_version == "TLSv1.3":
        score += 60 if inventory_item.pqc_hybrid_status == "confirmed" else 35

    days_remaining = inventory_item.cert_days_remaining
    if days_remaining is None:
        score += 10
    elif 0 <= days_remaining <= 90:
        score += 40
    elif days_remaining <= 398:
        score += 20
    score = min(100, max(0, score))

    if score >= 80:
        label = "Quantum-Ready"
    elif score >= 55:
        label = "Transitional"
    elif score >= 25:
        label = "HNDL-Exposed"
    else:
        label = "Critical-Legacy"
    return score, label


def _web_finding(
    *,
    target: str,
    port: int,
    rule_id: str,
    title: str,
    severity: Severity,
    score: int,
    description: str,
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
    )


def _zap_finding(target: str, alert: ZAPAlert) -> RiskFinding:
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
    )


def _is_weak_cipher(cipher_suite: str | None) -> bool:
    if cipher_suite is None:
        return False
    cipher_tokens = set(re.split(r"[-_]", cipher_suite.upper()))
    return bool(cipher_tokens.intersection(_WEAK_CIPHER_TOKENS))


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
