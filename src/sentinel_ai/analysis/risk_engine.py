import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.analysis.evidence import EvidenceRecord, HostEvidence, PortEvidence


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

    def evaluate(self, evidence: EvidenceRecord) -> RiskReport:
        findings: list[RiskFinding] = []
        for host in evidence.normalized_output.hosts:
            findings.extend(self._evaluate_host(host))

        return RiskReport(target=evidence.target, findings=tuple(findings))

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
