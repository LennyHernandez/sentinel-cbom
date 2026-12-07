import re

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.analysis.risk_engine import RiskFinding, RiskReport

_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")


class FindingAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    business_impact: str
    remediation_steps: tuple[str, ...] = Field(min_length=1)
    verification_command: str


class AIAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_sha256: str
    findings: tuple[FindingAnalysis, ...]


class AIAnalyst:
    """Produce deterministic offline analysis for a validated risk-engine JSON report."""

    def analyze(self, risk_engine_json: str, evidence_sha256: str) -> AIAnalysis:
        if not isinstance(risk_engine_json, str):
            raise TypeError("RiskEngine input must be its JSON string")
        if not isinstance(evidence_sha256, str) or not _SHA256_PATTERN.fullmatch(
            evidence_sha256
        ):
            raise ValueError("Evidence SHA-256 must be 64 lowercase hexadecimal characters")

        risk_report = RiskReport.model_validate_json(risk_engine_json)
        return AIAnalysis(
            evidence_sha256=evidence_sha256,
            findings=tuple(
                self._analyze_finding(finding) for finding in risk_report.findings
            ),
        )

    @staticmethod
    def _analyze_finding(finding: RiskFinding) -> FindingAnalysis:
        templates = {
            "ftp_cleartext_risk": FindingAnalysis(
                business_impact=(
                    "If credentials or file transfers are not protected, an attacker "
                    "with network access may expose credentials or sensitive files."
                ),
                remediation_steps=(
                    "Disable FTP if it is not required.",
                    "If file transfer is required, use an approved encrypted alternative and restrict access.",
                ),
                verification_command=(
                    "MANUAL CHECK: Review the authorized host configuration and confirm "
                    "FTP is disabled or replaced with an approved encrypted service."
                ),
            ),
            "telnet_exposed": FindingAnalysis(
                business_impact=(
                    "If reachable by an unauthorized party, Telnet can expose credentials "
                    "and administrative session contents in transit."
                ),
                remediation_steps=(
                    "Disable the Telnet service where it is not explicitly required.",
                    "Use an approved encrypted remote-administration protocol and restrict access to managed administration paths.",
                ),
                verification_command=(
                    "MANUAL CHECK: Review the host service configuration and approved "
                    "network policy; confirm Telnet is disabled or its exception is documented."
                ),
            ),
            "smb_exposed": FindingAnalysis(
                business_impact=(
                    "Excessive SMB reachability or permissions can expose shared data "
                    "and increase the impact of compromised accounts."
                ),
                remediation_steps=(
                    "Restrict SMB reachability to required network segments.",
                    "Review share and account permissions and disable obsolete SMB protocol versions.",
                ),
                verification_command=(
                    "MANUAL CHECK: Review host SMB configuration, share permissions, "
                    "and the approved network boundary."
                ),
            ),
            "database_listener_exposed": FindingAnalysis(
                business_impact=(
                    "An unnecessarily reachable database may increase the risk of "
                    "unauthorized data access or service disruption."
                ),
                remediation_steps=(
                    "Restrict database access to explicitly approved application and administration systems.",
                    "Verify authentication, least-privilege access, and transport encryption in the database configuration.",
                ),
                verification_command=(
                    "MANUAL CHECK: Review the database listener configuration, access "
                    "policy, and TLS settings on the authorized host."
                ),
            ),
            "rdp_exposed": FindingAnalysis(
                business_impact=(
                    "Unrestricted remote-administration access can increase the chance "
                    "of account compromise leading to host-level access."
                ),
                remediation_steps=(
                    "Limit Remote Desktop access to approved administration paths and source networks.",
                    "Require strong authentication, including MFA where supported, and monitor administrative access.",
                ),
                verification_command=(
                    "MANUAL CHECK: Review the host's Remote Desktop policy, authentication "
                    "requirements, and approved access paths."
                ),
            ),
            "unsupported_service_version": FindingAnalysis(
                business_impact=(
                    "If the detected version is genuinely outside vendor support, it may "
                    "miss security fixes and increase maintenance risk."
                ),
                remediation_steps=(
                    "Confirm the exact installed package and its vendor support status.",
                    "Plan an upgrade to a supported release and validate compatibility before deployment.",
                ),
                verification_command=(
                    "MANUAL CHECK: Verify the installed package version and support "
                    "lifecycle using the host package inventory and vendor documentation."
                ),
            ),
            "open_service_observed": FindingAnalysis(
                business_impact=(
                    "An unexpected listener may expand the host's attack surface; this "
                    "observation alone does not establish a vulnerability."
                ),
                remediation_steps=(
                    "Confirm the service is required and owned by the responsible team.",
                    "Restrict access to approved users and network segments, or disable it if unnecessary.",
                ),
                verification_command=(
                    "MANUAL CHECK: Compare the observed service with the approved asset "
                    "inventory and host configuration."
                ),
            ),
        }
        try:
            return templates[finding.rule_id]
        except KeyError:
            return FindingAnalysis(
                business_impact=(
                    f"{finding.severity.value} finding: {finding.title}. "
                    "Assess potential confidentiality, integrity, and availability impact "
                    "in the context of this asset."
                ),
                remediation_steps=(
                    "Review the evidence and mapped controls with the asset owner.",
                    "Apply an approved remediation or document a risk exception.",
                ),
                verification_command=(
                    "MANUAL CHECK: Validate the finding against the authorized asset "
                    "configuration and current approved policy."
                ),
            )
