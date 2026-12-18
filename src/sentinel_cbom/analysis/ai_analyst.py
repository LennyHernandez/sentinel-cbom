import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel_cbom.analysis.models import ScoreBreakdownItem
from sentinel_cbom.analysis.risk_engine import (
    RiskFinding,
    RiskReport,
)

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
    crypto_posture_score: int = Field(ge=0, le=100)
    crypto_posture_label: Literal[
        "Quantum-Ready",
        "Transitional",
        "Transitional-Legacy",
        "HNDL-Exposed",
        "Critical-Legacy",
    ] | None
    score_breakdown: tuple[ScoreBreakdownItem, ...]
    crypto_agility_score: int = Field(ge=0, le=100)
    crypto_agility_label: Literal[
        "High-Agility", "Moderate-Agility", "Rigid-Legacy"
    ]
    crypto_agility_assessed: bool
    agility_breakdown: tuple[ScoreBreakdownItem, ...]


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
            crypto_posture_score=risk_report.crypto_posture_score,
            crypto_posture_label=risk_report.crypto_posture_label,
            score_breakdown=risk_report.score_breakdown,
            crypto_agility_score=risk_report.crypto_agility_score,
            crypto_agility_label=risk_report.crypto_agility_label,
            crypto_agility_assessed=risk_report.crypto_agility_assessed,
            agility_breakdown=risk_report.agility_breakdown,
        )

    @staticmethod
    def _analyze_finding(finding: RiskFinding) -> FindingAnalysis:
        if (
            finding.rule_id == "tls_pq_group_unconfirmed"
            and finding.severity.value == "HIGH"
        ):
            return FindingAnalysis(
                business_impact=(
                    "This exposed, high-priority asset lacks confirmed hybrid "
                    "post-quantum key exchange. Long-retention data may face "
                    "Harvest Now, Decrypt Later exposure; this is a migration "
                    "priority, not proof of a current compromise."
                ),
                remediation_steps=(
                    "Prioritize a TLS 1.3 deployment that supports X25519MLKEM768.",
                    "Verify hybrid negotiation with a supported client and track the migration against the asset's data-retention requirements.",
                ),
                verification_command=(
                    "MANUAL CHECK: Re-run the authorized TLS assessment and confirm "
                    "X25519MLKEM768 is negotiated for the endpoint."
                ),
            )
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
            "tls_legacy_protocol": FindingAnalysis(
                business_impact=(
                    "Legacy TLS may allow weaker transport protections and can fail "
                    "current security or compliance requirements."
                ),
                remediation_steps=(
                    "Disable TLS 1.0 and TLS 1.1 on the service.",
                    "Require TLS 1.2 or newer and verify client compatibility.",
                ),
                verification_command=(
                    "MANUAL CHECK: Review the service TLS policy and confirm a "
                    "re-authorized handshake negotiates TLS 1.2 or newer."
                ),
            ),
            "tls_expired_certificate": FindingAnalysis(
                business_impact=(
                    "An expired certificate causes clients to reject the service "
                    "identity and may interrupt trusted connections."
                ),
                remediation_steps=(
                    "Renew the certificate through the approved certificate authority.",
                    "Verify the deployed chain, hostname, and renewal monitoring after replacement.",
                ),
                verification_command=(
                    "MANUAL CHECK: Confirm the replacement certificate is in date and "
                    "passes the standard trust and hostname checks."
                ),
            ),
            "tls_invalid_certificate": FindingAnalysis(
                business_impact=(
                    "Clients cannot reliably establish the service identity when "
                    "certificate trust or hostname validation fails."
                ),
                remediation_steps=(
                    "Correct the certificate name, trust chain, or deployment configuration indicated by the validation error.",
                    "Use a certificate issued by an approved authority and deploy required intermediates.",
                ),
                verification_command=(
                    "MANUAL CHECK: Confirm the certificate chain and hostname validate "
                    "with the organization's standard trust store."
                ),
            ),
            "tls_weak_cipher": FindingAnalysis(
                business_impact=(
                    "A deprecated cipher can weaken confidentiality or integrity of "
                    "traffic protected by the service."
                ),
                remediation_steps=(
                    "Remove the reported weak cipher from the service's TLS policy.",
                    "Prefer currently approved TLS 1.2 or TLS 1.3 cipher suites.",
                ),
                verification_command=(
                    "MANUAL CHECK: Review the service cipher policy and verify only "
                    "approved cipher suites are negotiated."
                ),
            ),
            "tls_pq_group_unconfirmed": FindingAnalysis(
                business_impact=(
                    "Post-quantum readiness was not confirmed; this is a readiness "
                    "gap, not evidence that the endpoint is currently vulnerable."
                ),
                remediation_steps=(
                    "Confirm the TLS client and server support the X25519MLKEM768 hybrid group.",
                    "Track vendor support and test hybrid negotiation in a controlled environment before enabling it in production.",
                ),
                verification_command=(
                    "MANUAL CHECK: Verify X25519MLKEM768 support in both TLS stacks; "
                    "treat client-side unsupported status as unassessed."
                ),
            ),
            "http_missing_hsts": FindingAnalysis(
                business_impact=(
                    "Without HSTS, browsers may be more susceptible to downgrade "
                    "or insecure first-connection behavior."
                ),
                remediation_steps=(
                    "Enable Strict-Transport-Security on HTTPS responses after confirming HTTPS is correctly deployed.",
                    "Choose an approved max-age and include subdomains only when all affected hosts support HTTPS.",
                ),
                verification_command=(
                    "MANUAL CHECK: Request the authorized HTTPS endpoint and confirm "
                    "the Strict-Transport-Security header has the approved policy."
                ),
            ),
            "http_missing_csp": FindingAnalysis(
                business_impact=(
                    "A missing Content-Security-Policy removes a browser-side defense "
                    "that can limit the impact of some content injection issues."
                ),
                remediation_steps=(
                    "Define and deploy a Content-Security-Policy appropriate to the application.",
                    "Test the policy in report-only mode before enforcing it where compatibility requires.",
                ),
                verification_command=(
                    "MANUAL CHECK: Confirm the authorized response includes the "
                    "approved Content-Security-Policy and validate it against application requirements."
                ),
            ),
            "http_missing_frame_protection": FindingAnalysis(
                business_impact=(
                    "Without frame protection, pages may be exposed to clickjacking "
                    "if they contain sensitive interactions."
                ),
                remediation_steps=(
                    "Set an appropriate CSP frame-ancestors directive or X-Frame-Options policy.",
                    "Verify any approved embedding requirements before restricting framing.",
                ),
                verification_command=(
                    "MANUAL CHECK: Inspect the authorized response and confirm a "
                    "suitable frame-ancestors directive or X-Frame-Options value."
                ),
            ),
            "http_missing_nosniff": FindingAnalysis(
                business_impact=(
                    "Without nosniff, some browsers may interpret content using a "
                    "type different from the one declared by the server."
                ),
                remediation_steps=(
                    "Set X-Content-Type-Options: nosniff on applicable responses.",
                    "Verify responses use correct Content-Type values before enabling the policy."
                ),
                verification_command=(
                    "MANUAL CHECK: Confirm the authorized response includes "
                    "X-Content-Type-Options: nosniff."
                ),
            ),
            "http_no_https_redirect": FindingAnalysis(
                business_impact=(
                    "Users reaching the HTTP endpoint may continue over an unencrypted "
                    "connection if secure transport is not enforced."
                ),
                remediation_steps=(
                    "Configure the HTTP endpoint to redirect to the corresponding HTTPS URL.",
                    "Verify the redirect preserves the intended host and does not create an open redirect."
                ),
                verification_command=(
                    "MANUAL CHECK: Request the authorized HTTP endpoint and confirm "
                    "it redirects to HTTPS on the same approved host."
                ),
            ),
            "zap_cookie_missing_httponly": FindingAnalysis(
                business_impact=(
                    "A session cookie without HttpOnly may be accessible to client-side "
                    "scripts, increasing the impact of script injection."
                ),
                remediation_steps=(
                    "Set the HttpOnly attribute on session and authentication cookies.",
                    "Confirm application features do not require script access to those cookies."
                ),
                verification_command=(
                    "MANUAL CHECK: Review the authorized response's Set-Cookie "
                    "attributes and confirm sensitive cookies include HttpOnly."
                ),
            ),
            "zap_cookie_missing_secure": FindingAnalysis(
                business_impact=(
                    "A cookie without Secure may be transmitted over an unencrypted "
                    "HTTP connection."
                ),
                remediation_steps=(
                    "Set the Secure attribute on sensitive cookies and serve them only over HTTPS.",
                    "Verify all application routes use HTTPS before enforcing the attribute."
                ),
                verification_command=(
                    "MANUAL CHECK: Review the authorized response's Set-Cookie "
                    "attributes and confirm sensitive cookies include Secure."
                ),
            ),
            "zap_information_exposure": FindingAnalysis(
                business_impact=(
                    "The reported response may disclose implementation or operational "
                    "details that are not intended for public access."
                ),
                remediation_steps=(
                    "Review the reported response and remove unnecessary identifying or sensitive details.",
                    "Confirm error pages and diagnostic endpoints follow the approved disclosure policy."
                ),
                verification_command=(
                    "MANUAL CHECK: Re-ingest a fresh passive ZAP report after remediation "
                    "and verify the information-exposure alert is resolved."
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
