import re
from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from sentinel_cbom.analysis.ai_analyst import AIAnalysis
from sentinel_cbom.analysis.risk_engine import RiskReport, Severity
from sentinel_cbom.core.signing import SignatureBlock
from sentinel_cbom.scanners.httpx import HTTPXAnalysis
from sentinel_cbom.scanners.tls import TLSAnalysis
from sentinel_cbom.scanners.zap import ZAPAnalysis

_TEMPLATE_DIRECTORY = Path(__file__).resolve().parent / "templates"
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_TEMPLATE_ENVIRONMENT = Environment(
    loader=FileSystemLoader(_TEMPLATE_DIRECTORY),
    autoescape=select_autoescape(("html", "xml")),
    trim_blocks=True,
    lstrip_blocks=True,
)


def render_html(
    risk_report: RiskReport,
    ai_analysis: AIAnalysis,
    evidence_sha256: str,
    tls_analysis: TLSAnalysis | None = None,
    http_analysis: HTTPXAnalysis | None = None,
    zap_analysis: ZAPAnalysis | None = None,
    report_note: str | None = None,
    signature: SignatureBlock | None = None,
) -> str:
    if not _SHA256_PATTERN.fullmatch(evidence_sha256):
        raise ValueError("Evidence SHA-256 must be 64 lowercase hexadecimal characters")
    if ai_analysis.evidence_sha256 != evidence_sha256:
        raise ValueError("AI analysis evidence hash does not match the report evidence")
    if len(ai_analysis.findings) != len(risk_report.findings):
        raise ValueError("AI analysis must contain one entry for each risk finding")
    if (
        ai_analysis.crypto_posture_score != risk_report.crypto_posture_score
        or ai_analysis.crypto_posture_label != risk_report.crypto_posture_label
        or ai_analysis.score_breakdown != risk_report.score_breakdown
        or ai_analysis.crypto_agility_score != risk_report.crypto_agility_score
        or ai_analysis.crypto_agility_label != risk_report.crypto_agility_label
        or ai_analysis.crypto_agility_assessed
        != risk_report.crypto_agility_assessed
        or ai_analysis.agility_breakdown != risk_report.agility_breakdown
    ):
        raise ValueError("AI analysis crypto scores do not match the risk report")
    if tls_analysis is not None and tls_analysis.target != risk_report.target:
        raise ValueError("TLS analysis target does not match the report target")
    if http_analysis is not None and http_analysis.target != risk_report.target:
        raise ValueError("HTTP analysis target does not match the report target")
    if zap_analysis is not None and zap_analysis.target != risk_report.target:
        raise ValueError("ZAP analysis target does not match the report target")

    severity_counts = Counter(finding.severity for finding in risk_report.findings)
    cbom_status_counts = Counter(
        asset.obsolescence_status for asset in risk_report.cbom_assets
    )
    findings = tuple(
        {"risk": finding, "analysis": analysis}
        for finding, analysis in zip(
            risk_report.findings,
            ai_analysis.findings,
            strict=True,
        )
    )
    if risk_report.findings:
        highest_severity = max(
            (finding.severity for finding in risk_report.findings),
            key=_severity_rank,
        )
        executive_summary = (
            f"The assessment of {risk_report.target} recorded "
            f"{len(risk_report.findings)} finding(s). The highest observed severity "
            f"is {highest_severity.value}; review the findings and validate them "
            "against the asset's approved configuration."
        )
    else:
        executive_summary = (
            f"The assessment of {risk_report.target} recorded no findings in the "
            "available evidence. This does not establish that the asset is free of risk."
        )

    template = _TEMPLATE_ENVIRONMENT.get_template("report.html.j2")
    tls_posture = None
    if tls_analysis is not None:
        if tls_analysis.certificate_expired is True:
            certificate_status = "Expired"
        elif tls_analysis.certificate_valid is True:
            certificate_status = "Valid"
        elif tls_analysis.certificate_valid is False:
            certificate_status = "Invalid"
        else:
            certificate_status = "Not verified"

        if tls_analysis.post_quantum_status == "negotiated":
            post_quantum_note = (
                f"{tls_analysis.post_quantum_group} was confirmed by the constrained "
                "TLS handshake."
            )
        elif tls_analysis.post_quantum_status == "client_unavailable":
            post_quantum_note = (
                f"Not assessed: the local OpenSSL client cannot test "
                f"{tls_analysis.post_quantum_group}; this does not indicate server support."
            )
        elif tls_analysis.post_quantum_status == "not_tested":
            if tls_analysis.status == "connection_failed":
                post_quantum_note = (
                    "Not assessed: no TLS connection was established, so endpoint "
                    "support cannot be inferred."
                )
            else:
                post_quantum_note = (
                    f"Not tested: the probe did not produce enough information to "
                    f"verify {tls_analysis.post_quantum_group}."
                )
        else:
            post_quantum_note = (
                f"{tls_analysis.post_quantum_group} was not confirmed. This result "
                "does not by itself prove the server lacks support."
            )

        tls_posture = {
            "target": tls_analysis.target,
            "resolved_ip": tls_analysis.resolved_ip,
            "port": tls_analysis.port,
            "status": tls_analysis.status,
            "tls_version": tls_analysis.tls_version or "Not negotiated",
            "cipher_suite": tls_analysis.cipher_suite or "Not negotiated",
            "certificate_status": certificate_status,
            "certificate_expires_at": (
                tls_analysis.certificate_expires_at or "Not available"
            ),
            "legacy_protocols_supported": (
                ", ".join(tls_analysis.legacy_protocols_supported)
                or "None confirmed"
            ),
            "weak_cipher_suite": tls_analysis.weak_cipher_suite or "None confirmed",
            "post_quantum_note": post_quantum_note,
            "detail": tls_analysis.detail,
            "probe_notes": tls_analysis.probe_notes,
        }

    return template.render(
        target=risk_report.target,
        executive_summary=executive_summary,
        severity_counts={
            severity.value: severity_counts.get(severity, 0) for severity in Severity
        },
        findings=findings,
        evidence_sha256=evidence_sha256,
        crypto_posture={
            "score": risk_report.crypto_posture_score,
            "label": risk_report.crypto_posture_label,
            "assessed": risk_report.crypto_posture_assessed,
        },
        score_breakdown=ai_analysis.score_breakdown,
        crypto_agility={
            "score": risk_report.crypto_agility_score,
            "label": risk_report.crypto_agility_label,
            "assessed": risk_report.crypto_agility_assessed,
        },
        agility_breakdown=ai_analysis.agility_breakdown,
        crypto_inventory=risk_report.crypto_inventory,
        cbom_assets=risk_report.cbom_assets,
        cbom_status_counts={
            status: cbom_status_counts.get(status, 0)
            for status in (
                "quantum-safe",
                "modern",
                "transitional",
                "hndl-exposed",
                "deprecated",
                "vulnerable",
            )
        },
        discarded_evidence=risk_report.discarded_evidence,
        signature=signature,
        tls_posture=tls_posture,
        http_analysis=http_analysis,
        zap_analysis=zap_analysis,
        report_note=report_note,
    )


def _severity_rank(severity: Severity) -> int:
    return {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }[severity]
