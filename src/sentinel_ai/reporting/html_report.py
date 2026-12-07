import re
from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from sentinel_ai.analysis.ai_analyst import AIAnalysis
from sentinel_ai.analysis.risk_engine import RiskReport, Severity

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
) -> str:
    if not _SHA256_PATTERN.fullmatch(evidence_sha256):
        raise ValueError("Evidence SHA-256 must be 64 lowercase hexadecimal characters")
    if ai_analysis.evidence_sha256 != evidence_sha256:
        raise ValueError("AI analysis evidence hash does not match the report evidence")
    if len(ai_analysis.findings) != len(risk_report.findings):
        raise ValueError("AI analysis must contain one entry for each risk finding")

    severity_counts = Counter(finding.severity for finding in risk_report.findings)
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
    return template.render(
        target=risk_report.target,
        executive_summary=executive_summary,
        severity_counts={
            severity.value: severity_counts.get(severity, 0) for severity in Severity
        },
        findings=findings,
        evidence_sha256=evidence_sha256,
    )


def _severity_rank(severity: Severity) -> int:
    return {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }[severity]
