from pathlib import Path

from sentinel_cbom.analysis.ai_analyst import AIAnalyst
from sentinel_cbom.analysis.evidence import EvidenceCollector
from sentinel_cbom.analysis.risk_engine import RiskEngine
from sentinel_cbom.core.execution import ScanResult
from sentinel_cbom.reporting.html_report import render_html
from sentinel_cbom.scanners.httpx import (
    HTTPHeaderObservation,
    HTTPXAnalysis,
)
from sentinel_cbom.scanners.tls import TLSAnalysis
from sentinel_cbom.scanners.zap import ZAPAnalysis, ZAPScanner
from sentinel_cbom.scope.authorization import ScopeManager

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_TARGET = "127.0.0.1"


def main() -> None:
    raw_xml = (_PROJECT_ROOT / "examples" / "sample_nmap.xml").read_bytes().decode(
        "utf-8"
    )
    evidence = EvidenceCollector().collect(
        ScanResult(
            scanner_name="nmap",
            target=_TARGET,
            raw_output=raw_xml,
            exit_code=0,
        )
    )
    zap_result = ZAPScanner(
        ScopeManager(_PROJECT_ROOT / "scope_allowlist.json"),
        _PROJECT_ROOT / "examples" / "sample_zap.json",
    ).run(_TARGET, timeout_seconds=5)
    zap_analysis = ZAPAnalysis.model_validate_json(zap_result.raw_output)

    tls_analysis = TLSAnalysis(
        target=_TARGET,
        resolved_ip=_TARGET,
        port=443,
        status="established",
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        certificate_valid=True,
        certificate_expired=False,
        certificate_subject="commonName=localhost",
        certificate_issuer="commonName=Local test CA",
        certificate_expires_at="2030-12-31T23:59:59+00:00",
        post_quantum_group="X25519MLKEM768",
        post_quantum_status="not_confirmed",
    )
    http_analysis = HTTPXAnalysis(
        target=_TARGET,
        initial_url="http://127.0.0.1:8080/",
        final_url="http://127.0.0.1:8080/",
        status_code=200,
        http_to_https_redirected=False,
        security_headers=(
            HTTPHeaderObservation(name="Strict-Transport-Security", present=False),
            HTTPHeaderObservation(
                name="Content-Security-Policy",
                present=True,
                value="default-src 'self'; frame-ancestors 'none'",
            ),
            HTTPHeaderObservation(name="X-Frame-Options", present=False),
            HTTPHeaderObservation(
                name="X-Content-Type-Options",
                present=True,
                value="nosniff",
            ),
        ),
        redirects=(),
        technologies=("server: Example/1.0", "HTML generator: Sample App"),
    )

    risk_report = RiskEngine().evaluate(
        evidence,
        tls_analysis,
        http_analysis,
        zap_analysis,
    )
    ai_analysis = AIAnalyst().analyze(
        risk_report.model_dump_json(),
        evidence.raw_xml_sha256,
    )
    html = render_html(
        risk_report,
        ai_analysis,
        evidence.raw_xml_sha256,
        tls_analysis,
        http_analysis,
        zap_analysis,
        report_note=(
            "Illustrative portfolio preview: Nmap and ZAP use checked-in fixtures; "
            "HTTP and TLS observations are synthetic. No network connections were made."
        ),
    )
    output_path = _PROJECT_ROOT / "examples" / "sample_report.html"
    output_path.write_text(html, encoding="utf-8")
    print(f"Sample report generated: {output_path}")


if __name__ == "__main__":
    main()
