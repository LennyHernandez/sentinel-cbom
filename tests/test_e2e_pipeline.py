import hashlib
import json
from pathlib import Path

from sentinel_cbom.analysis.ai_analyst import AIAnalyst
from sentinel_cbom.analysis.evidence import EvidenceCollector
from sentinel_cbom.analysis.risk_engine import RiskEngine
from sentinel_cbom.core.execution import ScanResult
from sentinel_cbom.reporting.html_report import render_html
from sentinel_cbom.scanners.httpx import (
    HTTPHeaderObservation,
    HTTPRedirect,
    HTTPXAnalysis,
)
from sentinel_cbom.scanners.tls import TLSAnalysis
from sentinel_cbom.scanners.zap import ZAPAnalysis, ZAPScanner
from sentinel_cbom.scope.authorization import ScopeManager

_PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_full_evidence_risk_ai_html_pipeline_with_all_scanner_inputs(tmp_path):
    raw_xml = (_PROJECT_ROOT / "examples" / "sample_nmap.xml").read_bytes().decode(
        "utf-8"
    )
    evidence = EvidenceCollector().collect(
        ScanResult(
            scanner_name="nmap",
            target="127.0.0.1",
            raw_output=raw_xml,
            exit_code=0,
        )
    )

    zap_report_path = tmp_path / "zap.json"
    zap_report_path.write_text(
        json.dumps(
            {
                "site": [
                    {
                        "@name": "http://127.0.0.1",
                        "alerts": [
                            {
                                "pluginid": "10010",
                                "alert": "Cookie No HttpOnly Flag",
                                "riskcode": "2",
                                "desc": "A session cookie is missing HttpOnly.",
                                "instances": [
                                    {
                                        "uri": "http://127.0.0.1/login",
                                        "evidence": "Cookie: session=fixture-secret",
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    zap_result = ZAPScanner(
        ScopeManager(_PROJECT_ROOT / "scope_allowlist.json"),
        zap_report_path,
    ).run("127.0.0.1", timeout_seconds=5)
    zap_analysis = ZAPAnalysis.model_validate_json(zap_result.raw_output)

    tls_analysis = TLSAnalysis(
        target="127.0.0.1",
        resolved_ip="127.0.0.1",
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
        target="127.0.0.1",
        initial_url="http://127.0.0.1/",
        final_url="https://127.0.0.1/",
        status_code=200,
        http_to_https_redirected=True,
        security_headers=(
            HTTPHeaderObservation(name="Strict-Transport-Security", present=False),
            HTTPHeaderObservation(
                name="Content-Security-Policy",
                present=True,
                value="default-src 'self'; frame-ancestors 'none'",
            ),
            HTTPHeaderObservation(name="X-Frame-Options", present=False),
            HTTPHeaderObservation(name="X-Content-Type-Options", present=True, value="nosniff"),
        ),
        redirects=(
            HTTPRedirect(
                status_code=301,
                from_url="http://127.0.0.1/",
                to_url="https://127.0.0.1/",
                followed=True,
            ),
        ),
        technologies=("server: local-fixture",),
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
    )

    assert "Postura Criptográfica y Preparación Post-Cuántica" in html
    assert "HTTP security posture" in html
    assert "OWASP ZAP passive report" in html
    assert "Cookie No HttpOnly Flag" in html
    assert "Cookie evidence redacted." in html
    assert "fixture-secret" not in html
    assert evidence.raw_xml_sha256 in html
    assert hashlib.sha256(zap_report_path.read_bytes()).hexdigest() in html
    assert "A.8.24" in html
