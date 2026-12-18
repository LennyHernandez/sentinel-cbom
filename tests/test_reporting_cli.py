import hashlib
import json
import socket
from pathlib import Path

from typer.testing import CliRunner

from sentinel_cbom import cli
from sentinel_cbom.core.config import AuditProfile
from sentinel_cbom.core.execution import ScanResult
from sentinel_cbom.scanners.httpx import (
    HTTPHeaderObservation,
    HTTPXAnalysis,
)
from sentinel_cbom.scanners.tls import TLSAnalysis

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_PROFILE = _PROJECT_ROOT / "examples" / "perfil_rapido.yaml"
_SAMPLE_XML = _PROJECT_ROOT / "examples" / "sample_nmap.xml"
_RUNNER = CliRunner()


def _audit_args(output: Path, report_format: str = "html") -> list[str]:
    return [
        "audit",
        "--target",
        "127.0.0.1",
        "--profile",
        str(_PROFILE),
        "--nmap-xml",
        str(_SAMPLE_XML),
        "--format",
        report_format,
        "--output",
        str(output),
    ]


def test_cli_generates_html_report_with_evidence_hash(tmp_path):
    output = tmp_path / "report.html"

    result = _RUNNER.invoke(cli.app, _audit_args(output))

    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    xml_hash = hashlib.sha256(_SAMPLE_XML.read_bytes()).hexdigest()
    assert "Executive summary" in html
    assert "Severity summary" in html
    assert "Crypto Posture Score (0–100)" in html
    assert "Crypto Agility Score (0–100)" in html
    assert "Not assessed" in html
    assert "Score breakdown" not in html
    assert "CBOM Inventory" in html
    assert "Open network service observed" in html
    assert "ISO/IEC 27001:2022" in html
    assert xml_hash in html
    assert "PDF fallback" not in result.output


def test_cli_rejects_target_outside_allowlist(tmp_path):
    output = tmp_path / "report.html"
    args = _audit_args(output)
    args[2] = "example.com"

    result = _RUNNER.invoke(cli.app, args)

    assert result.exit_code == 1
    assert "not authorized" in result.output
    assert not output.exists()


def test_cli_excludes_unmatched_nmap_hosts_from_findings_and_exports_them(
    tmp_path,
    monkeypatch,
):
    allowlist = tmp_path / "allowlist.json"
    allowlist.write_text(
        json.dumps(
            {
                "engagement_id": "TEST-001",
                "authorized_by": "Test",
                "allowed_targets": ["audit.example", "192.0.2.10"],
            }
        ),
        encoding="utf-8",
    )
    profile = AuditProfile(
        name="isolated-test",
        scope_allowlist_path=allowlist,
    )
    monkeypatch.setattr(cli, "load_profile", lambda _: profile)
    monkeypatch.setattr(
        "sentinel_cbom.core.execution.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.0.2.10", 443),
            )
        ],
    )
    nmap_xml = tmp_path / "nmap.xml"
    nmap_xml.write_text(
        '<nmaprun><host><status state="up"/>'
        '<address addr="127.0.0.1" addrtype="ipv4"/>'
        '<hostnames><hostname name="localhost"/></hostnames>'
        '<ports><port protocol="tcp" portid="8080">'
        '<state state="open"/></port></ports></host></nmaprun>',
        encoding="utf-8",
    )
    output = tmp_path / "audit.html"
    json_output = tmp_path / "audit.json"

    result = _RUNNER.invoke(
        cli.app,
        [
            "audit",
            "--target",
            "audit.example",
            "--profile",
            str(tmp_path / "profile.yaml"),
            "--nmap-xml",
            str(nmap_xml),
            "--format",
            "html",
            "--output",
            str(output),
            "--json-out",
            str(json_output),
        ],
    )

    assert result.exit_code == 0, result.output
    verdict = json.loads(json_output.read_text(encoding="utf-8"))
    assert verdict["findings"] == []
    assert verdict["score_breakdown"] == []
    assert verdict["discarded_evidence"][0]["reason"] == "target_mismatch"
    assert verdict["discarded_evidence"][0]["observed_host"] == "localhost"
    assert verdict["discarded_evidence"][0]["source_sha256"] == hashlib.sha256(
        nmap_xml.read_bytes()
    ).hexdigest()
    assert "Discarded / Unmatched Evidence" in output.read_text(encoding="utf-8")


def test_pdf_request_falls_back_to_html_when_pdf_support_is_unavailable(
    tmp_path,
    monkeypatch,
):
    def unavailable(*args, **kwargs):
        raise cli.PdfUnavailableError("PDF system libraries are unavailable.")

    monkeypatch.setattr(cli, "write_pdf", unavailable)
    output = tmp_path / "report.pdf"

    result = _RUNNER.invoke(cli.app, _audit_args(output, "pdf"))

    assert result.exit_code == 0, result.output
    assert "PDF system libraries are unavailable" in result.output
    assert "HTML fallback report" in result.output
    assert output.with_suffix(".html").exists()


def test_check_tls_adds_crypto_findings_and_posture_to_report(tmp_path, monkeypatch):
    class FakeTLSAnalyzer:
        def __init__(self, scope_manager):
            self.scope_manager = scope_manager

        def run(self, target, *, timeout_seconds):
            assert target == "127.0.0.1"
            assert timeout_seconds == 15
            analysis = TLSAnalysis(
                target=target,
                resolved_ip=target,
                port=443,
                status="established",
                tls_version="TLSv1.1",
                cipher_suite="TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                certificate_valid=True,
                certificate_expired=False,
                certificate_subject="commonName=localhost",
                certificate_issuer="organizationName=Test CA",
                certificate_expires_at="2030-12-31T23:59:59+00:00",
                post_quantum_group="X25519MLKEM768",
                post_quantum_status="client_unavailable",
            )
            return ScanResult(
                scanner_name="tls",
                target=target,
                raw_output=analysis.model_dump_json(),
                exit_code=0,
            )

    monkeypatch.setattr(cli, "TLSAnalyzer", FakeTLSAnalyzer)
    output = tmp_path / "report-with-tls.html"
    args = _audit_args(output)
    args.insert(args.index("--format"), "--check-tls")

    result = _RUNNER.invoke(cli.app, args)

    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    assert "Postura Criptográfica y Preparación Post-Cuántica" in html
    assert "Score breakdown" in html
    assert "Crypto Agility Score (0–100)" in html
    assert "certificate_algorithm_modernity" in html
    assert "TLSv1.1" in html
    assert "TLS_RSA_WITH_3DES_EDE_CBC_SHA" in html
    assert "X25519MLKEM768" in html
    assert "Legacy TLS protocol negotiated" in html
    assert "Weak TLS cipher suite negotiated" in html
    assert "Hybrid post-quantum TLS group not confirmed" in html


def test_cli_exports_cyclonedx_cbom_with_statused_assets(tmp_path, monkeypatch):
    class FakeTLSAnalyzer:
        def __init__(self, scope_manager):
            self.scope_manager = scope_manager

        def run(self, target, *, timeout_seconds):
            analysis = TLSAnalysis(
                target=target,
                resolved_ip=target,
                port=443,
                status="established",
                tls_version="TLSv1.3",
                cipher_suite="TLS_AES_128_GCM_SHA256",
                certificate_valid=True,
                certificate_expired=False,
                certificate_subject="commonName=localhost",
                certificate_issuer="organizationName=Test CA",
                certificate_expires_at="2030-12-31T23:59:59+00:00",
                cert_signature_algorithm="ecdsa-with-SHA256",
                cert_public_key_algorithm="id-ecPublicKey",
                cert_public_key_size=256,
                post_quantum_group="X25519MLKEM768",
                post_quantum_status="negotiated",
            )
            return ScanResult(
                scanner_name="tls",
                target=target,
                raw_output=analysis.model_dump_json(),
                exit_code=0,
            )

    monkeypatch.setattr(cli, "TLSAnalyzer", FakeTLSAnalyzer)
    html_output = tmp_path / "cbom-report.html"
    cbom_output = tmp_path / "cbom.json"
    args = _audit_args(html_output)
    args.insert(args.index("--format"), "--check-tls")
    args.extend(["--cbom-out", str(cbom_output)])

    result = _RUNNER.invoke(cli.app, args)

    assert result.exit_code == 0, result.output
    bom = json.loads(cbom_output.read_text(encoding="utf-8"))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert any(
        component["cryptoProperties"]["assetType"] == "protocol"
        for component in bom["components"]
    )
    assert any(
        component["cryptoProperties"]["assetType"] == "certificate"
        for component in bom["components"]
    )
    html = html_output.read_text(encoding="utf-8")
    assert "Quantum-safe:" in html
    assert "Status / Risk" in html
    assert "quantum-safe" in html
    assert "CycloneDX CBOM generated" in result.output


def test_check_http_adds_header_posture_and_deterministic_findings(
    tmp_path,
    monkeypatch,
):
    class FakeHTTPXScanner:
        def __init__(self, scope_manager, *, port):
            self.scope_manager = scope_manager
            assert port == 80

        def run(self, target, *, timeout_seconds):
            assert target == "127.0.0.1"
            assert timeout_seconds == 15
            analysis = HTTPXAnalysis(
                target=target,
                initial_url="http://127.0.0.1/",
                final_url="http://127.0.0.1/",
                status_code=200,
                http_to_https_redirected=False,
                security_headers=tuple(
                    HTTPHeaderObservation(name=name, present=False)
                    for name in (
                        "Strict-Transport-Security",
                        "Content-Security-Policy",
                        "X-Frame-Options",
                        "X-Content-Type-Options",
                    )
                ),
                redirects=(),
                technologies=("server: local-test",),
            )
            return ScanResult(
                scanner_name="httpx",
                target=target,
                raw_output=analysis.model_dump_json(),
                exit_code=0,
            )

    monkeypatch.setattr(cli, "HTTPXScanner", FakeHTTPXScanner)
    output = tmp_path / "report-with-http.html"
    args = _audit_args(output)
    args.insert(args.index("--format"), "--check-http")

    result = _RUNNER.invoke(cli.app, args)

    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    assert "HTTP security posture" in html
    assert "Strict-Transport-Security" in html
    assert "HTTP does not redirect to HTTPS" in html
    assert "server: local-test" in html


def test_cli_ingests_zap_report_and_renders_passive_alerts(tmp_path):
    zap_report = tmp_path / "zap.json"
    zap_report.write_text(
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
                                "desc": "The cookie is missing HttpOnly.",
                                "instances": [
                                    {
                                        "uri": "http://127.0.0.1/login?token=private",
                                        "evidence": "Cookie: session=private-value",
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
    output = tmp_path / "report-with-zap.html"
    args = _audit_args(output)
    args.extend(["--zap-report", str(zap_report)])

    result = _RUNNER.invoke(cli.app, args)

    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    assert "OWASP ZAP passive report" in html
    assert "Source report integrity · SHA-256" in html
    assert "Cookie No HttpOnly Flag" in html
    assert "Cookie evidence redacted." in html
    assert "private-value" not in html
    assert "token=private" not in html


def test_cli_exports_verdict_and_diff_reports_classical_to_hybrid_migration(
    tmp_path,
    monkeypatch,
):
    class FakeTLSAnalyzer:
        pq_status = "not_confirmed"

        def __init__(self, scope_manager):
            self.scope_manager = scope_manager

        def run(self, target, *, timeout_seconds):
            analysis = TLSAnalysis(
                target=target,
                resolved_ip=target,
                port=443,
                status="established",
                tls_version="TLSv1.3",
                cipher_suite="TLS_AES_128_GCM_SHA256",
                certificate_valid=True,
                certificate_expired=False,
                certificate_subject="commonName=localhost",
                certificate_issuer="organizationName=Test CA",
                certificate_expires_at="2030-12-31T23:59:59+00:00",
                post_quantum_group="X25519MLKEM768",
                post_quantum_status=self.pq_status,
            )
            return ScanResult(
                scanner_name="tls",
                target=target,
                raw_output=analysis.model_dump_json(),
                exit_code=0,
            )

    monkeypatch.setattr(cli, "TLSAnalyzer", FakeTLSAnalyzer)
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    baseline_html = tmp_path / "baseline.html"
    current_html = tmp_path / "current.html"

    baseline_args = _audit_args(baseline_html)
    baseline_args.insert(baseline_args.index("--format"), "--check-tls")
    baseline_args.extend(["--json-out", str(baseline_path)])
    baseline_result = _RUNNER.invoke(cli.app, baseline_args)
    assert baseline_result.exit_code == 0, baseline_result.output

    FakeTLSAnalyzer.pq_status = "negotiated"
    current_args = _audit_args(current_html)
    current_args.insert(current_args.index("--format"), "--check-tls")
    current_args.extend(["--json-out", str(current_path)])
    current_result = _RUNNER.invoke(cli.app, current_args)
    assert current_result.exit_code == 0, current_result.output

    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    current = json.loads(current_path.read_text(encoding="utf-8"))
    assert baseline["evidence_sha256"] == current["evidence_sha256"]
    assert "crypto_agility_score" in baseline
    assert "agility_breakdown" in baseline
    assert baseline["crypto_inventory"][0]["pqc_hybrid_status"] == "not_confirmed"
    assert current["crypto_inventory"][0]["pqc_hybrid_status"] == "confirmed"

    diff_result = _RUNNER.invoke(
        cli.app,
        ["diff", str(baseline_path), str(current_path)],
    )
    assert diff_result.exit_code == 0, diff_result.output
    expected_delta = current["crypto_posture_score"] - baseline["crypto_posture_score"]
    assert expected_delta > 0
    assert (
        f"Crypto Posture Score: {baseline['crypto_posture_score']} -> "
        f"{current['crypto_posture_score']} (delta +{expected_delta})"
        in diff_result.output
    )
    assert "127.0.0.1:443" in diff_result.output
    expected_agility_delta = (
        current["crypto_agility_score"] - baseline["crypto_agility_score"]
    )
    assert (
        f"Crypto Agility Score: {baseline['crypto_agility_score']} -> "
        f"{current['crypto_agility_score']} (delta +{expected_agility_delta})"
        in diff_result.output
    )
    assert "127.0.0.1:443: migrated_to_pqc" in diff_result.output

    diff_html_path = tmp_path / "diff.html"
    html_result = _RUNNER.invoke(
        cli.app,
        [
            "diff",
            str(baseline_path),
            str(current_path),
            "--format",
            "html",
            "--output",
            str(diff_html_path),
        ],
    )
    assert html_result.exit_code == 0, html_result.output
    assert "Classical to hybrid PQC migrations" in diff_html_path.read_text(
        encoding="utf-8"
    )


def test_diff_reports_legacy_tls_remediation_and_agility_html(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    shared_inventory = [
        {
            "target": "api.example",
            "port": 443,
            "tls_version": "TLSv1.3",
            "pqc_hybrid_status": "not_confirmed",
            "key_exchange_group": None,
        }
    ]
    baseline_path.write_text(
        json.dumps(
            {
                "target": "api.example",
                "crypto_posture_score": 60,
                "crypto_agility_score": 35,
                "crypto_inventory": shared_inventory,
                "legacy_tls_protocols": ["TLSv1.1"],
                "findings": [],
            }
        ),
        encoding="utf-8",
    )
    current_path.write_text(
        json.dumps(
            {
                "target": "api.example",
                "crypto_posture_score": 75,
                "crypto_agility_score": 60,
                "crypto_inventory": shared_inventory,
                "legacy_tls_protocols": [],
                "findings": [],
            }
        ),
        encoding="utf-8",
    )

    text_result = _RUNNER.invoke(
        cli.app,
        ["diff", str(baseline_path), str(current_path)],
    )

    assert text_result.exit_code == 0, text_result.output
    assert "Crypto Posture Score: 60 -> 75 (delta +15)" in text_result.output
    assert "Crypto Agility Score: 35 -> 60 (delta +25)" in text_result.output
    assert "api.example:443: legacy_tls_remediated" in text_result.output

    html_path = tmp_path / "evolution.html"
    html_result = _RUNNER.invoke(
        cli.app,
        [
            "diff",
            str(baseline_path),
            str(current_path),
            "--format",
            "html",
            "--output",
            str(html_path),
        ],
    )
    html = html_path.read_text(encoding="utf-8")
    assert html_result.exit_code == 0, html_result.output
    assert "Historical Security Comparison" in html
    assert "Crypto Agility Score" in html
    assert "legacy_tls_remediated" in html


def test_diff_warns_when_targets_differ_in_text_and_html(tmp_path):
    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    baseline_path.write_text(
        json.dumps(
            {
                "target": "baseline.example",
                "crypto_posture_score": 50,
                "crypto_inventory": [],
                "findings": [],
            }
        ),
        encoding="utf-8",
    )
    current_path.write_text(
        json.dumps(
            {
                "target": "current.example",
                "crypto_posture_score": 70,
                "crypto_inventory": [],
                "findings": [],
            }
        ),
        encoding="utf-8",
    )
    expected_warning = (
        "WARNING: Comparing different targets "
        "(baseline.example vs current.example); migration metrics apply only to matching assets"
    )

    text_result = _RUNNER.invoke(
        cli.app,
        ["diff", str(baseline_path), str(current_path)],
    )
    assert text_result.exit_code == 0, text_result.output
    assert expected_warning in text_result.output

    html_path = tmp_path / "diff.html"
    html_result = _RUNNER.invoke(
        cli.app,
        [
            "diff",
            str(baseline_path),
            str(current_path),
            "--format",
            "html",
            "--output",
            str(html_path),
        ],
    )
    assert html_result.exit_code == 0, html_result.output
    assert expected_warning in html_result.output
    assert expected_warning in html_path.read_text(encoding="utf-8")
