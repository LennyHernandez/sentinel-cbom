import hashlib
import json
import socket
from pathlib import Path

import pytest

from sentinel_cbom.analysis.evidence import EvidenceRecord, NmapOutput
from sentinel_cbom.analysis.risk_engine import RiskEngine, Severity
from sentinel_cbom.scanners import httpx as httpx_scanner
from sentinel_cbom.scanners.httpx import (
    HTTPHeaderObservation,
    HTTPRedirect,
    HTTPXAnalysis,
    HTTPXScanner,
)
from sentinel_cbom.scanners.zap import ZAPAnalysis, ZAPScanner
from sentinel_cbom.scope.authorization import ScopeManager

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_ALLOWLIST = _PROJECT_ROOT / "scope_allowlist.json"


def _scope_manager() -> ScopeManager:
    return ScopeManager(_ALLOWLIST)


def _empty_evidence() -> EvidenceRecord:
    return EvidenceRecord(
        scanner_name="nmap",
        target="127.0.0.1",
        raw_xml_sha256="0" * 64,
        normalized_output=NmapOutput(hosts=()),
    )


def test_http_scanner_follows_same_host_https_redirect_and_records_headers(
    monkeypatch,
):
    requests: list[str] = []

    def fake_request(url, resolved_ip, timeout):
        requests.append(url)
        if len(requests) == 1:
            return (
                301,
                {
                    "location": "https://127.0.0.1/secure?token=secret",
                    "server": "example-server/1.2",
                    "content-type": "text/html",
                },
                b"<meta name=generator content='Example CMS'>",
            )
        return (
            200,
            {
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
            },
            b"",
        )

    monkeypatch.setattr(httpx_scanner, "_request_once", fake_request)
    result = HTTPXScanner(_scope_manager()).run(
        "127.0.0.1",
        timeout_seconds=5,
    )
    analysis = HTTPXAnalysis.model_validate_json(result.raw_output)

    assert result.scanner_name == "httpx"
    assert requests == [
        "http://127.0.0.1/",
        "https://127.0.0.1/secure?token=secret",
    ]
    assert analysis.http_to_https_redirected is True
    assert analysis.redirects[0].followed is True
    assert analysis.final_url == "https://127.0.0.1/secure"
    assert "token=secret" not in analysis.model_dump_json()
    assert {header.name: header.present for header in analysis.security_headers} == {
        "Strict-Transport-Security": True,
        "Content-Security-Policy": True,
        "X-Frame-Options": True,
        "X-Content-Type-Options": True,
    }
    assert "server: example-server/1.2" in analysis.technologies
    assert "HTML generator: Example CMS" in analysis.technologies


def test_http_scanner_does_not_follow_cross_host_redirect(monkeypatch):
    requests: list[str] = []

    def fake_request(url, resolved_ip, timeout):
        requests.append(url)
        return 302, {"location": "https://example.com/"}, b""

    monkeypatch.setattr(httpx_scanner, "_request_once", fake_request)
    result = HTTPXScanner(_scope_manager()).run(
        "127.0.0.1",
        timeout_seconds=5,
    )
    analysis = HTTPXAnalysis.model_validate_json(result.raw_output)

    assert len(requests) == 1
    assert analysis.redirects[0].followed is False
    assert analysis.redirects[0].reason == "Cross-host redirect was not followed."
    risk_report = RiskEngine().evaluate(_empty_evidence(), http_analysis=analysis)
    assert "http_no_https_redirect" in {
        finding.rule_id for finding in risk_report.findings
    }


def test_http_scanner_supports_explicit_nonstandard_port(monkeypatch):
    observed_requests: list[str] = []

    def fake_request(url, resolved_ip, timeout):
        observed_requests.append(url)
        return 200, {"content-type": "text/html"}, b""

    monkeypatch.setattr(httpx_scanner, "_request_once", fake_request)
    result = HTTPXScanner(_scope_manager(), port=8080).run(
        "127.0.0.1",
        timeout_seconds=5,
    )
    analysis = HTTPXAnalysis.model_validate_json(result.raw_output)

    assert observed_requests == ["http://127.0.0.1:8080/"]
    assert analysis.final_url == "http://127.0.0.1:8080/"
    finding_ports = {
        finding.port
        for finding in RiskEngine().evaluate(
            _empty_evidence(),
            http_analysis=analysis,
        ).findings
    }
    assert finding_ports == {8080}


@pytest.mark.parametrize(
    "error_type",
    [TimeoutError, ConnectionRefusedError],
)
def test_http_scanner_reports_connection_errors_without_raising(
    monkeypatch,
    error_type,
):
    def fail_request(*args, **kwargs):
        raise error_type("local test failure")

    monkeypatch.setattr(httpx_scanner, "_request_once", fail_request)
    result = HTTPXScanner(_scope_manager()).run(
        "127.0.0.1",
        timeout_seconds=1,
    )
    analysis = HTTPXAnalysis.model_validate_json(result.raw_output)

    assert result.exit_code == 1
    assert analysis.status_code is None
    assert "local test failure" in analysis.detail


def test_http_scanner_authorizes_each_dns_result_before_connecting(monkeypatch):
    monkeypatch.setattr(
        httpx_scanner.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("203.0.113.10", 80),
            )
        ],
    )
    monkeypatch.setattr(
        httpx_scanner,
        "_request_once",
        lambda *args, **kwargs: pytest.fail("HTTP request must not be sent"),
    )

    with pytest.raises(PermissionError, match="not authorized"):
        HTTPXScanner(_scope_manager()).run(
            "scanme.nmap.org",
            timeout_seconds=5,
        )


def test_http_risk_rules_respect_csp_frame_ancestors():
    analysis = HTTPXAnalysis(
        target="127.0.0.1",
        initial_url="http://127.0.0.1/",
        final_url="https://127.0.0.1/",
        status_code=200,
        http_to_https_redirected=True,
        security_headers=(
            HTTPHeaderObservation(
                name="Strict-Transport-Security",
                present=False,
            ),
            HTTPHeaderObservation(
                name="Content-Security-Policy",
                present=True,
                value="default-src 'self'; frame-ancestors 'none'",
            ),
            HTTPHeaderObservation(name="X-Frame-Options", present=False),
            HTTPHeaderObservation(name="X-Content-Type-Options", present=False),
        ),
        redirects=(
            HTTPRedirect(
                status_code=301,
                from_url="http://127.0.0.1/",
                to_url="https://127.0.0.1/",
                followed=True,
            ),
        ),
        technologies=(),
    )

    report = RiskEngine().evaluate(_empty_evidence(), http_analysis=analysis)

    assert {finding.rule_id for finding in report.findings} == {
        "http_missing_hsts",
        "http_missing_nosniff",
    }


def test_zap_json_ingestion_redacts_cookie_evidence_and_checks_scope(tmp_path):
    report_path = tmp_path / "zap.json"
    report_path.write_text(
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
                                "desc": "A cookie lacks HttpOnly.",
                                "solution": "Set HttpOnly.",
                                "instances": [
                                    {
                                        "uri": "http://127.0.0.1/login?token=secret",
                                        "method": "GET",
                                        "evidence": "Cookie: session=secret-value",
                                    }
                                ],
                            },
                            {
                                "pluginid": "10023",
                                "alert": "Information Disclosure",
                                "riskcode": "1",
                                "desc": "A diagnostic detail is exposed.",
                            },
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    result = ZAPScanner(_scope_manager(), report_path).run(
        "127.0.0.1",
        timeout_seconds=5,
    )
    analysis = ZAPAnalysis.model_validate_json(result.raw_output)
    risk_report = RiskEngine().evaluate(
        _empty_evidence(),
        zap_analysis=analysis,
    )

    assert analysis.source_format == "json"
    assert len(analysis.alerts) == 2
    assert analysis.alerts[0].url == "http://127.0.0.1/login"
    assert analysis.alerts[0].evidence == "Cookie evidence redacted."
    assert analysis.raw_report_sha256 == hashlib.sha256(
        report_path.read_bytes()
    ).hexdigest()
    assert "secret-value" not in result.raw_output
    findings = {finding.rule_id: finding for finding in risk_report.findings}
    assert findings["zap_cookie_missing_httponly"].severity == Severity.MEDIUM
    assert findings["zap_information_exposure"].severity == Severity.LOW


def test_zap_xml_ingestion_rejects_entity_declarations_and_out_of_scope_urls(
    tmp_path,
):
    report_path = tmp_path / "zap.xml"
    report_path.write_text(
        """<!DOCTYPE report [<!ENTITY file SYSTEM "file:///Windows/win.ini">]>
        <OWASPZAPReport><site name="http://127.0.0.1"/></OWASPZAPReport>""",
        encoding="utf-8",
    )
    scanner = ZAPScanner(_scope_manager(), report_path)

    with pytest.raises(ValueError, match="DTD or entity"):
        scanner.run("127.0.0.1", timeout_seconds=5)

    report_path.write_bytes(
        """<!DOCTYPE report [<!ENTITY file SYSTEM "file:///Windows/win.ini">]>
        <OWASPZAPReport><site name="http://127.0.0.1"/></OWASPZAPReport>""".encode(
            "utf-16"
        )
    )
    with pytest.raises(ValueError, match="UTF-8"):
        scanner.run("127.0.0.1", timeout_seconds=5)

    report_path.write_text(
        """<OWASPZAPReport><site name="http://example.com">
        <alerts><alertitem pluginid="1"><alert>Information Disclosure</alert>
        <riskcode>1</riskcode></alertitem></alerts></site></OWASPZAPReport>""",
        encoding="utf-8",
    )
    with pytest.raises(PermissionError, match="not authorized"):
        scanner.run("127.0.0.1", timeout_seconds=5)


def test_zap_xml_ingestion_parses_cookie_flags_without_network_access(tmp_path):
    report_path = tmp_path / "zap.xml"
    report_path.write_text(
        """<OWASPZAPReport><site name="http://127.0.0.1"><alerts>
        <alertitem pluginid="10011"><alert>Cookie No Secure Flag</alert>
        <riskcode>2</riskcode><desc>Cookie should be secure.</desc>
        <instances><instance><uri>http://127.0.0.1/login</uri>
        <method>GET</method><evidence>session=secret</evidence></instance></instances>
        </alertitem></alerts></site></OWASPZAPReport>""",
        encoding="utf-8",
    )

    analysis = ZAPAnalysis.model_validate_json(
        ZAPScanner(_scope_manager(), report_path)
        .run("127.0.0.1", timeout_seconds=5)
        .raw_output
    )

    assert analysis.source_format == "xml"
    assert analysis.alerts[0].severity == "MEDIUM"
    assert analysis.alerts[0].evidence == "Cookie evidence redacted."
