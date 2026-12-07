import json
import socket
import ssl
from pathlib import Path

import pytest

from sentinel_ai.scanners import tls
from sentinel_ai.scanners.tls import TLSAnalysis, TLSAnalyzer
from sentinel_ai.scope.authorization import ScopeManager


def _scope_manager(path: Path, targets: list[str]) -> ScopeManager:
    path.write_text(
        json.dumps(
            {
                "engagement_id": "TLS-TEST",
                "authorized_by": "Test",
                "allowed_targets": targets,
            }
        ),
        encoding="utf-8",
    )
    return ScopeManager(path)


class _FakeConnection:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class _FakeTLSSocket(_FakeConnection):
    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

    def getpeercert(self):
        return {
            "subject": ((("commonName", "localhost"),),),
            "issuer": ((("organizationName", "Test CA"),),),
            "notAfter": "Dec 31 23:59:59 2030 GMT",
        }


class _FakeContext:
    def wrap_socket(self, connection, *, server_hostname):
        assert server_hostname == "127.0.0.1"
        return _FakeTLSSocket()


class _InvalidCertificateContext:
    def wrap_socket(self, connection, *, server_hostname):
        raise ssl.SSLCertVerificationError("certificate verify failed")


@pytest.mark.parametrize(
    ("context_pq_status", "expected_pq_status"),
    [
        ("client_unavailable", "client_unavailable"),
        ("not_confirmed", "negotiated"),
    ],
)
def test_tls_analyzer_validates_certificate_and_reports_pq_status(
    tmp_path,
    monkeypatch,
    context_pq_status,
    expected_pq_status,
):
    manager = _scope_manager(tmp_path / "allowlist.json", ["127.0.0.1"])
    monkeypatch.setattr(
        tls,
        "_create_client_context",
        lambda: (_FakeContext(), context_pq_status),
    )
    monkeypatch.setattr(
        tls.socket,
        "create_connection",
        lambda address, timeout: (
            _FakeConnection()
            if address == ("127.0.0.1", 443) and timeout == 2
            else pytest.fail("Unexpected connection target or timeout")
        ),
    )

    result = TLSAnalyzer(manager).run("127.0.0.1", timeout_seconds=2)
    analysis = TLSAnalysis.model_validate_json(result.raw_output)

    assert result.scanner_name == "tls"
    assert analysis.status == "established"
    assert analysis.tls_version == "TLSv1.3"
    assert analysis.cipher_suite == "TLS_AES_128_GCM_SHA256"
    assert analysis.certificate_valid is True
    assert analysis.certificate_subject == "commonName=localhost"
    assert analysis.post_quantum_group == "X25519MLKEM768"
    assert analysis.post_quantum_status == expected_pq_status


def test_tls_analyzer_rejects_dns_addresses_outside_allowlist_before_connecting(
    tmp_path,
    monkeypatch,
):
    manager = _scope_manager(tmp_path / "allowlist.json", ["authorized.example"])
    monkeypatch.setattr(
        tls.socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.20", 443))
        ],
    )
    monkeypatch.setattr(
        tls.socket,
        "create_connection",
        lambda *args, **kwargs: pytest.fail("Out-of-scope address must not be contacted"),
    )

    with pytest.raises(PermissionError):
        TLSAnalyzer(manager).run("authorized.example", timeout_seconds=2)


def test_tls_analyzer_reports_certificate_validation_failure(tmp_path, monkeypatch):
    manager = _scope_manager(tmp_path / "allowlist.json", ["127.0.0.1"])
    monkeypatch.setattr(
        tls,
        "_create_client_context",
        lambda: (_InvalidCertificateContext(), "client_unavailable"),
    )
    monkeypatch.setattr(
        tls.socket,
        "create_connection",
        lambda *args, **kwargs: _FakeConnection(),
    )

    result = TLSAnalyzer(manager).run("127.0.0.1", timeout_seconds=2)
    analysis = TLSAnalysis.model_validate_json(result.raw_output)

    assert result.exit_code == 1
    assert analysis.status == "certificate_invalid"
    assert analysis.certificate_valid is False
    assert "certificate verify failed" in (analysis.detail or "")


def test_tls_analyzer_rejects_cidr_targets_before_resolving(tmp_path, monkeypatch):
    manager = _scope_manager(tmp_path / "allowlist.json", ["192.0.2.0/24"])
    monkeypatch.setattr(
        tls,
        "resolve_and_authorize_target",
        lambda *args, **kwargs: pytest.fail("CIDR target must not be resolved"),
    )

    with pytest.raises(ValueError, match="single IP address or domain"):
        TLSAnalyzer(manager).run("192.0.2.0/24", timeout_seconds=2)
