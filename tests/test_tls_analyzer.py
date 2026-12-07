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


class _FakeContext:
    minimum_version = None

    def set_ecdh_curve(self, curve_name):
        assert curve_name == "X25519MLKEM768"


class _ExpiredCertificateError(ssl.SSLCertVerificationError):
    @property
    def verify_code(self):
        return 10


def _observation(
    version: str,
    cipher_suite: str,
    certificate: dict[str, object] | None = None,
) -> tls._HandshakeObservation:
    return tls._HandshakeObservation(
        tls_version=version,
        cipher_suite=cipher_suite,
        certificate=certificate or {},
    )


def test_tls_analyzer_runs_bounded_probes_after_scope_authorization(
    tmp_path,
    monkeypatch,
):
    manager = _scope_manager(tmp_path / "allowlist.json", ["127.0.0.1"])
    certificate = {
        "subject": ((("commonName", "localhost"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "notAfter": "Dec 31 23:59:59 2030 GMT",
    }
    monkeypatch.setattr(tls.ssl, "create_default_context", _FakeContext)
    monkeypatch.setattr(
        tls,
        "_create_unverified_context",
        lambda **kwargs: _FakeContext(),
    )
    probes: list[str] = []

    def perform_handshake(
        probe_name,
        context,
        resolved_ip,
        server_hostname,
        port,
        timeout,
    ):
        assert resolved_ip == "127.0.0.1"
        assert server_hostname == "127.0.0.1"
        assert port == 443
        assert timeout > 0
        probes.append(probe_name)
        if probe_name == "baseline":
            return _observation("TLSv1.3", "TLS_AES_128_GCM_SHA256", certificate)
        if probe_name == "TLSv1":
            return _observation("TLSv1", "AES128-SHA")
        if probe_name == "TLSv1.1":
            raise ssl.SSLError("protocol not accepted")
        if probe_name == "weak-cipher":
            return _observation("TLSv1.2", "NULL-MD5")
        return _observation("TLSv1.3", "TLS_AES_128_GCM_SHA256")

    monkeypatch.setattr(tls, "_perform_handshake", perform_handshake)

    result = TLSAnalyzer(manager).run("127.0.0.1", timeout_seconds=2)
    analysis = TLSAnalysis.model_validate_json(result.raw_output)

    assert result.scanner_name == "tls"
    assert result.exit_code == 0
    assert analysis.status == "established"
    assert analysis.tls_version == "TLSv1.3"
    assert analysis.cipher_suite == "TLS_AES_128_GCM_SHA256"
    assert analysis.certificate_valid is True
    assert analysis.certificate_subject == "commonName=localhost"
    assert analysis.legacy_protocols_supported == ("TLSv1",)
    assert analysis.weak_cipher_suite == "NULL-MD5"
    assert analysis.post_quantum_group == "X25519MLKEM768"
    assert analysis.post_quantum_status == "negotiated"
    assert probes == ["baseline", "TLSv1", "TLSv1.1", "weak-cipher", "post-quantum"]
    assert len(probes) <= 5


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
        tls,
        "_perform_handshake",
        lambda *args, **kwargs: pytest.fail(
            "Out-of-scope address must not be contacted"
        ),
    )

    with pytest.raises(PermissionError):
        TLSAnalyzer(manager).run("authorized.example", timeout_seconds=2)


def test_tls_analyzer_reports_expired_certificate_validation_failure(
    tmp_path,
    monkeypatch,
):
    manager = _scope_manager(tmp_path / "allowlist.json", ["127.0.0.1"])
    monkeypatch.setattr(tls.ssl, "create_default_context", _FakeContext)
    monkeypatch.setattr(
        tls,
        "_create_unverified_context",
        lambda **kwargs: _FakeContext(),
    )

    def perform_handshake(
        probe_name,
        context,
        resolved_ip,
        server_hostname,
        port,
        timeout,
    ):
        if probe_name == "baseline":
            raise _ExpiredCertificateError("certificate has expired")
        if probe_name == "post-quantum":
            raise ssl.SSLError("hybrid group not accepted")
        raise ssl.SSLError("protocol or weak cipher not accepted")

    monkeypatch.setattr(tls, "_perform_handshake", perform_handshake)

    result = TLSAnalyzer(manager).run("127.0.0.1", timeout_seconds=2)
    analysis = TLSAnalysis.model_validate_json(result.raw_output)

    assert result.exit_code == 1
    assert analysis.status == "certificate_invalid"
    assert analysis.certificate_valid is False
    assert analysis.certificate_expired is True
    assert analysis.post_quantum_status == "not_confirmed"


def test_tls_analyzer_rejects_cidr_targets_before_resolving(tmp_path, monkeypatch):
    manager = _scope_manager(tmp_path / "allowlist.json", ["192.0.2.0/24"])
    monkeypatch.setattr(
        tls,
        "resolve_and_authorize_target",
        lambda *args, **kwargs: pytest.fail("CIDR target must not be resolved"),
    )

    with pytest.raises(ValueError, match="single IP address or domain"):
        TLSAnalyzer(manager).run("192.0.2.0/24", timeout_seconds=2)
