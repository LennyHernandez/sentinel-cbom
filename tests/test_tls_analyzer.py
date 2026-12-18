import json
import socket
import ssl
from pathlib import Path

import pytest

from sentinel_cbom.scanners import tls
from sentinel_cbom.scanners.tls import TLSAnalysis, TLSAnalyzer
from sentinel_cbom.scope.authorization import ScopeManager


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
    monkeypatch.setattr(tls.shutil, "which", lambda name: "openssl")
    probes: list[str] = []
    pq_commands: list[list[str]] = []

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
        raise AssertionError(f"Unexpected Python TLS probe: {probe_name}")

    monkeypatch.setattr(tls, "_perform_handshake", perform_handshake)

    def run_openssl(command, **kwargs):
        pq_commands.append(command)
        assert kwargs["timeout"] > 0
        assert kwargs["shell"] is False
        return tls.subprocess.CompletedProcess(
            command,
            0,
            "CONNECTION ESTABLISHED\n"
            "Protocol version: TLSv1.3\n"
            "Negotiated TLS1.3 group: X25519MLKEM768\n",
            "",
        )

    monkeypatch.setattr(tls.subprocess, "run", run_openssl)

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
    assert len(analysis.crypto_inventory) == 1
    inventory_item = analysis.crypto_inventory[0]
    assert inventory_item.target == "127.0.0.1"
    assert inventory_item.port == 443
    assert inventory_item.tls_version == "TLSv1.3"
    assert inventory_item.key_exchange_group == "X25519MLKEM768"
    assert inventory_item.pqc_hybrid_status == "confirmed"
    assert inventory_item.cert_signature_algorithm is None
    assert inventory_item.crypto_agility_ready is False
    assert inventory_item.asset_type == "protocol"
    assert inventory_item.obsolescence_status == "modern"
    assert inventory_item.standard_reference == "RFC 8446"
    assert probes == ["baseline", "TLSv1", "TLSv1.1", "weak-cipher"]
    assert len(probes) <= 5
    assert len(pq_commands) == 1
    assert pq_commands[0][pq_commands[0].index("-groups") + 1] == "X25519MLKEM768"
    assert pq_commands[0][pq_commands[0].index("-connect") + 1] == "127.0.0.1:443"
    assert "-no-interactive" in pq_commands[0]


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
    monkeypatch.setattr(tls.shutil, "which", lambda name: "openssl")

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
        raise ssl.SSLError("protocol or weak cipher not accepted")

    monkeypatch.setattr(tls, "_perform_handshake", perform_handshake)
    monkeypatch.setattr(
        tls.subprocess,
        "run",
        lambda command, **kwargs: tls.subprocess.CompletedProcess(
            command,
            1,
            "",
            "tlsv1 alert handshake failure",
        ),
    )

    result = TLSAnalyzer(manager).run("127.0.0.1", timeout_seconds=2)
    analysis = TLSAnalysis.model_validate_json(result.raw_output)

    assert result.exit_code == 1
    assert analysis.status == "certificate_invalid"
    assert analysis.certificate_valid is False
    assert analysis.certificate_expired is True
    assert analysis.post_quantum_status == "not_confirmed"


def test_tls_analyzer_does_not_confirm_a_different_negotiated_group(
    tmp_path,
    monkeypatch,
):
    manager = _scope_manager(tmp_path / "allowlist.json", ["127.0.0.1"])
    monkeypatch.setattr(tls.shutil, "which", lambda name: "openssl")
    monkeypatch.setattr(
        tls.subprocess,
        "run",
        lambda command, **kwargs: tls.subprocess.CompletedProcess(
            command,
            0,
            "CONNECTION ESTABLISHED\n"
            "Protocol version: TLSv1.3\n"
            "Negotiated TLS1.3 group: X25519\n",
            "",
        ),
    )
    notes: list[str] = []

    status = TLSAnalyzer(manager)._probe_post_quantum_group(
        "127.0.0.1",
        "127.0.0.1",
        tls.time.monotonic() + 1,
        notes,
    )

    assert status == "not_confirmed"
    assert any("reported a different group" in note for note in notes)


@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected_status"),
    [
        (0, "Protocol version: TLSv1.3\n", "", "not_tested"),
        (1, "", "connect:errno=111", "not_tested"),
    ],
)
def test_tls_analyzer_marks_unverifiable_group_probes_unassessed(
    tmp_path,
    monkeypatch,
    returncode,
    stdout,
    stderr,
    expected_status,
):
    manager = _scope_manager(tmp_path / "allowlist.json", ["127.0.0.1"])
    monkeypatch.setattr(tls.shutil, "which", lambda name: "openssl")
    monkeypatch.setattr(
        tls.subprocess,
        "run",
        lambda command, **kwargs: tls.subprocess.CompletedProcess(
            command,
            returncode,
            stdout,
            stderr,
        ),
    )
    notes: list[str] = []

    status = TLSAnalyzer(manager)._probe_post_quantum_group(
        "127.0.0.1",
        "127.0.0.1",
        tls.time.monotonic() + 1,
        notes,
    )

    assert status == expected_status
    assert notes


@pytest.mark.parametrize(
    "error_type",
    [TimeoutError, ConnectionRefusedError],
)
def test_tls_analyzer_reports_connection_errors_without_raising(
    tmp_path,
    monkeypatch,
    error_type,
):
    manager = _scope_manager(tmp_path / "allowlist.json", ["127.0.0.1"])

    def fail_handshake(*args, **kwargs):
        raise error_type("local test failure")

    monkeypatch.setattr(tls, "_perform_handshake", fail_handshake)

    result = TLSAnalyzer(manager).run("127.0.0.1", timeout_seconds=1)
    analysis = TLSAnalysis.model_validate_json(result.raw_output)

    assert result.exit_code == 1
    assert analysis.status == "connection_failed"
    assert "local test failure" in analysis.detail
    assert analysis.post_quantum_status == "not_tested"


def test_tls_analyzer_rejects_cidr_targets_before_resolving(tmp_path, monkeypatch):
    manager = _scope_manager(tmp_path / "allowlist.json", ["192.0.2.0/24"])
    monkeypatch.setattr(
        tls,
        "resolve_and_authorize_target",
        lambda *args, **kwargs: pytest.fail("CIDR target must not be resolved"),
    )

    with pytest.raises(ValueError, match="single IP address or domain"):
        TLSAnalyzer(manager).run("192.0.2.0/24", timeout_seconds=2)
