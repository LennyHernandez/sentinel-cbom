import hashlib
import json
import socket
from pathlib import Path

import pytest
from pydantic import ValidationError

from sentinel_cbom.analysis.evidence import EvidenceCollector
from sentinel_cbom.core.config import AuditProfile, ScannerSettings, load_profile
from sentinel_cbom.core.evidence_validator import EvidenceValidator
from sentinel_cbom.core.execution import ScanResult, resolve_and_authorize_target
from sentinel_cbom.core.orchestrator import Orchestrator
from sentinel_cbom.scanners.httpx import HTTPXAnalysis
from sentinel_cbom.scanners.tls import TLSAnalysis
from sentinel_cbom.scanners.zap import ZAPAlert, ZAPAnalysis
from sentinel_cbom.scope.authorization import ScopeManager
from sentinel_cbom.scope.target_validator import normalize_target


def _write_allowlist(path: Path, targets: list[str]) -> Path:
    path.write_text(
        json.dumps(
            {
                "engagement_id": "TEST-001",
                "authorized_by": "Test",
                "allowed_targets": targets,
            }
        ),
        encoding="utf-8",
    )
    return path


def test_load_profile_resolves_allowlist_path():
    profile_path = Path(__file__).resolve().parents[1] / "examples" / "perfil_rapido.yaml"
    profile = load_profile(profile_path)

    assert profile.name == "perfil_rapido"
    assert profile.enabled_modules == ("nmap",)
    assert profile.scope_allowlist_path.name == "scope_allowlist.json"
    assert profile.nmap.timeout_seconds == 30
    assert profile.asset_criticality == "medium"
    assert profile.data_retention_years == 1


def test_audit_profile_validates_post_quantum_context_fields():
    profile = AuditProfile(
        name="critical",
        asset_criticality="high",
        data_retention_years=5,
    )

    assert profile.asset_criticality == "high"
    assert profile.data_retention_years == 5

    with pytest.raises(ValidationError):
        AuditProfile(name="invalid-retention", data_retention_years=101)


def test_sensitive_metadata_targets_are_rejected():
    with pytest.raises(ValidationError):
        normalize_target("169.254.169.254")
    with pytest.raises(ValidationError):
        normalize_target("169.254.0.0/16")


def test_dns_resolution_requires_authorization_for_each_ip(tmp_path, monkeypatch):
    allowlist_path = _write_allowlist(
        tmp_path / "allowlist.json",
        ["example.test", "192.0.2.0/24", "2001:db8::/32"],
    )
    manager = ScopeManager(allowlist_path)
    monkeypatch.setattr(
        "sentinel_cbom.core.execution.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.8", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::8", 443, 0, 0)),
        ],
    )

    assert resolve_and_authorize_target("example.test", manager) == (
        "192.0.2.8",
        "2001:db8::8",
    )

    _write_allowlist(tmp_path / "allowlist.json", ["example.test"])
    manager = ScopeManager(allowlist_path)
    with pytest.raises(PermissionError):
        resolve_and_authorize_target("example.test", manager)


def test_orchestrator_builds_plan_only_after_scope_validation(tmp_path, monkeypatch):
    allowlist_path = _write_allowlist(
        tmp_path / "allowlist.json",
        ["localhost", "127.0.0.1", "::1"],
    )
    profile = AuditProfile(
        name="quick",
        scope_allowlist_path=allowlist_path,
        execution_order=("nmap", "httpx"),
        nmap=ScannerSettings(enabled=True, timeout_seconds=12),
    )
    monkeypatch.setattr(
        "sentinel_cbom.core.execution.socket.getaddrinfo",
        lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 0, 0, 0)),
        ],
    )

    plan = Orchestrator(profile).build_plan("localhost")

    assert plan.resolved_addresses == ("127.0.0.1", "::1")
    assert plan.scanner_order == ("nmap",)
    assert plan.timeouts == {"nmap": 12}


def test_evidence_collector_hashes_and_normalizes_nmap_xml():
    raw_xml = (
        '<nmaprun><host><status state="up"/>'
        '<address addr="127.0.0.1" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="80">'
        '<state state="open"/><service name="http" product="Example"/>'
        "</port></ports></host></nmaprun>"
    )
    result = ScanResult(
        scanner_name="nmap",
        target="127.0.0.1",
        raw_output=raw_xml,
        exit_code=0,
    )

    evidence = EvidenceCollector().collect(result)

    assert evidence.raw_xml_sha256 == hashlib.sha256(raw_xml.encode()).hexdigest()
    assert evidence.normalized_output.hosts[0].ports[0].service.name == "http"
    assert '"raw_xml_sha256"' in evidence.to_json()


def test_evidence_validator_discards_unmatched_nmap_and_zap_assets():
    raw_xml = (
        "<nmaprun>"
        '<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>'
        '<hostnames><hostname name="localhost"/></hostnames>'
        '<ports><port protocol="tcp" portid="8080"><state state="open"/>'
        "</port></ports></host>"
        '<host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        '<hostnames><hostname name="audit.example"/></hostnames>'
        '<ports><port protocol="tcp" portid="443"><state state="open"/>'
        "</port></ports></host></nmaprun>"
    )
    evidence = EvidenceCollector().collect(
        ScanResult(
            scanner_name="nmap",
            target="audit.example",
            raw_output=raw_xml,
            exit_code=0,
        )
    )
    zap_analysis = ZAPAnalysis(
        target="audit.example",
        source_format="json",
        raw_report_sha256="a" * 64,
        alerts=(
            ZAPAlert(
                name="Unmatched localhost alert",
                severity="HIGH",
                description="Unmatched.",
                url="http://localhost/",
            ),
            ZAPAlert(
                name="Target alert",
                severity="LOW",
                description="Matched.",
                url="https://audit.example/",
            ),
        ),
    )

    validated = EvidenceValidator(
        "audit.example",
        ("192.0.2.10",),
    ).validate(evidence, zap_analysis=zap_analysis)

    assert len(validated.evidence.normalized_output.hosts) == 1
    assert validated.evidence.normalized_output.hosts[0].hostnames == (
        "audit.example",
    )
    assert len(validated.zap_analysis.alerts) == 1
    assert {
        (item.evidence_source, item.observed_host, item.reason)
        for item in validated.discarded_evidence
    } == {
        ("nmap_xml", "localhost", "target_mismatch"),
        ("zap_report", "localhost", "target_mismatch"),
    }


def test_evidence_validator_discards_mismatched_tls_and_http_probes():
    evidence = EvidenceCollector().collect(
        ScanResult(
            scanner_name="nmap",
            target="audit.example",
            raw_output="<nmaprun />",
            exit_code=0,
        )
    )
    tls_analysis = TLSAnalysis(
        target="other.example",
        resolved_ip="203.0.113.8",
        port=443,
        status="established",
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_128_GCM_SHA256",
        certificate_valid=True,
        certificate_expired=False,
        certificate_subject=None,
        certificate_issuer=None,
        certificate_expires_at=None,
        post_quantum_group="X25519MLKEM768",
        post_quantum_status="negotiated",
    )
    http_analysis = HTTPXAnalysis(
        target="audit.example",
        initial_url="http://localhost/",
        final_url="http://localhost/",
        status_code=200,
        http_to_https_redirected=False,
        security_headers=(),
        redirects=(),
        technologies=(),
    )

    validated = EvidenceValidator(
        "audit.example",
        ("192.0.2.10",),
    ).validate(
        evidence,
        tls_analysis=tls_analysis,
        http_analysis=http_analysis,
    )

    assert validated.tls_analysis is None
    assert validated.http_analysis is None
    assert {
        (item.evidence_source, item.observed_host, item.reason)
        for item in validated.discarded_evidence
    } == {
        ("tls_probe", "other.example", "target_mismatch"),
        ("httpx_probe", "localhost", "target_mismatch"),
    }
