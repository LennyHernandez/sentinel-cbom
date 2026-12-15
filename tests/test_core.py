import hashlib
import json
import socket
from pathlib import Path

import pytest
from pydantic import ValidationError

from sentinel_ai.analysis.evidence import EvidenceCollector
from sentinel_ai.core.config import AuditProfile, ScannerSettings, load_profile
from sentinel_ai.core.execution import ScanResult, resolve_and_authorize_target
from sentinel_ai.core.orchestrator import Orchestrator
from sentinel_ai.scope.authorization import ScopeManager
from sentinel_ai.scope.target_validator import normalize_target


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
        "sentinel_ai.core.execution.socket.getaddrinfo",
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
        "sentinel_ai.core.execution.socket.getaddrinfo",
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
