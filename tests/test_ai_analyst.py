import hashlib
import json

import pytest

from sentinel_cbom.analysis.ai_analyst import AIAnalyst
from sentinel_cbom.analysis.evidence import (
    EvidenceRecord,
    HostEvidence,
    NmapOutput,
    PortEvidence,
)
from sentinel_cbom.analysis.risk_engine import RiskEngine


def _risk_report_json():
    evidence = EvidenceRecord(
        scanner_name="nmap",
        target="lab.example",
        raw_xml_sha256="a" * 64,
        normalized_output=NmapOutput(
            hosts=(
                HostEvidence(
                    addresses=("192.0.2.10",),
                    hostnames=("lab.example",),
                    status="up",
                    ports=(
                        PortEvidence(
                            protocol="tcp",
                            port=23,
                            state="open",
                        ),
                    ),
                ),
            )
        ),
    )
    return RiskEngine().evaluate(evidence).model_dump_json(), evidence.raw_xml_sha256


def test_ai_analyst_uses_offline_templates_even_with_api_key(monkeypatch):
    risk_json, evidence_hash = _risk_report_json()
    monkeypatch.setenv("SENTINEL_CBOM_API_KEY", "not-a-real-key")
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "test_ai_analyst")

    analysis = AIAnalyst().analyze(risk_json, evidence_hash)

    assert len(analysis.findings) == 1
    finding = analysis.findings[0]
    assert finding.business_impact
    assert finding.remediation_steps
    assert finding.verification_command.startswith("MANUAL CHECK:")
    serialized_finding = json.loads(analysis.model_dump_json())["findings"][0]
    assert set(serialized_finding) == {
        "business_impact",
        "remediation_steps",
        "verification_command",
    }


def test_ai_analyst_rejects_noncanonical_hash_and_non_json_input():
    analyst = AIAnalyst()

    with pytest.raises(ValueError, match="SHA-256"):
        analyst.analyze("{}", "invalid")
    with pytest.raises(ValueError):
        analyst.analyze("{not-json", hashlib.sha256(b"evidence").hexdigest())
    with pytest.raises(TypeError, match="JSON string"):
        analyst.analyze({}, hashlib.sha256(b"evidence").hexdigest())


def test_ai_analyst_requires_a_valid_risk_engine_report():
    analyst = AIAnalyst()
    evidence_hash = hashlib.sha256(b"evidence").hexdigest()

    with pytest.raises(ValueError):
        analyst.analyze('{"target":"example","findings":[],"other":"data"}', evidence_hash)
