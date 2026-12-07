from sentinel_ai.analysis.evidence import (
    EvidenceRecord,
    HostEvidence,
    NmapOutput,
    PortEvidence,
    ServiceEvidence,
)
from sentinel_ai.analysis.risk_engine import RiskEngine, Severity


def _evidence(*ports: PortEvidence) -> EvidenceRecord:
    return EvidenceRecord(
        scanner_name="nmap",
        target="lab.example",
        raw_xml_sha256="0" * 64,
        normalized_output=NmapOutput(
            hosts=(
                HostEvidence(
                    addresses=("192.0.2.10",),
                    hostnames=("lab.example",),
                    status="up",
                    ports=ports,
                ),
            )
        ),
    )


def test_risk_engine_scores_sensitive_open_ports_and_maps_controls():
    report = RiskEngine().evaluate(
        _evidence(
            PortEvidence(
                protocol="tcp",
                port=23,
                state="open",
                service=ServiceEvidence(name="telnet"),
            ),
            PortEvidence(
                protocol="tcp",
                port=5432,
                state="open",
                service=ServiceEvidence(name="postgresql"),
            ),
            PortEvidence(
                protocol="tcp",
                port=445,
                state="closed",
                service=ServiceEvidence(name="microsoft-ds"),
            ),
        )
    )

    assert [finding.rule_id for finding in report.findings] == [
        "telnet_exposed",
        "database_listener_exposed",
    ]
    assert report.findings[0].severity == Severity.HIGH
    assert report.findings[0].base_score == 85
    assert {control.control_id for control in report.findings[0].controls} >= {
        "A.8.20",
        "A.8.21",
        "A05:2021",
    }
    assert report.findings[1].severity == Severity.MEDIUM
    assert "does not establish" in report.findings[1].description


def test_legacy_version_is_flagged_with_lifecycle_caveat():
    report = RiskEngine().evaluate(
        _evidence(
            PortEvidence(
                protocol="tcp",
                port=22,
                state="open",
                service=ServiceEvidence(
                    name="ssh",
                    product="OpenSSH",
                    version="6.6.1p1",
                ),
            ),
            PortEvidence(
                protocol="tcp",
                port=443,
                state="open",
                service=ServiceEvidence(
                    name="https",
                    product="OpenSSL",
                    version="3.0.0",
                ),
            ),
        )
    )

    assert [finding.rule_id for finding in report.findings] == [
        "open_service_observed",
        "unsupported_service_version",
        "open_service_observed",
    ]
    legacy_finding = report.findings[1]
    assert legacy_finding.severity == Severity.HIGH
    assert {control.control_id for control in legacy_finding.controls} == {
        "A.8.8",
        "A06:2021",
    }
    assert "vendor-backported" in legacy_finding.description


def test_risk_engine_is_deterministic_for_same_evidence():
    evidence = _evidence(
        PortEvidence(
            protocol="tcp",
            port=21,
            state="open",
            service=ServiceEvidence(name="ftp"),
        )
    )
    engine = RiskEngine()

    assert engine.evaluate(evidence) == engine.evaluate(evidence)
