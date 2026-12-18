from datetime import UTC, datetime, timedelta

from sentinel_cbom.analysis.ai_analyst import AIAnalyst
from sentinel_cbom.analysis.evidence import (
    EvidenceRecord,
    HostEvidence,
    NmapOutput,
    PortEvidence,
    ServiceEvidence,
)
from sentinel_cbom.analysis.risk_engine import RiskEngine, Severity
from sentinel_cbom.scanners.tls import TLSAnalysis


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


def _tls_analysis(**overrides) -> TLSAnalysis:
    values = {
        "target": "lab.example",
        "resolved_ip": "192.0.2.10",
        "port": 443,
        "status": "established",
        "tls_version": "TLSv1.3",
        "cipher_suite": "TLS_AES_128_GCM_SHA256",
        "certificate_valid": True,
        "certificate_expired": False,
        "certificate_subject": "commonName=lab.example",
        "certificate_issuer": "organizationName=Test CA",
        "certificate_expires_at": "2030-12-31T23:59:59+00:00",
        "post_quantum_group": "X25519MLKEM768",
        "post_quantum_status": "client_unavailable",
        "detail": None,
    }
    return TLSAnalysis(**(values | overrides))


def test_tls_risk_rules_classify_legacy_protocol_weak_cipher_and_pq_readiness():
    report = RiskEngine().evaluate(
        _evidence(),
        _tls_analysis(
            tls_version="TLSv1.1",
            cipher_suite="TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            post_quantum_status="client_unavailable",
        ),
    )

    findings = {finding.rule_id: finding for finding in report.findings}
    assert findings["tls_legacy_protocol"].severity == Severity.HIGH
    assert findings["tls_weak_cipher"].severity == Severity.MEDIUM
    assert findings["tls_pq_group_unconfirmed"].severity == Severity.INFO
    assert "A.8.24" in {
        control.control_id for control in findings["tls_legacy_protocol"].controls
    }


def test_tls_risk_rules_mark_expired_certificates_high_and_unconfirmed_group_low():
    report = RiskEngine().evaluate(
        _evidence(),
        _tls_analysis(
            status="certificate_invalid",
            tls_version=None,
            cipher_suite=None,
            certificate_valid=False,
            certificate_expired=True,
            post_quantum_status="not_confirmed",
        ),
    )

    findings = {finding.rule_id: finding for finding in report.findings}
    assert findings["tls_expired_certificate"].severity == Severity.HIGH
    assert "tls_invalid_certificate" not in findings
    assert findings["tls_pq_group_unconfirmed"].severity == Severity.LOW


def test_tls_risk_engine_does_not_report_pq_readiness_without_tls_service():
    report = RiskEngine().evaluate(
        _evidence(),
        _tls_analysis(
            status="connection_failed",
            tls_version=None,
            cipher_suite=None,
            certificate_valid=None,
            certificate_expired=None,
            post_quantum_status="not_tested",
        ),
    )

    assert report.findings == ()


def test_crypto_posture_score_rewards_hybrid_tls_and_short_certificate_lifetime():
    expires_at = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    report = RiskEngine().evaluate(
        _evidence(),
        _tls_analysis(
            certificate_expires_at=expires_at,
            post_quantum_status="negotiated",
        ),
    )

    assert report.crypto_posture_score == 100
    assert report.crypto_posture_label == "Quantum-Ready"
    assert report.crypto_inventory[0].pqc_hybrid_status == "confirmed"
    assert report.crypto_inventory[0].crypto_agility_ready is True


def test_crypto_posture_gives_no_certificate_points_when_expired():
    report = RiskEngine().evaluate(
        _evidence(),
        _tls_analysis(
            certificate_expires_at=(
                datetime.now(UTC) - timedelta(days=1)
            ).isoformat(),
            post_quantum_status="negotiated",
        ),
    )

    assert report.crypto_posture_score == 60
    certificate_score = next(
        item
        for item in report.score_breakdown
        if item.rule == "certificate_crypto_agility"
    )
    assert certificate_score.points_applied == 0
    assert certificate_score.reason == "Certificate is expired."


def test_crypto_posture_distinguishes_classical_tls13_and_legacy_tls():
    expires_at = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    engine = RiskEngine()

    classical = engine.evaluate(
        _evidence(),
        _tls_analysis(certificate_expires_at=expires_at),
    )
    legacy = engine.evaluate(
        _evidence(),
        _tls_analysis(
            tls_version="TLSv1.2",
            certificate_expires_at=expires_at,
        ),
    )

    assert classical.crypto_posture_score == 75
    assert classical.crypto_posture_label == "Transitional"
    assert legacy.crypto_posture_score == 40
    assert legacy.crypto_posture_label == "HNDL-Exposed"


def test_crypto_posture_penalizes_legacy_tls_and_weak_ciphers_deterministically():
    analysis = _tls_analysis(
        certificate_expires_at=(datetime.now(UTC) + timedelta(days=30)).isoformat(),
        legacy_protocols_supported=("TLSv1", "TLSv1.1"),
        weak_cipher_suite="TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        post_quantum_status="negotiated",
    )
    engine = RiskEngine()

    report = engine.evaluate(_evidence(), analysis)
    repeated = engine.evaluate(_evidence(), analysis)

    assert report.crypto_posture_score == 65
    assert report.crypto_posture_label == "Transitional-Legacy"
    assert report.score_breakdown == repeated.score_breakdown
    assert sum(item.points_applied for item in report.score_breakdown) == 65
    assert {
        item.rule: item.points_applied for item in report.score_breakdown
    } == {
        "tls_hndl_resistance": 60,
        "certificate_crypto_agility": 40,
        "legacy_tls_versions": -20,
        "weak_cipher": -15,
    }
    assert {
        finding.rule_id: finding for finding in report.findings
    }["tls_legacy_protocol"].evidence_source == "tls_probe"
    assert all(
        len(finding.source_sha256) == 64
        and finding.verification_status in {"confirmed", "inferred"}
        for finding in report.findings
    )


def test_crypto_posture_does_not_confirm_a_different_hybrid_group():
    report = RiskEngine().evaluate(
        _evidence(),
        _tls_analysis(
            post_quantum_status="not_confirmed",
            post_quantum_group="X25519",
            probe_notes=("OpenSSL reported negotiated TLS1.3 group: X25519.",),
        ),
    )

    assert report.crypto_inventory[0].pqc_hybrid_status == "not_confirmed"
    assert report.crypto_inventory[0].key_exchange_group == "X25519"
    assert any(
        asset.asset_type == "key-exchange"
        and asset.obsolescence_status == "hndl-exposed"
        for asset in report.cbom_assets
    )
    assert any(
        finding.rule_id == "tls_pq_group_unconfirmed"
        for finding in report.findings
    )
    assert report.crypto_posture_label != "Quantum-Ready"


def test_crypto_agility_score_uses_certificate_tls_and_hybrid_inputs():
    engine = RiskEngine()
    agile = engine.evaluate(
        _evidence(),
        _tls_analysis(
            certificate_expires_at=(datetime.now(UTC) + timedelta(days=30)).isoformat(),
            cert_signature_algorithm="ecdsa-with-SHA256",
            cert_public_key_algorithm="id-ecPublicKey",
            cert_public_key_size=256,
            legacy_protocols_supported=(),
            post_quantum_status="negotiated",
        ),
    )
    rigid = engine.evaluate(
        _evidence(),
        _tls_analysis(
            tls_version="TLSv1.0",
            certificate_expires_at=(
                datetime.now(UTC) + timedelta(days=600)
            ).isoformat(),
            cert_signature_algorithm="sha256WithRSAEncryption",
            cert_public_key_algorithm="rsaEncryption",
            cert_public_key_size=1024,
            legacy_protocols_supported=("TLSv1",),
            post_quantum_status="not_confirmed",
        ),
    )
    rsa = engine.evaluate(
        _evidence(),
        _tls_analysis(
            certificate_expires_at=(
                datetime.now(UTC) + timedelta(days=180)
            ).isoformat(),
            cert_signature_algorithm="sha256WithRSAEncryption",
            cert_public_key_algorithm="rsaEncryption",
            cert_public_key_size=2048,
            legacy_protocols_supported=(),
            post_quantum_status="not_confirmed",
        ),
    )

    assert agile.crypto_agility_score == 100
    assert agile.crypto_agility_label == "High-Agility"
    assert [item.points_applied for item in agile.agility_breakdown] == [
        40,
        25,
        20,
        15,
    ]
    assert sum(item.points_applied for item in agile.agility_breakdown) == 100
    assert rigid.crypto_agility_score == 0
    assert rigid.crypto_agility_label == "Rigid-Legacy"
    assert [item.points_applied for item in rigid.agility_breakdown] == [
        0,
        0,
        0,
        0,
    ]
    assert rsa.crypto_agility_score == 63
    assert rsa.crypto_agility_label == "Moderate-Agility"
    assert [item.points_applied for item in rsa.agility_breakdown] == [
        20,
        25,
        10,
        8,
    ]


def test_high_criticality_or_long_retention_escalates_unconfirmed_hybrid_only():
    analysis = _tls_analysis(post_quantum_status="not_confirmed")
    engine = RiskEngine()
    criticality_report = engine.evaluate(
        _evidence(), analysis, asset_criticality="high"
    )
    retention_report = engine.evaluate(
        _evidence(), analysis, data_retention_years=5
    )
    low_context_report = engine.evaluate(
        _evidence(), analysis, asset_criticality="low"
    )
    unavailable_report = engine.evaluate(
        _evidence(),
        _tls_analysis(post_quantum_status="client_unavailable"),
        asset_criticality="high",
    )

    def pq_severity(report):
        return next(
            finding.severity
            for finding in report.findings
            if finding.rule_id == "tls_pq_group_unconfirmed"
        )

    assert pq_severity(criticality_report) == Severity.HIGH
    assert pq_severity(retention_report) == Severity.HIGH
    assert pq_severity(low_context_report) == Severity.LOW
    assert pq_severity(unavailable_report) == Severity.INFO
    ai_analysis = AIAnalyst().analyze(
        criticality_report.model_dump_json(),
        "0" * 64,
    )
    assert "Harvest Now, Decrypt Later" in ai_analysis.findings[0].business_impact
