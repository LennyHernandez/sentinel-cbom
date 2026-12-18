from sentinel_cbom.analysis.cbom import (
    build_cbom_assets,
    classify_obsolescence,
    export_cyclonedx_cbom,
)


def _inventory(**overrides):
    return {
        "target": "service.example",
        "port": 443,
        "tls_version": None,
        "key_exchange_group": None,
        "cipher_suite": None,
        "cert_signature_algorithm": None,
        "cert_public_key_algorithm": None,
        "cert_public_key_size": None,
        "cert_valid_until": None,
        "cert_days_remaining": None,
        "cert_expired": None,
        "pqc_hybrid_status": "not_confirmed",
        "crypto_agility_ready": False,
    } | overrides


def test_cbom_obsolescence_classification_is_deterministic():
    assets = build_cbom_assets(
        [
            _inventory(
                tls_version="TLSv1.1",
                key_exchange_group="X25519",
                cipher_suite="TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
                cert_signature_algorithm="sha1WithRSAEncryption",
                cert_public_key_algorithm="rsaEncryption",
                cert_public_key_size=1024,
                cert_days_remaining=20,
            ),
            _inventory(
                tls_version="TLSv1.3",
                key_exchange_group="X25519MLKEM768",
                pqc_hybrid_status="confirmed",
            ),
            _inventory(
                cert_valid_until="2000-01-01T00:00:00+00:00",
                cert_signature_algorithm="sha256WithRSAEncryption",
                cert_public_key_algorithm="rsaEncryption",
                cert_public_key_size=2048,
            ),
        ]
    )
    classified = {(asset.asset_type, asset.name): asset for asset in assets}

    assert classified[("protocol", "TLSv1.1")].obsolescence_status == "deprecated"
    assert classified[("protocol", "TLSv1.1")].standard_reference == "RFC 8996"
    tls10 = classify_obsolescence("protocol", "TLSv1")
    assert tls10[0] == "deprecated"
    assert tls10[2] == "RFC 8996"
    assert classified[("key-exchange", "X25519")].obsolescence_status == "hndl-exposed"
    assert (
        classified[("key-exchange", "X25519MLKEM768")].obsolescence_status
        == "quantum-safe"
    )
    assert classified[
        ("cipher-suite", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
    ].obsolescence_status == "vulnerable"
    certificate = next(asset for asset in assets if asset.asset_type == "certificate")
    assert certificate.obsolescence_status == "vulnerable"
    assert "expires in 20 days" in certificate.obsolescence_reason
    assert "2048 bits" in classify_obsolescence(
        "certificate",
        "RSA certificate",
        cert_public_key_size=1024,
    )[1]
    expired_certificate = next(
        asset
        for asset in assets
        if asset.asset_type == "certificate"
        and asset.cert_valid_until is not None
        and "2000-01-01" in asset.cert_valid_until
    )
    assert expired_certificate.obsolescence_status == "vulnerable"
    assert "expired" in expired_certificate.obsolescence_reason


def test_cbom_marks_expired_certificate_and_near_expiration_risk():
    expired = classify_obsolescence(
        "certificate",
        "X.509 certificate",
        cert_days_remaining=-1,
    )
    near_expiry = classify_obsolescence(
        "certificate",
        "X.509 certificate",
        cert_days_remaining=30,
    )

    assert expired[0] == "vulnerable"
    assert "expired" in expired[1]
    assert near_expiry[0] == "transitional"
    assert "expiration risk" in near_expiry[1]


def test_export_cyclonedx_cbom_uses_1_6_crypto_asset_components():
    inventory = [
        _inventory(
            tls_version="TLSv1.3",
            key_exchange_group="X25519MLKEM768",
            cipher_suite="TLS_AES_128_GCM_SHA256",
            cert_signature_algorithm="ecdsa-with-SHA256",
            cert_public_key_algorithm="id-ecPublicKey",
            cert_public_key_size=256,
            cert_valid_until="2030-01-01T00:00:00+00:00",
            cert_days_remaining=60,
            pqc_hybrid_status="confirmed",
        )
    ]

    bom = export_cyclonedx_cbom(
        {
            "target": "service.example",
            "crypto_inventory": inventory,
        }
    )

    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert bom["metadata"]["tools"]["components"][0]["name"] == "sentinel-cbom"
    assert len(bom["components"]) == 4
    assert all(
        component["type"] == "cryptographic-asset"
        and "cryptoProperties" in component
        for component in bom["components"]
    )
    assert {
        component["cryptoProperties"]["assetType"]
        for component in bom["components"]
    } == {"protocol", "algorithm", "certificate"}
    cert_component = next(
        component
        for component in bom["components"]
        if component["cryptoProperties"]["assetType"] == "certificate"
    )
    assert (
        cert_component["cryptoProperties"]["certificateProperties"]["notValidAfter"]
        == "2030-01-01T00:00:00+00:00"
    )
