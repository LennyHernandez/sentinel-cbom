import hashlib
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel

from sentinel_cbom.analysis.models import CBOMAsset, CryptoAssetType, ObsolescenceStatus

_TLS_LEGACY = {"TLSv1", "TLSv1.0", "TLSv1.1"}


def classify_obsolescence(
    asset_type: CryptoAssetType,
    name: str,
    *,
    cert_days_remaining: int | None = None,
    cert_signature_algorithm: str | None = None,
    cert_public_key_size: int | None = None,
) -> tuple[ObsolescenceStatus, str, str | None, str]:
    normalized_name = name.upper()
    if asset_type == "protocol":
        if name in _TLS_LEGACY:
            return (
                "deprecated",
                f"{name} is deprecated by RFC 8996.",
                "RFC 8996",
                "Disable TLS 1.0/1.1 and require TLS 1.2 or newer.",
            )
        if name == "TLSv1.2":
            return (
                "transitional",
                "TLS 1.2 remains supported but lacks the TLS 1.3 baseline.",
                "RFC 5246",
                "Plan migration to TLS 1.3 while retaining only approved TLS 1.2 suites.",
            )
        if name == "TLSv1.3":
            return (
                "modern",
                "TLS 1.3 is the negotiated protocol version.",
                "RFC 8446",
                "Maintain TLS 1.3 and review hybrid post-quantum key exchange support.",
            )
        return (
            "transitional",
            f"{name} is not a recognized current TLS version.",
            None,
            "Validate the protocol version and migrate to TLS 1.3.",
        )

    if asset_type == "key-exchange":
        if "X25519MLKEM768" in normalized_name or "ML-KEM" in normalized_name:
            return (
                "quantum-safe",
                "Hybrid key exchange includes ML-KEM, standardized in NIST FIPS 203.",
                "NIST FIPS 203",
                "Retain the hybrid group and monitor interoperability and standards updates.",
            )
        if "X25519" in normalized_name or "ECDHE" in normalized_name:
            return (
                "hndl-exposed",
                "Classical key exchange does not provide post-quantum confidentiality.",
                "RFC 7748",
                "Enable a supported ML-KEM hybrid group such as X25519MLKEM768.",
            )
        return (
            "transitional",
            "The key-exchange primitive is not recognized by the classifier.",
            None,
            "Inventory the negotiated group and migrate to an approved hybrid group.",
        )

    if asset_type == "cipher-suite":
        if _uses_sha1(name):
            return (
                "vulnerable",
                f"{name} uses SHA-1, which is not suitable for current cryptographic use.",
                "NIST SP 800-131A Rev. 2",
                "Remove this suite and enable suites using SHA-256 or stronger hashes.",
            )
        return (
            "modern",
            f"{name} does not match the configured SHA-1 deprecation rule.",
            "RFC 8446",
            "Keep the suite aligned with current TLS recommendations and policy.",
        )

    signature = (cert_signature_algorithm or name).upper()
    expiry_note = _certificate_expiry_note(cert_days_remaining)
    if _uses_sha1(signature):
        return (
            "vulnerable",
            _append_expiry_note(
                "Certificate signature uses SHA-1, which is not suitable for current use.",
                expiry_note,
            ),
            "NIST SP 800-131A Rev. 2",
            "Reissue the certificate with an approved SHA-256-or-stronger signature.",
        )
    if (
        cert_public_key_size is not None
        and cert_public_key_size < 2048
        and ("RSA" in signature or "RSA" in normalized_name)
    ):
        return (
            "vulnerable",
            _append_expiry_note(
                f"RSA public key is {cert_public_key_size} bits; keys below 2048 bits are weak.",
                expiry_note,
            ),
            "NIST SP 800-131A Rev. 2",
            "Replace the key and reissue the certificate with RSA 2048-bit or stronger, or approved ECC.",
        )
    if cert_days_remaining is not None and cert_days_remaining <= 0:
        return (
            "vulnerable",
            _append_expiry_note("Certificate must not be trusted.", expiry_note),
            "RFC 5280",
            "Renew and deploy a valid certificate immediately.",
        )
    if cert_days_remaining is not None and cert_days_remaining <= 30:
        return (
            "transitional",
            _append_expiry_note(
                "Certificate expiration risk is elevated.",
                expiry_note,
            ),
            "RFC 5280",
            "Renew the certificate before expiration and verify automated rotation.",
        )
    return (
        "modern",
        "No configured certificate weakness or near-expiration condition was detected.",
        "RFC 5280",
        "Maintain automated certificate renewal and monitor key/signature policy.",
    )


def build_cbom_assets(
    crypto_inventory: Sequence[CBOMAsset | BaseModel | Mapping[str, Any]],
) -> tuple[CBOMAsset, ...]:
    assets: list[CBOMAsset] = []
    for raw_item in crypto_inventory:
        item = _to_mapping(raw_item)
        target = item.get("target")
        port = item.get("port")
        if not isinstance(target, str) or isinstance(port, bool) or not isinstance(port, int):
            raise TypeError("Crypto inventory items require a target and integer port.")

        protocol = item.get("tls_version")
        if isinstance(protocol, str) and protocol:
            cipher_suites = item.get("cipher_suite")
            assets.append(
                _asset(
                    target,
                    port,
                    "protocol",
                    protocol,
                    cipher_suites=(
                        (cipher_suites,)
                        if isinstance(cipher_suites, str) and cipher_suites
                        else ()
                    ),
                )
            )

        key_exchange = item.get("key_exchange_group")
        if isinstance(key_exchange, str) and key_exchange:
            assets.append(_asset(target, port, "key-exchange", key_exchange))

        cipher_suite = item.get("cipher_suite")
        if isinstance(cipher_suite, str) and cipher_suite:
            assets.append(_asset(target, port, "cipher-suite", cipher_suite))

        signature = item.get("cert_signature_algorithm")
        key_algorithm = item.get("cert_public_key_algorithm")
        key_size = item.get("cert_public_key_size")
        valid_until = item.get("cert_valid_until")
        days_remaining = item.get("cert_days_remaining")
        if item.get("cert_expired") is True:
            days_remaining = -1
        elif not isinstance(days_remaining, int) and isinstance(valid_until, str):
            try:
                expiration = datetime.fromisoformat(valid_until)
                if expiration.tzinfo is None:
                    expiration = expiration.replace(tzinfo=UTC)
                days_remaining = (expiration - datetime.now(UTC)).days
            except (OverflowError, TypeError, ValueError):
                days_remaining = None
        if any(value is not None for value in (signature, key_algorithm, valid_until)):
            certificate_name = "X.509 certificate"
            algorithm_name = " / ".join(
                value for value in (signature, key_algorithm) if isinstance(value, str)
            )
            if algorithm_name:
                certificate_name = f"{certificate_name} ({algorithm_name})"
            assets.append(
                _asset(
                    target,
                    port,
                    "certificate",
                    certificate_name,
                    cert_days_remaining=(
                        days_remaining if isinstance(days_remaining, int) else None
                    ),
                    cert_signature_algorithm=(
                        signature if isinstance(signature, str) else None
                    ),
                    cert_public_key_size=(
                        key_size if isinstance(key_size, int) else None
                    ),
                    cert_valid_until=(
                        valid_until if isinstance(valid_until, str) else None
                    ),
                    cert_public_key_algorithm=(
                        key_algorithm if isinstance(key_algorithm, str) else None
                    ),
                )
            )
    return tuple(assets)


def export_cyclonedx_cbom(audit_result: BaseModel | Mapping[str, Any]) -> dict[str, Any]:
    payload = _to_mapping(audit_result)
    raw_assets = payload.get("cbom_assets")
    if raw_assets is not None:
        if not isinstance(raw_assets, (list, tuple)):
            raise ValueError("Audit verdict cbom_assets must be a list.")
        assets = tuple(CBOMAsset.model_validate(_to_mapping(item)) for item in raw_assets)
    else:
        raw_inventory = payload.get("crypto_inventory", [])
        if not isinstance(raw_inventory, (list, tuple)):
            raise ValueError("Audit verdict crypto_inventory must be a list.")
        assets = build_cbom_assets(raw_inventory)

    target = payload.get("target", "unknown")
    if not isinstance(target, str):
        raise TypeError("Audit verdict target must be a string.")
    components = [_cyclonedx_component(asset) for asset in assets]
    bom_identity = json.dumps(
        [target, [component["bom-ref"] for component in components]],
        sort_keys=True,
        separators=(",", ":"),
    )
    serial_number = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, bom_identity)}"
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds").replace(
                "+00:00", "Z"
            ),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "sentinel-cbom",
                        "version": "0.1.0",
                    }
                ]
            },
            "properties": [{"name": "sentinel-cbom:target", "value": target}],
        },
        "components": components,
    }


def _asset(
    target: str,
    port: int,
    asset_type: CryptoAssetType,
    name: str,
    *,
    cert_days_remaining: int | None = None,
    cert_signature_algorithm: str | None = None,
    cert_public_key_size: int | None = None,
    cert_valid_until: str | None = None,
    cert_public_key_algorithm: str | None = None,
    cipher_suites: tuple[str, ...] = (),
) -> CBOMAsset:
    status, reason, reference, recommendation = classify_obsolescence(
        asset_type,
        name,
        cert_days_remaining=cert_days_remaining,
        cert_signature_algorithm=cert_signature_algorithm,
        cert_public_key_size=cert_public_key_size,
    )
    return CBOMAsset(
        target=target,
        port=port,
        asset_type=asset_type,
        name=name,
        obsolescence_status=status,
        obsolescence_reason=reason,
        standard_reference=reference,
        migration_recommendation=recommendation,
        cert_valid_until=cert_valid_until,
        cert_signature_algorithm=cert_signature_algorithm,
        cert_public_key_algorithm=cert_public_key_algorithm,
        cert_public_key_size=cert_public_key_size,
        cipher_suites=cipher_suites,
    )


def _cyclonedx_component(asset: CBOMAsset) -> dict[str, Any]:
    reference = hashlib.sha256(
        f"{asset.target}|{asset.port}|{asset.asset_type}|{asset.name}".encode()
    ).hexdigest()
    properties = [
        {"name": "sentinel-cbom:target", "value": asset.target},
        {"name": "sentinel-cbom:port", "value": str(asset.port)},
        {"name": "sentinel-cbom:assetType", "value": asset.asset_type},
        {"name": "sentinel-cbom:obsolescenceStatus", "value": asset.obsolescence_status},
        {"name": "sentinel-cbom:obsolescenceReason", "value": asset.obsolescence_reason},
        {
            "name": "sentinel-cbom:migrationRecommendation",
            "value": asset.migration_recommendation,
        },
    ]
    if asset.standard_reference is not None:
        properties.append(
            {"name": "sentinel-cbom:standardReference", "value": asset.standard_reference}
        )
    if asset.cert_signature_algorithm is not None:
        properties.append(
            {
                "name": "sentinel-cbom:certificateSignatureAlgorithm",
                "value": asset.cert_signature_algorithm,
            }
        )
    if asset.cert_public_key_algorithm is not None:
        properties.append(
            {
                "name": "sentinel-cbom:certificatePublicKeyAlgorithm",
                "value": asset.cert_public_key_algorithm,
            }
        )
    if asset.cert_public_key_size is not None:
        properties.append(
            {
                "name": "sentinel-cbom:certificatePublicKeySize",
                "value": str(asset.cert_public_key_size),
            }
        )

    crypto_properties: dict[str, Any]
    if asset.asset_type == "protocol":
        crypto_properties = {
            "assetType": "protocol",
            "protocolProperties": {
                "type": "tls",
                "version": asset.name.removeprefix("TLSv"),
                **(
                    {"cipherSuites": [{"name": suite} for suite in asset.cipher_suites]}
                    if asset.cipher_suites
                    else {}
                ),
            },
        }
    elif asset.asset_type == "certificate":
        certificate_properties: dict[str, str] = {"certificateFormat": "X.509"}
        if asset.cert_valid_until is not None:
            certificate_properties["notValidAfter"] = asset.cert_valid_until
        crypto_properties = {
            "assetType": "certificate",
            "certificateProperties": certificate_properties,
        }
    else:
        primitive = (
            "unknown"
            if asset.asset_type == "cipher-suite"
            else "other"
            if "MLKEM" in asset.name.upper()
            else "key-agree"
        )
        crypto_properties = {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": primitive,
                "parameterSetIdentifier": asset.name,
            },
        }
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"urn:sentinel-cbom:crypto:{reference}",
        "name": asset.name,
        "description": asset.obsolescence_reason,
        "cryptoProperties": crypto_properties,
        "properties": properties,
    }


def _to_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Mapping):
        return dict(value)
    raise TypeError("Audit result and inventory entries must be mappings or Pydantic models.")


def _uses_sha1(name: str) -> bool:
    # TLS cipher names commonly end in bare "_SHA" to denote SHA-1.
    return bool(re.search(r"SHA-?1(?!\d)", name, re.IGNORECASE)) or name.upper().endswith(
        "_SHA"
    )


def _certificate_expiry_note(days_remaining: int | None) -> str | None:
    if days_remaining is None:
        return None
    if days_remaining <= 0:
        return "Certificate is expired."
    if days_remaining <= 30:
        return f"Certificate expires in {days_remaining} days; expiration risk is elevated."
    return None


def _append_expiry_note(reason: str, expiry_note: str | None) -> str:
    return f"{reason} {expiry_note}" if expiry_note is not None else reason
