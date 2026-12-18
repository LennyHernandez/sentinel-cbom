from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CryptoAssetType = Literal[
    "protocol",
    "cipher-suite",
    "key-exchange",
    "certificate",
]
ObsolescenceStatus = Literal[
    "quantum-safe",
    "modern",
    "transitional",
    "hndl-exposed",
    "deprecated",
    "vulnerable",
]


class CBOMAsset(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    port: int = Field(ge=1, le=65535)
    asset_type: CryptoAssetType
    name: str
    obsolescence_status: ObsolescenceStatus
    obsolescence_reason: str
    standard_reference: str | None
    migration_recommendation: str
    cert_valid_until: str | None = None
    cert_signature_algorithm: str | None = None
    cert_public_key_algorithm: str | None = None
    cert_public_key_size: int | None = None
    cipher_suites: tuple[str, ...] = ()


class CryptoInventoryItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    port: int = Field(ge=1, le=65535)
    tls_version: str | None
    key_exchange_group: str | None
    cipher_suite: str | None
    cert_signature_algorithm: str | None
    cert_public_key_algorithm: str | None
    cert_public_key_size: int | None = None
    cert_valid_until: str | None
    cert_days_remaining: int | None
    cert_expired: bool | None = None
    pqc_hybrid_status: Literal["confirmed", "not_confirmed", "client_unavailable"]
    crypto_agility_ready: bool
    asset_type: CryptoAssetType = "protocol"
    obsolescence_status: ObsolescenceStatus = "modern"
    obsolescence_reason: str = "TLS endpoint inventory; see individual CBOM assets."
    standard_reference: str | None = None
    migration_recommendation: str = "Review individual CBOM assets for migration actions."


class ScoreBreakdownItem(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    rule: str
    points_applied: int
    reason: str
