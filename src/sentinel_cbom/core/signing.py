import base64
import binascii
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field


class SignatureBlock(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    algorithm: Literal["Ed25519"]
    integrity_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    public_key_fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    signature_b64: str


class SignatureVerificationError(ValueError):
    pass


def generate_keypair(out_dir: str | Path) -> tuple[Path, Path, str]:
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    private_path = directory / "sentinel_signing_private.pem"
    public_path = directory / "sentinel_signing_public.pem"
    if private_path.exists() or public_path.exists():
        raise FileExistsError(
            "Signing key files already exist; choose another output directory."
        )

    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with private_path.open("xb") as private_file:
        private_file.write(private_bytes)
    with public_path.open("xb") as public_file:
        public_file.write(public_bytes)
    return private_path, public_path, public_key_fingerprint(public_key)


def sign_verdict(
    verdict: dict[str, Any],
    private_key_path: str | Path,
) -> SignatureBlock:
    private_key = _load_private_key(private_key_path)
    unsigned_verdict = {key: value for key, value in verdict.items() if key != "signature"}
    canonical_bytes = canonical_json_bytes(unsigned_verdict)
    public_key = private_key.public_key()
    return SignatureBlock(
        algorithm="Ed25519",
        integrity_sha256=hashlib.sha256(canonical_bytes).hexdigest(),
        public_key_fingerprint=public_key_fingerprint(public_key),
        signature_b64=base64.b64encode(private_key.sign(canonical_bytes)).decode(
            "ascii"
        ),
    )


def verify_verdict(
    verdict: dict[str, Any],
    public_key_path: str | Path,
) -> SignatureBlock:
    raw_signature = verdict.get("signature")
    if not isinstance(raw_signature, dict):
        raise SignatureVerificationError("Audit verdict has no signature block.")
    try:
        signature = SignatureBlock.model_validate(raw_signature)
    except ValueError as exc:
        raise SignatureVerificationError("Audit signature block is invalid.") from exc
    if signature.algorithm != "Ed25519":
        raise SignatureVerificationError("Only Ed25519 audit signatures are supported.")

    public_key = _load_public_key(public_key_path)
    if not hmac.compare_digest(
        signature.public_key_fingerprint,
        public_key_fingerprint(public_key),
    ):
        raise SignatureVerificationError(
            "Public key fingerprint does not match the signature."
        )

    unsigned_verdict = {key: value for key, value in verdict.items() if key != "signature"}
    canonical_bytes = canonical_json_bytes(unsigned_verdict)
    actual_integrity = hashlib.sha256(canonical_bytes).hexdigest()
    if not hmac.compare_digest(signature.integrity_sha256, actual_integrity):
        raise SignatureVerificationError("Audit verdict SHA-256 integrity check failed.")

    try:
        signature_bytes = base64.b64decode(signature.signature_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignatureVerificationError("Signature is not valid base64.") from exc
    try:
        public_key.verify(signature_bytes, canonical_bytes)
    except InvalidSignature as exc:
        raise SignatureVerificationError("Ed25519 signature verification failed.") from exc
    return signature


def canonical_json_bytes(verdict: dict[str, Any]) -> bytes:
    try:
        canonical_json = json.dumps(
            verdict,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("Audit verdict cannot be encoded as canonical JSON.") from exc
    return canonical_json.encode("utf-8")


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(public_bytes).hexdigest()


def _load_private_key(path: str | Path) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(
            Path(path).read_bytes(),
            password=None,
        )
    except (OSError, TypeError, ValueError) as exc:
        raise ValueError(f"Could not load Ed25519 private key at {path}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Signing key must be an unencrypted Ed25519 private key.")
    return key


def _load_public_key(path: str | Path) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, TypeError, ValueError) as exc:
        raise ValueError(f"Could not load Ed25519 public key at {path}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Verification key must be an Ed25519 public key.")
    return key
