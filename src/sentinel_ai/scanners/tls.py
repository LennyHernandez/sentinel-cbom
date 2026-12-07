import ipaddress
import socket
import ssl
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from sentinel_ai.core.execution import (
    BaseScanner,
    ScanResult,
    resolve_and_authorize_target,
)
from sentinel_ai.scope.authorization import ScopeManager
from sentinel_ai.scope.target_validator import normalize_target

_POST_QUANTUM_GROUP = "X25519MLKEM768"
_TLSProbeStatus = Literal[
    "established",
    "certificate_invalid",
    "handshake_failed",
    "connection_failed",
]
_PostQuantumStatus = Literal[
    "negotiated",
    "client_unavailable",
    "not_confirmed",
]


class TLSAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    resolved_ip: str
    port: int
    status: _TLSProbeStatus
    tls_version: str | None
    cipher_suite: str | None
    certificate_valid: bool | None
    certificate_subject: str | None
    certificate_issuer: str | None
    certificate_expires_at: str | None
    post_quantum_group: str
    post_quantum_status: _PostQuantumStatus
    detail: str | None = None


class TLSAnalyzer(BaseScanner):
    def __init__(self, scope_manager: ScopeManager, port: int = 443) -> None:
        if not 1 <= port <= 65535:
            raise ValueError("TLS port must be between 1 and 65535")
        self.scope_manager = scope_manager
        self.port = port

    @property
    def name(self) -> Literal["tls"]:
        return "tls"

    def run(self, target: str, *, timeout_seconds: float) -> ScanResult:
        if timeout_seconds <= 0:
            raise ValueError("TLS timeout must be greater than zero")

        normalized_target = normalize_target(target)
        try:
            ipaddress.ip_network(normalized_target, strict=False)
        except ValueError:
            pass
        else:
            try:
                ipaddress.ip_address(normalized_target)
            except ValueError as exc:
                raise ValueError("TLS analysis requires a single IP address or domain") from exc

        resolved_addresses = resolve_and_authorize_target(
            normalized_target,
            self.scope_manager,
        )
        resolved_ip = resolved_addresses[0]
        context, post_quantum_status = _create_client_context()
        try:
            with socket.create_connection(
                (resolved_ip, self.port),
                timeout=timeout_seconds,
            ) as connection, context.wrap_socket(
                connection,
                server_hostname=normalized_target,
            ) as tls_socket:
                certificate = tls_socket.getpeercert()
                analysis = TLSAnalysis(
                    target=normalized_target,
                    resolved_ip=resolved_ip,
                    port=self.port,
                    status="established",
                    tls_version=tls_socket.version(),
                    cipher_suite=_cipher_name(tls_socket.cipher()),
                    certificate_valid=True,
                    certificate_subject=_format_distinguished_name(
                        certificate.get("subject", ())
                    ),
                    certificate_issuer=_format_distinguished_name(
                        certificate.get("issuer", ())
                    ),
                    certificate_expires_at=_certificate_expiry(certificate),
                    post_quantum_group=_POST_QUANTUM_GROUP,
                    post_quantum_status=(
                        "negotiated"
                        if post_quantum_status == "not_confirmed"
                        else post_quantum_status
                    ),
                )
        except ssl.SSLCertVerificationError as exc:
            analysis = _failed_analysis(
                normalized_target,
                resolved_ip,
                self.port,
                "certificate_invalid",
                "not_confirmed"
                if post_quantum_status == "not_confirmed"
                else post_quantum_status,
                str(exc),
                certificate_valid=False,
            )
        except ssl.SSLError as exc:
            analysis = _failed_analysis(
                normalized_target,
                resolved_ip,
                self.port,
                "handshake_failed",
                "not_confirmed"
                if post_quantum_status == "not_confirmed"
                else post_quantum_status,
                str(exc),
            )
        except OSError as exc:
            analysis = _failed_analysis(
                normalized_target,
                resolved_ip,
                self.port,
                "connection_failed",
                "not_confirmed"
                if post_quantum_status == "not_confirmed"
                else post_quantum_status,
                str(exc),
            )

        return ScanResult(
            scanner_name=self.name,
            target=normalized_target,
            raw_output=analysis.model_dump_json(),
            exit_code=0 if analysis.status == "established" else 1,
        )


def _create_client_context() -> tuple[ssl.SSLContext, _PostQuantumStatus]:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    try:
        context.set_ecdh_curve(_POST_QUANTUM_GROUP)
    except (ValueError, ssl.SSLError):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context, "client_unavailable"
    return context, "not_confirmed"


def _failed_analysis(
    target: str,
    resolved_ip: str,
    port: int,
    status: _TLSProbeStatus,
    post_quantum_status: _PostQuantumStatus,
    detail: str,
    *,
    certificate_valid: bool | None = None,
) -> TLSAnalysis:
    return TLSAnalysis(
        target=target,
        resolved_ip=resolved_ip,
        port=port,
        status=status,
        tls_version=None,
        cipher_suite=None,
        certificate_valid=certificate_valid,
        certificate_subject=None,
        certificate_issuer=None,
        certificate_expires_at=None,
        post_quantum_group=_POST_QUANTUM_GROUP,
        post_quantum_status=post_quantum_status,
        detail=detail,
    )


def _cipher_name(cipher: tuple[str, str, int] | None) -> str | None:
    return cipher[0] if cipher is not None else None


def _format_distinguished_name(
    distinguished_name: tuple[tuple[tuple[str, str], ...], ...],
) -> str | None:
    attributes = [
        f"{key}={value}"
        for relative_name in distinguished_name
        for key, value in relative_name
    ]
    return ", ".join(attributes) if attributes else None


def _certificate_expiry(certificate: dict[str, object]) -> str | None:
    not_after = certificate.get("notAfter")
    if not isinstance(not_after, str):
        return None
    expiration = datetime.fromtimestamp(
        ssl.cert_time_to_seconds(not_after),
        tz=UTC,
    )
    return expiration.isoformat()
