import ipaddress
import selectors
import shutil
import socket
import ssl
import subprocess
import time
from dataclasses import dataclass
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
_MAX_HANDSHAKES_PER_TARGET = 5
_WEAK_CIPHER_LIST = (
    "RC4-SHA:DES-CBC3-SHA:DES-CBC-SHA:NULL-SHA:NULL-MD5:"
    "EXP-RC4-MD5:AES128-SHA:AES256-SHA:ECDHE-RSA-AES128-SHA:"
    "ECDHE-ECDSA-AES128-SHA:@SECLEVEL=0"
)
_WEAK_CIPHER_TOKENS = {
    "RC4",
    "3DES",
    "DES",
    "NULL",
    "EXPORT",
    "MD5",
    "ANON",
    "ADH",
    "AECDH",
    "SHA",
}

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
    "not_tested",
]


class TLSAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    resolved_ip: str
    port: int
    status: _TLSProbeStatus
    tls_service_confirmed: bool | None = None
    tls_version: str | None
    cipher_suite: str | None
    certificate_valid: bool | None
    certificate_expired: bool | None = None
    certificate_subject: str | None
    certificate_issuer: str | None
    certificate_expires_at: str | None
    legacy_protocols_supported: tuple[str, ...] = ()
    weak_cipher_suite: str | None = None
    post_quantum_group: str
    post_quantum_status: _PostQuantumStatus
    probe_notes: tuple[str, ...] = ()
    detail: str | None = None


@dataclass(frozen=True)
class _HandshakeObservation:
    tls_version: str
    cipher_suite: str | None
    certificate: dict[str, object]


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
        deadline = time.monotonic() + timeout_seconds
        notes: list[str] = []
        legacy_protocols: list[str] = []
        weak_cipher_suite: str | None = None
        baseline = self._run_baseline(
            normalized_target,
            resolved_ip,
            deadline,
            notes,
        )

        if baseline.status != "connection_failed":
            legacy_protocols.extend(
                self._probe_legacy_protocols(
                    normalized_target,
                    resolved_ip,
                    deadline,
                    notes,
                )
            )
            weak_cipher_suite = self._probe_weak_ciphers(
                normalized_target,
                resolved_ip,
                deadline,
                notes,
            )
            post_quantum_status = self._probe_post_quantum_group(
                normalized_target,
                resolved_ip,
                deadline,
                notes,
            )
        else:
            post_quantum_status = "not_tested"
            notes.append("Additional TLS checks were skipped after the connection failed.")

        analysis = baseline.model_copy(
            update={
                "tls_service_confirmed": (
                    baseline.status in {"established", "certificate_invalid"}
                    or bool(legacy_protocols)
                    or weak_cipher_suite is not None
                    or post_quantum_status == "negotiated"
                ),
                "legacy_protocols_supported": tuple(legacy_protocols),
                "weak_cipher_suite": weak_cipher_suite,
                "post_quantum_group": _POST_QUANTUM_GROUP,
                "post_quantum_status": post_quantum_status,
                "probe_notes": tuple(notes),
            }
        )
        return ScanResult(
            scanner_name=self.name,
            target=normalized_target,
            raw_output=analysis.model_dump_json(),
            exit_code=0 if analysis.status == "established" else 1,
        )

    def _run_baseline(
        self,
        target: str,
        resolved_ip: str,
        deadline: float,
        notes: list[str],
    ) -> TLSAnalysis:
        timeout = _remaining_timeout(deadline, "baseline handshake", notes)
        if timeout is None:
            return _failed_analysis(
                target,
                resolved_ip,
                self.port,
                "connection_failed",
                "not_tested",
                "The TLS probe timeout budget expired before the baseline handshake.",
            )

        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            observation = _perform_handshake(
                "baseline",
                context,
                resolved_ip,
                target,
                self.port,
                deadline,
            )
        except ssl.SSLCertVerificationError as exc:
            return _failed_analysis(
                target,
                resolved_ip,
                self.port,
                "certificate_invalid",
                "not_tested",
                str(exc),
                certificate_valid=False,
                certificate_expired=getattr(exc, "verify_code", None) == 10,
            )
        except ssl.SSLError as exc:
            return _failed_analysis(
                target,
                resolved_ip,
                self.port,
                "handshake_failed",
                "not_tested",
                str(exc),
            )
        except OSError as exc:
            return _failed_analysis(
                target,
                resolved_ip,
                self.port,
                "connection_failed",
                "not_tested",
                str(exc),
            )

        certificate = observation.certificate
        return TLSAnalysis(
            target=target,
            resolved_ip=resolved_ip,
            port=self.port,
            status="established",
            tls_version=observation.tls_version,
            cipher_suite=observation.cipher_suite,
            certificate_valid=True,
            certificate_expired=False,
            certificate_subject=_format_distinguished_name(
                certificate.get("subject", ())
            ),
            certificate_issuer=_format_distinguished_name(
                certificate.get("issuer", ())
            ),
            certificate_expires_at=_certificate_expiry(certificate),
            post_quantum_group=_POST_QUANTUM_GROUP,
            post_quantum_status="not_tested",
        )

    def _probe_legacy_protocols(
        self,
        target: str,
        resolved_ip: str,
        deadline: float,
        notes: list[str],
    ) -> tuple[str, ...]:
        supported: list[str] = []
        for protocol_name, protocol_version in (
            ("TLSv1", ssl.TLSVersion.TLSv1),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ):
            timeout = _remaining_timeout(
                deadline,
                f"{protocol_name} probe",
                notes,
            )
            if timeout is None:
                break

            try:
                context = _create_unverified_context(
                    minimum_version=protocol_version,
                    maximum_version=protocol_version,
                    cipher_list="DEFAULT:@SECLEVEL=0",
                )
                observation = _perform_handshake(
                    protocol_name,
                    context,
                    resolved_ip,
                    target,
                    self.port,
                    deadline,
                )
            except (ssl.SSLError, ValueError) as exc:
                notes.append(f"{protocol_name} support was not confirmed: {exc}")
            except OSError as exc:
                notes.append(f"{protocol_name} probe could not complete: {exc}")
            else:
                supported.append(observation.tls_version)
        return tuple(dict.fromkeys(supported))

    def _probe_weak_ciphers(
        self,
        target: str,
        resolved_ip: str,
        deadline: float,
        notes: list[str],
    ) -> str | None:
        timeout = _remaining_timeout(deadline, "weak cipher probe", notes)
        if timeout is None:
            return None

        try:
            context = _create_unverified_context(
                minimum_version=ssl.TLSVersion.TLSv1,
                maximum_version=ssl.TLSVersion.TLSv1_2,
                cipher_list=_WEAK_CIPHER_LIST,
            )
            observation = _perform_handshake(
                "weak-cipher",
                context,
                resolved_ip,
                target,
                self.port,
                deadline,
            )
        except (ssl.SSLError, ValueError) as exc:
            notes.append(f"Weak cipher support was not confirmed: {exc}")
            return None
        except OSError as exc:
            notes.append(f"Weak cipher probe could not complete: {exc}")
            return None

        if _is_weak_cipher(observation.cipher_suite):
            return observation.cipher_suite
        notes.append("The weak cipher probe did not negotiate a listed weak suite.")
        return None

    def _probe_post_quantum_group(
        self,
        target: str,
        resolved_ip: str,
        deadline: float,
        notes: list[str],
    ) -> _PostQuantumStatus:
        timeout = _remaining_timeout(deadline, "post-quantum group probe", notes)
        if timeout is None:
            return "not_tested"

        openssl_path = shutil.which("openssl")
        if openssl_path is None:
            notes.append(
                f"The OpenSSL CLI is unavailable; {_POST_QUANTUM_GROUP} could not be tested."
            )
            return "client_unavailable"

        connect_address = (
            f"[{resolved_ip}]:{self.port}"
            if ipaddress.ip_address(resolved_ip).version == 6
            else f"{resolved_ip}:{self.port}"
        )
        command = [
            openssl_path,
            "s_client",
            "-connect",
            connect_address,
            "-groups",
            _POST_QUANTUM_GROUP,
            "-tls1_3",
            "-brief",
            "-no-interactive",
        ]
        try:
            ipaddress.ip_address(target)
        except ValueError:
            command.extend(("-servername", target))

        try:
            result = subprocess.run(
                command,
                input="",
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            notes.append(f"{_POST_QUANTUM_GROUP} probe exceeded its remaining time budget.")
            return "not_tested"
        except OSError as exc:
            notes.append(f"The local OpenSSL CLI could not run: {exc}")
            return "client_unavailable"

        transcript = f"{result.stdout}\n{result.stderr}"
        normalized_transcript = transcript.casefold()
        if any(
            marker in normalized_transcript
            for marker in (
                "ssl_conf_cmd",
                "unknown group",
                "unknown elliptic curve",
                "unknown option",
                "no name found",
            )
        ):
            notes.append(
                f"The local OpenSSL build cannot test {_POST_QUANTUM_GROUP}: "
                f"{transcript.strip()}"
            )
            return "client_unavailable"

        if result.returncode == 0 and "protocol version: tlsv1.3" in normalized_transcript:
            if (
                f"negotiated tls1.3 group: {_POST_QUANTUM_GROUP.casefold()}"
                in normalized_transcript
            ):
                notes.append(
                    f"OpenSSL explicitly reported {_POST_QUANTUM_GROUP} negotiated "
                    "with TLS 1.3."
                )
                return "negotiated"
            if "negotiated tls1.3 group:" in normalized_transcript:
                notes.append(
                    f"OpenSSL completed TLS 1.3 but reported a different group: "
                    f"{transcript.strip()}"
                )
                return "not_confirmed"

        if any(
            marker in normalized_transcript
            for marker in (
                "alert handshake failure",
                "no suitable key share",
                "no shared groups",
            )
        ):
            notes.append(f"{_POST_QUANTUM_GROUP} was not confirmed: {transcript.strip()}")
            return "not_confirmed"

        notes.append(
            f"The {_POST_QUANTUM_GROUP} probe did not produce a verifiable handshake: "
            f"{transcript.strip()}"
        )
        return "not_tested"


def _create_unverified_context(
    *,
    minimum_version: ssl.TLSVersion,
    maximum_version: ssl.TLSVersion,
    cipher_list: str | None = None,
) -> ssl.SSLContext:
    """Create a negotiation-only context for bounded legacy protocol and cipher probes."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = minimum_version
    context.maximum_version = maximum_version
    if cipher_list is not None:
        context.set_ciphers(cipher_list)
    return context


def _perform_handshake(
    probe_name: str,
    context: ssl.SSLContext,
    resolved_ip: str,
    server_hostname: str,
    port: int,
    deadline: float,
) -> _HandshakeObservation:
    connect_timeout = deadline - time.monotonic()
    if connect_timeout <= 0:
        raise TimeoutError("TLS probe timeout budget expired before connecting.")

    with socket.create_connection(
        (resolved_ip, port),
        timeout=connect_timeout,
    ) as connection, context.wrap_socket(
        connection,
        server_hostname=server_hostname,
        do_handshake_on_connect=False,
    ) as tls_socket:
        tls_socket.setblocking(False)
        _complete_tls_handshake(tls_socket, deadline)
        return _HandshakeObservation(
            tls_version=tls_socket.version() or "unknown",
            cipher_suite=_cipher_name(tls_socket.cipher()),
            certificate=(
                tls_socket.getpeercert()
                if probe_name == "baseline"
                else {}
            ),
        )


def _complete_tls_handshake(
    tls_socket: ssl.SSLSocket,
    deadline: float,
) -> None:
    while True:
        try:
            tls_socket.do_handshake()
            return
        except ssl.SSLWantReadError:
            event = selectors.EVENT_READ
        except ssl.SSLWantWriteError:
            event = selectors.EVENT_WRITE

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("TLS handshake exceeded its timeout budget.")
        with selectors.DefaultSelector() as selector:
            selector.register(tls_socket, event)
            if not selector.select(remaining):
                raise TimeoutError("TLS handshake exceeded its timeout budget.")


def _remaining_timeout(
    deadline: float,
    probe_name: str,
    notes: list[str],
) -> float | None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        notes.append(f"{probe_name} was not run: the total TLS timeout expired.")
        return None
    return remaining


def _failed_analysis(
    target: str,
    resolved_ip: str,
    port: int,
    status: _TLSProbeStatus,
    post_quantum_status: _PostQuantumStatus,
    detail: str,
    *,
    certificate_valid: bool | None = None,
    certificate_expired: bool | None = None,
) -> TLSAnalysis:
    return TLSAnalysis(
        target=target,
        resolved_ip=resolved_ip,
        port=port,
        status=status,
        tls_version=None,
        cipher_suite=None,
        certificate_valid=certificate_valid,
        certificate_expired=certificate_expired,
        certificate_subject=None,
        certificate_issuer=None,
        certificate_expires_at=None,
        post_quantum_group=_POST_QUANTUM_GROUP,
        post_quantum_status=post_quantum_status,
        detail=detail,
    )


def _cipher_name(cipher: tuple[str, str, int] | None) -> str | None:
    return cipher[0] if cipher is not None else None


def _is_weak_cipher(cipher_suite: str | None) -> bool:
    if cipher_suite is None:
        return False
    tokens = set(cipher_suite.upper().replace("-", "_").split("_"))
    return bool(tokens.intersection(_WEAK_CIPHER_TOKENS))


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
