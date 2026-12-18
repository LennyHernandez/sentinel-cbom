import ipaddress
import socket
from abc import ABC, abstractmethod

from pydantic import BaseModel, ConfigDict

from sentinel_cbom.core.config import ScannerModule
from sentinel_cbom.scope.authorization import ScopeManager
from sentinel_cbom.scope.target_validator import normalize_target


class ScanResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scanner_name: ScannerModule
    target: str
    raw_output: str
    exit_code: int | None = None


class BaseScanner(ABC):
    @property
    @abstractmethod
    def name(self) -> ScannerModule:
        raise NotImplementedError

    @abstractmethod
    def run(self, target: str, *, timeout_seconds: float) -> ScanResult:
        raise NotImplementedError


def resolve_and_authorize_target(
    target: str,
    scope_manager: ScopeManager,
) -> tuple[str, ...]:
    authorized_target = scope_manager.authorize_target(target)

    try:
        address = ipaddress.ip_address(authorized_target)
    except ValueError:
        try:
            network = ipaddress.ip_network(authorized_target, strict=False)
        except ValueError:
            network = None
        if network is not None:
            return (authorized_target,)
    else:
        return (str(address),)

    records = socket.getaddrinfo(
        authorized_target,
        None,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM,
    )
    resolved_addresses: list[str] = []
    seen_addresses: set[str] = set()
    for record in records:
        resolved_address = normalize_target(record[4][0])
        try:
            resolved_address = str(ipaddress.ip_address(resolved_address))
        except ValueError as exc:
            raise ValueError(
                f"DNS returned a non-IP address for {authorized_target!r}"
            ) from exc

        scope_manager.authorize_target(resolved_address)
        if resolved_address not in seen_addresses:
            seen_addresses.add(resolved_address)
            resolved_addresses.append(resolved_address)

    if not resolved_addresses:
        raise socket.gaierror(f"No IP addresses resolved for {authorized_target!r}")

    return tuple(resolved_addresses)
