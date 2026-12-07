import ipaddress
import re

from pydantic import BaseModel, ConfigDict, field_validator

_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def _normalize_target(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("Target must be a string")

    target = value.strip()
    if not target:
        raise ValueError("Target must not be empty")

    if "/" in target:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError as exc:
            raise ValueError("Target must be a valid IP address, CIDR range, or domain") from exc
        _reject_sensitive_network(network)
        return str(network)

    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        if re.fullmatch(r"[0-9.]+", target):
            raise ValueError("Target must be a valid IP address, CIDR range, or domain")
        return _normalize_domain(target)

    _reject_sensitive_network(ipaddress.ip_network(f"{address}/{address.max_prefixlen}"))
    return str(address)


def _normalize_domain(target: str) -> str:
    hostname = target.removesuffix(".")
    try:
        hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Target must be a valid IP address, CIDR range, or domain") from exc

    if len(hostname) > 253:
        raise ValueError("Domain name must not exceed 253 characters")

    labels = hostname.split(".")
    if not labels or any(
        len(label) > 63 or _DOMAIN_LABEL.fullmatch(label) is None for label in labels
    ):
        raise ValueError("Target must be a valid IP address, CIDR range, or domain")

    return hostname


def _reject_sensitive_network(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> None:
    for blocked_network in _BLOCKED_NETWORKS:
        if network.version == blocked_network.version and network.overlaps(blocked_network):
            raise ValueError(f"Target overlaps a blocked sensitive network: {blocked_network}")


class ValidatedTarget(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    value: str

    @field_validator("value")
    @classmethod
    def normalize_and_validate(cls, value: str) -> str:
        return _normalize_target(value)


def normalize_target(target: str) -> str:
    """Validate a target and return its canonical IP, CIDR, or domain form."""
    return ValidatedTarget(value=target).value
