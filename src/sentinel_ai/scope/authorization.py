import ipaddress
import json
from pathlib import Path

from pydantic import BaseModel, ConfigDict, field_validator

from .target_validator import normalize_target

DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parents[3] / "scope_allowlist.json"


class ScopeAllowlist(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    engagement_id: str
    authorized_by: str
    allowed_targets: tuple[str, ...]

    @field_validator("engagement_id", "authorized_by")
    @classmethod
    def require_non_blank_value(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Value must not be blank")
        return value

    @field_validator("allowed_targets")
    @classmethod
    def normalize_allowed_targets(cls, targets: tuple[str, ...]) -> tuple[str, ...]:
        if not targets:
            raise ValueError("At least one allowed target is required")
        return tuple(normalize_target(target) for target in targets)


def load_allowlist(path: str | Path = DEFAULT_ALLOWLIST_PATH) -> ScopeAllowlist:
    allowlist_path = Path(path)
    try:
        data = json.loads(allowlist_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise OSError(f"Could not read scope allowlist at {allowlist_path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in scope allowlist at {allowlist_path}") from exc

    return ScopeAllowlist.model_validate(data)


def authorize_target(
    target: str,
    allowlist_path: str | Path = DEFAULT_ALLOWLIST_PATH,
) -> str:
    normalized_target = normalize_target(target)
    allowlist = load_allowlist(allowlist_path)
    return _authorize_target(normalized_target, allowlist)


def _authorize_target(target: str, allowlist: ScopeAllowlist) -> str:
    try:
        requested_network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        if target in allowlist.allowed_targets:
            return target
    else:
        for allowed_target in allowlist.allowed_targets:
            try:
                allowed_network = ipaddress.ip_network(allowed_target, strict=False)
            except ValueError:
                continue
            if (
                requested_network.version == allowed_network.version
                and requested_network.subnet_of(allowed_network)
            ):
                return target

    raise PermissionError(
        f"Target {target!r} is not authorized for engagement "
        f"{allowlist.engagement_id!r}"
    )


class ScopeManager:
    def __init__(self, allowlist_path: str | Path = DEFAULT_ALLOWLIST_PATH) -> None:
        self.allowlist = load_allowlist(allowlist_path)

    def authorize_target(self, target: str) -> str:
        normalized_target = normalize_target(target)
        return _authorize_target(normalized_target, self.allowlist)
