from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

ScannerModule = Literal["nmap", "httpx", "tls", "zap"]


class ScannerSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = False
    timeout_seconds: float = Field(default=30.0, gt=0)


class AuditProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    asset_criticality: Literal["high", "medium", "low"] = "medium"
    data_retention_years: int = Field(default=1, ge=0, le=100)
    scope_allowlist_path: Path = Path("scope_allowlist.json")
    execution_order: tuple[ScannerModule, ...] = ("nmap", "httpx", "tls", "zap")
    nmap: ScannerSettings = Field(default_factory=ScannerSettings)
    httpx: ScannerSettings = Field(default_factory=ScannerSettings)
    tls: ScannerSettings = Field(default_factory=ScannerSettings)
    zap: ScannerSettings = Field(default_factory=ScannerSettings)

    @model_validator(mode="after")
    def validate_profile(self) -> "AuditProfile":
        if not self.name.strip():
            raise ValueError("Profile name must not be blank")
        if len(set(self.execution_order)) != len(self.execution_order):
            raise ValueError("Execution order must not contain duplicate modules")

        enabled_modules = {
            module
            for module in ("nmap", "httpx", "tls", "zap")
            if getattr(self, module).enabled
        }
        missing_modules = enabled_modules.difference(self.execution_order)
        if missing_modules:
            raise ValueError(
                f"Enabled modules must appear in execution_order: {sorted(missing_modules)}"
            )
        return self

    @property
    def enabled_modules(self) -> tuple[ScannerModule, ...]:
        return tuple(
            module
            for module in self.execution_order
            if getattr(self, module).enabled
        )


def load_profile(path: str | Path) -> AuditProfile:
    profile_path = Path(path).resolve()
    try:
        profile_data = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise OSError(f"Could not read audit profile at {profile_path}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in audit profile at {profile_path}") from exc

    profile = AuditProfile.model_validate(profile_data)
    if not profile.scope_allowlist_path.is_absolute():
        profile = profile.model_copy(
            update={
                "scope_allowlist_path": (
                    profile_path.parent / profile.scope_allowlist_path
                ).resolve()
            }
        )
    return profile
