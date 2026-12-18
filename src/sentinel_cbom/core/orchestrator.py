from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from sentinel_cbom.analysis.evidence import EvidenceCollector, EvidenceRecord
from sentinel_cbom.core.config import AuditProfile, ScannerModule, load_profile
from sentinel_cbom.core.evidence_validator import (
    EvidenceValidationResult,
    EvidenceValidator,
)
from sentinel_cbom.core.execution import ScanResult, resolve_and_authorize_target
from sentinel_cbom.scanners.httpx import HTTPXAnalysis
from sentinel_cbom.scanners.tls import TLSAnalysis
from sentinel_cbom.scanners.zap import ZAPAnalysis
from sentinel_cbom.scope.authorization import ScopeManager


class AuditPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    authorized_target: str
    resolved_addresses: tuple[str, ...]
    engagement_id: str
    scanner_order: tuple[ScannerModule, ...]
    timeouts: dict[ScannerModule, float]


class Orchestrator:
    def __init__(self, profile: AuditProfile) -> None:
        self.profile = profile
        self.scope_manager = ScopeManager(profile.scope_allowlist_path)
        self.evidence_collector = EvidenceCollector()

    @classmethod
    def from_profile(cls, profile_path: str | Path) -> "Orchestrator":
        return cls(load_profile(profile_path))

    def build_plan(self, target: str) -> AuditPlan:
        resolved_addresses = resolve_and_authorize_target(target, self.scope_manager)
        normalized_target = self.scope_manager.authorize_target(target)
        scanner_order = self.profile.enabled_modules
        timeouts = {
            module: getattr(self.profile, module).timeout_seconds
            for module in scanner_order
        }
        return AuditPlan(
            authorized_target=normalized_target,
            resolved_addresses=resolved_addresses,
            engagement_id=self.scope_manager.allowlist.engagement_id,
            scanner_order=scanner_order,
            timeouts=timeouts,
        )

    def collect_results(
        self,
        results: Sequence[ScanResult],
    ) -> tuple[EvidenceRecord, ...]:
        return tuple(self.evidence_collector.collect(result) for result in results)

    @staticmethod
    def validate_evidence(
        target: str,
        resolved_addresses: tuple[str, ...],
        evidence: EvidenceRecord,
        *,
        tls_analysis: TLSAnalysis | None = None,
        http_analysis: HTTPXAnalysis | None = None,
        zap_analysis: ZAPAnalysis | None = None,
    ) -> EvidenceValidationResult:
        return EvidenceValidator(target, resolved_addresses).validate(
            evidence,
            tls_analysis=tls_analysis,
            http_analysis=http_analysis,
            zap_analysis=zap_analysis,
        )
