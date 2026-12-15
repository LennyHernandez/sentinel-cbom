from pathlib import Path
from typing import Any, Literal

from jinja2 import Environment, FileSystemLoader, select_autoescape
from pydantic import BaseModel, ConfigDict

_LEGACY_TLS_VERSIONS = {"TLSv1", "TLSv1.0", "TLSv1.1"}
_HYBRID_GROUP = "X25519MLKEM768"
_DIFF_TEMPLATE_DIRECTORY = (
    Path(__file__).resolve().parents[1] / "reporting" / "templates"
)
_DIFF_TEMPLATE_ENVIRONMENT = Environment(
    loader=FileSystemLoader(_DIFF_TEMPLATE_DIRECTORY),
    autoescape=select_autoescape(("html", "xml")),
    trim_blocks=True,
    lstrip_blocks=True,
)


class LegacyTLSChange(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    asset: str
    baseline: tuple[str, ...]
    current: tuple[str, ...]


class EndpointEvolution(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    port: int
    status: Literal[
        "migrated_to_pqc",
        "legacy_tls_remediated",
        "regressed",
        "unchanged",
    ]
    baseline_tls_version: str | None
    current_tls_version: str | None
    baseline_pqc_status: str | None
    current_pqc_status: str | None
    baseline_legacy_protocols: tuple[str, ...]
    current_legacy_protocols: tuple[str, ...]


class AuditDiff(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    baseline_target: str
    current_target: str
    baseline_crypto_posture_score: int
    current_crypto_posture_score: int
    crypto_posture_score_delta: int
    baseline_crypto_agility_score: int | None
    current_crypto_agility_score: int | None
    crypto_agility_score_delta: int | None
    pqc_migrations: tuple[str, ...]
    tls_legacy_changes: tuple[LegacyTLSChange, ...]
    endpoint_evolution: tuple[EndpointEvolution, ...]
    new_findings: tuple[str, ...]
    resolved_findings: tuple[str, ...]
    warning: str | None = None


def compare_audits(
    baseline: dict[str, Any],
    current: dict[str, Any],
) -> AuditDiff:
    baseline_target = str(baseline.get("target", "unknown"))
    current_target = str(current.get("target", "unknown"))
    warning = (
        None
        if baseline_target == current_target
        else (
            "WARNING: Comparing different targets "
            f"({baseline_target} vs {current_target}); migration metrics apply only "
            "to matching assets"
        )
    )
    baseline_score = _score(baseline)
    current_score = _score(current)
    baseline_agility_score = _agility_score(baseline)
    current_agility_score = _agility_score(current)
    baseline_items = _inventory(baseline)
    current_items = _inventory(current)
    baseline_by_asset = {
        _asset_key(item): item
        for item in baseline_items
    }
    current_by_asset = {
        _asset_key(item): item
        for item in current_items
    }
    baseline_by_endpoint = {_endpoint_key(item): item for item in baseline_items}
    current_by_endpoint = {_endpoint_key(item): item for item in current_items}

    migrations = tuple(
        sorted(
            asset
            for asset, current_item in current_by_asset.items()
            if asset in baseline_by_asset
            and not _hybrid_confirmed(baseline_by_asset[asset])
            and _hybrid_confirmed(current_item)
        )
    )

    before_protocols = _legacy_protocols(baseline)
    after_protocols = _legacy_protocols(current)
    legacy_changes: list[LegacyTLSChange] = []
    for asset in sorted(set(baseline_by_asset) | set(current_by_asset)):
        before = _legacy_for_item(baseline_by_asset.get(asset))
        after = _legacy_for_item(current_by_asset.get(asset))
        if before != after:
            legacy_changes.append(
                LegacyTLSChange(asset=asset, baseline=before, current=after)
            )
    if before_protocols != after_protocols:
        legacy_changes.append(
            LegacyTLSChange(
                asset="all endpoints",
                baseline=before_protocols,
                current=after_protocols,
            )
        )

    endpoint_evolution = tuple(
        _endpoint_evolution(
            target,
            port,
            baseline_by_endpoint[(target, port)],
            current_by_endpoint[(target, port)],
            before_protocols,
            after_protocols,
        )
        for target, port in sorted(
            set(baseline_by_endpoint).intersection(current_by_endpoint)
        )
    )

    baseline_findings = _findings(baseline)
    current_findings = _findings(current)
    return AuditDiff(
        target=current_target,
        baseline_target=baseline_target,
        current_target=current_target,
        baseline_crypto_posture_score=baseline_score,
        current_crypto_posture_score=current_score,
        crypto_posture_score_delta=current_score - baseline_score,
        baseline_crypto_agility_score=baseline_agility_score,
        current_crypto_agility_score=current_agility_score,
        crypto_agility_score_delta=(
            current_agility_score - baseline_agility_score
            if baseline_agility_score is not None
            and current_agility_score is not None
            else None
        ),
        pqc_migrations=migrations,
        tls_legacy_changes=tuple(legacy_changes),
        endpoint_evolution=endpoint_evolution,
        new_findings=tuple(sorted(current_findings - baseline_findings)),
        resolved_findings=tuple(sorted(baseline_findings - current_findings)),
        warning=warning,
    )


def render_diff_html(audit_diff: AuditDiff) -> str:
    template = _DIFF_TEMPLATE_ENVIRONMENT.get_template("diff_report.html.j2")
    return template.render(diff=audit_diff)


def render_diff_text(audit_diff: AuditDiff) -> str:
    lines = [
        f"Audit comparison: {audit_diff.target}",
        (
            "Crypto Posture Score: "
            f"{audit_diff.baseline_crypto_posture_score} -> "
            f"{audit_diff.current_crypto_posture_score} "
            f"(delta {audit_diff.crypto_posture_score_delta:+d})"
        ),
    ]
    if (
        audit_diff.baseline_crypto_agility_score is not None
        and audit_diff.current_crypto_agility_score is not None
        and audit_diff.crypto_agility_score_delta is not None
    ):
        lines.append(
            "Crypto Agility Score: "
            f"{audit_diff.baseline_crypto_agility_score} -> "
            f"{audit_diff.current_crypto_agility_score} "
            f"(delta {audit_diff.crypto_agility_score_delta:+d})"
        )
    else:
        lines.append("Crypto Agility Score: Not assessed for one or both audits")
    if audit_diff.warning:
        lines.insert(1, audit_diff.warning)
    lines.append("Endpoint evolution:")
    lines.extend(
        f"  - {item.target}:{item.port}: {item.status}"
        for item in audit_diff.endpoint_evolution
    )
    if not audit_diff.endpoint_evolution:
        lines.append("  - No homologous endpoints")
    lines.append("Classical to hybrid PQC migrations:")
    lines.extend(f"  - {asset}" for asset in audit_diff.pqc_migrations)
    if not audit_diff.pqc_migrations:
        lines.append("  - None")
    lines.append("Legacy TLS changes:")
    lines.extend(
        f"  - {change.asset}: {', '.join(change.baseline) or 'None'} -> "
        f"{', '.join(change.current) or 'None'}"
        for change in audit_diff.tls_legacy_changes
    )
    if not audit_diff.tls_legacy_changes:
        lines.append("  - None")
    lines.append("New findings:")
    lines.extend(f"  - {finding}" for finding in audit_diff.new_findings)
    if not audit_diff.new_findings:
        lines.append("  - None")
    lines.append("Resolved findings:")
    lines.extend(f"  - {finding}" for finding in audit_diff.resolved_findings)
    if not audit_diff.resolved_findings:
        lines.append("  - None")
    return "\n".join(lines)


def _score(payload: dict[str, Any]) -> int:
    score = payload.get("crypto_posture_score")
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise ValueError("Audit verdict must contain a crypto_posture_score from 0 to 100")
    return score


def _inventory(payload: dict[str, Any]) -> list[dict[str, Any]]:
    inventory = payload.get("crypto_inventory", [])
    if not isinstance(inventory, list) or any(
        not isinstance(item, dict) for item in inventory
    ):
        raise ValueError("Audit verdict crypto_inventory must be a list of objects")
    return inventory


def _asset_key(item: dict[str, Any]) -> str:
    target = item.get("target")
    port = item.get("port")
    if not isinstance(target, str) or not isinstance(port, int):
        raise TypeError("Each CBOM entry must contain a target and integer port")
    return f"{target}:{port}"


def _endpoint_key(item: dict[str, Any]) -> tuple[str, int]:
    target = item.get("target")
    port = item.get("port")
    if not isinstance(target, str) or isinstance(port, bool) or not isinstance(port, int):
        raise TypeError("Each CBOM entry must contain a target and integer port")
    return target, port


def _endpoint_evolution(
    target: str,
    port: int,
    baseline: dict[str, Any],
    current: dict[str, Any],
    baseline_protocols: tuple[str, ...],
    current_protocols: tuple[str, ...],
) -> EndpointEvolution:
    baseline_legacy = tuple(
        sorted(
            set(baseline_protocols).intersection(_LEGACY_TLS_VERSIONS)
            | set(_legacy_for_item(baseline))
        )
    )
    current_legacy = tuple(
        sorted(
            set(current_protocols).intersection(_LEGACY_TLS_VERSIONS)
            | set(_legacy_for_item(current))
        )
    )
    baseline_hybrid = _hybrid_confirmed(baseline)
    current_hybrid = _hybrid_confirmed(current)
    baseline_tls = baseline.get("tls_version")
    current_tls = current.get("tls_version")
    legacy_regressed = bool(set(current_legacy) - set(baseline_legacy))
    baseline_rank = (
        _tls_version_rank(baseline_tls) if isinstance(baseline_tls, str) else 0
    )
    current_rank = (
        _tls_version_rank(current_tls) if isinstance(current_tls, str) else 0
    )
    tls_regressed = bool(
        baseline_rank and current_rank and current_rank < baseline_rank
    )

    if (baseline_hybrid and not current_hybrid) or legacy_regressed or tls_regressed:
        status = "regressed"
    elif not baseline_hybrid and current_hybrid:
        status = "migrated_to_pqc"
    elif baseline_legacy and not current_legacy:
        status = "legacy_tls_remediated"
    else:
        status = "unchanged"

    return EndpointEvolution(
        target=target,
        port=port,
        status=status,
        baseline_tls_version=baseline_tls if isinstance(baseline_tls, str) else None,
        current_tls_version=current_tls if isinstance(current_tls, str) else None,
        baseline_pqc_status=(
            baseline.get("pqc_hybrid_status")
            if isinstance(baseline.get("pqc_hybrid_status"), str)
            else None
        ),
        current_pqc_status=(
            current.get("pqc_hybrid_status")
            if isinstance(current.get("pqc_hybrid_status"), str)
            else None
        ),
        baseline_legacy_protocols=baseline_legacy,
        current_legacy_protocols=current_legacy,
    )


def _hybrid_confirmed(item: dict[str, Any]) -> bool:
    return (
        item.get("pqc_hybrid_status") == "confirmed"
        and item.get("key_exchange_group") == _HYBRID_GROUP
    )


def _tls_version_rank(version: str) -> int:
    return {
        "TLSv1": 10,
        "TLSv1.0": 10,
        "TLSv1.1": 11,
        "TLSv1.2": 12,
        "TLSv1.3": 13,
    }.get(version, 0)


def _legacy_for_item(item: dict[str, Any] | None) -> tuple[str, ...]:
    if item is None:
        return ()
    version = item.get("tls_version")
    return (version,) if isinstance(version, str) and version in _LEGACY_TLS_VERSIONS else ()


def _legacy_protocols(payload: dict[str, Any]) -> tuple[str, ...]:
    protocols = payload.get("legacy_tls_protocols", [])
    if not isinstance(protocols, list) or any(
        not isinstance(protocol, str) for protocol in protocols
    ):
        raise ValueError("Audit verdict legacy_tls_protocols must be a list of strings")
    return tuple(sorted(set(protocols)))


def _agility_score(payload: dict[str, Any]) -> int | None:
    score = payload.get("crypto_agility_score")
    if score is None:
        return None
    if isinstance(score, bool) or not isinstance(score, int) or not 0 <= score <= 100:
        raise ValueError("Audit verdict crypto_agility_score must be from 0 to 100")
    return score


def _findings(payload: dict[str, Any]) -> set[str]:
    findings = payload.get("findings", [])
    if not isinstance(findings, list):
        raise TypeError("Audit verdict findings must be a list")
    identities: set[str] = set()
    for finding in findings:
        if not isinstance(finding, dict):
            raise TypeError("Audit verdict findings must contain objects")
        rule_id = finding.get("rule_id")
        assets = finding.get("asset", [])
        port = finding.get("port", 0)
        if not isinstance(rule_id, str) or not isinstance(assets, list):
            raise TypeError("Each finding must contain a rule_id and asset list")
        identities.add(f"{rule_id}|{','.join(str(asset) for asset in assets)}|{port}")
    return identities
