from html import escape
from typing import Any

from pydantic import BaseModel, ConfigDict

_LEGACY_TLS_VERSIONS = {"TLSv1", "TLSv1.0", "TLSv1.1"}
_HYBRID_GROUP = "X25519MLKEM768"


class LegacyTLSChange(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    asset: str
    baseline: tuple[str, ...]
    current: tuple[str, ...]


class AuditDiff(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    baseline_crypto_posture_score: int
    current_crypto_posture_score: int
    crypto_posture_score_delta: int
    pqc_migrations: tuple[str, ...]
    tls_legacy_changes: tuple[LegacyTLSChange, ...]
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

    migrations = tuple(
        sorted(
            asset
            for asset, current_item in current_by_asset.items()
            if asset in baseline_by_asset
            and baseline_by_asset[asset].get("pqc_hybrid_status") != "confirmed"
            and current_item.get("pqc_hybrid_status") == "confirmed"
            and current_item.get("key_exchange_group") == _HYBRID_GROUP
        )
    )

    legacy_changes: list[LegacyTLSChange] = []
    for asset in sorted(set(baseline_by_asset) | set(current_by_asset)):
        before = _legacy_for_item(baseline_by_asset.get(asset))
        after = _legacy_for_item(current_by_asset.get(asset))
        if before != after:
            legacy_changes.append(
                LegacyTLSChange(asset=asset, baseline=before, current=after)
            )
    before_protocols = _legacy_protocols(baseline)
    after_protocols = _legacy_protocols(current)
    if before_protocols != after_protocols:
        legacy_changes.append(
            LegacyTLSChange(
                asset="all endpoints",
                baseline=before_protocols,
                current=after_protocols,
            )
        )

    baseline_findings = _findings(baseline)
    current_findings = _findings(current)
    return AuditDiff(
        target=current_target,
        baseline_crypto_posture_score=baseline_score,
        current_crypto_posture_score=current_score,
        crypto_posture_score_delta=current_score - baseline_score,
        pqc_migrations=migrations,
        tls_legacy_changes=tuple(legacy_changes),
        new_findings=tuple(sorted(current_findings - baseline_findings)),
        resolved_findings=tuple(sorted(baseline_findings - current_findings)),
        warning=warning,
    )


def render_diff_html(audit_diff: AuditDiff) -> str:
    migrations = "".join(
        f"<li>{escape(asset)}</li>" for asset in audit_diff.pqc_migrations
    ) or "<li>None</li>"
    legacy_rows = "".join(
        "<tr>"
        f"<td>{escape(change.asset)}</td>"
        f"<td>{escape(', '.join(change.baseline) or 'None')}</td>"
        f"<td>{escape(', '.join(change.current) or 'None')}</td>"
        "</tr>"
        for change in audit_diff.tls_legacy_changes
    ) or "<tr><td colspan='3'>No changes</td></tr>"
    new_findings = "".join(
        f"<li>{escape(finding)}</li>" for finding in audit_diff.new_findings
    ) or "<li>None</li>"
    resolved_findings = "".join(
        f"<li>{escape(finding)}</li>" for finding in audit_diff.resolved_findings
    ) or "<li>None</li>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sentinel AI Audit Diff</title>
<style>body{{font-family:Arial,sans-serif;max-width:900px;margin:2rem auto;color:#172033}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #dce2ec;padding:.6rem;text-align:left}}
section{{margin:1.5rem 0}}.warning{{color:#b45309;font-weight:700}}</style></head><body>
<h1>Audit comparison</h1><p><strong>Target:</strong> {escape(audit_diff.target)}</p>
{f'<p class="warning">{escape(audit_diff.warning)}</p>' if audit_diff.warning else ''}
<p><strong>Crypto Posture Score:</strong> {audit_diff.baseline_crypto_posture_score}
→ {audit_diff.current_crypto_posture_score}
(delta {audit_diff.crypto_posture_score_delta:+d})</p>
<section><h2>Classical to hybrid PQC migrations</h2><ul>{migrations}</ul></section>
<section><h2>Legacy TLS changes</h2><table><thead><tr><th>Asset</th>
<th>Baseline</th><th>Current</th></tr></thead><tbody>{legacy_rows}</tbody></table></section>
<section><h2>New findings</h2><ul>{new_findings}</ul></section>
<section><h2>Resolved findings</h2><ul>{resolved_findings}</ul></section>
</body></html>"""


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
    if audit_diff.warning:
        lines.insert(1, audit_diff.warning)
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
