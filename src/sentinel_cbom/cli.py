import json
import re
from pathlib import Path
from typing import Annotated, Literal

import typer

from sentinel_cbom.analysis.ai_analyst import AIAnalyst
from sentinel_cbom.analysis.cbom import export_cyclonedx_cbom
from sentinel_cbom.analysis.diff import (
    compare_audits,
    render_diff_html,
    render_diff_text,
)
from sentinel_cbom.analysis.risk_engine import RiskEngine
from sentinel_cbom.core.config import load_profile
from sentinel_cbom.core.execution import ScanResult
from sentinel_cbom.core.orchestrator import Orchestrator
from sentinel_cbom.core.signing import (
    SignatureBlock,
    SignatureVerificationError,
    generate_keypair,
    sign_verdict,
    verify_verdict,
)
from sentinel_cbom.reporting.html_report import render_html
from sentinel_cbom.reporting.pdf_report import PdfUnavailableError, write_pdf
from sentinel_cbom.scanners.httpx import HTTPXAnalysis, HTTPXScanner
from sentinel_cbom.scanners.tls import TLSAnalysis, TLSAnalyzer
from sentinel_cbom.scanners.zap import ZAPAnalysis, ZAPScanner

app = typer.Typer(
    name="sentinel-cbom",
    help="Sentinel CBOM: analyze authorized Nmap and web evidence and generate audit reports.",
)


@app.callback()
def main() -> None:
    """Analyze existing scan evidence and generate an audit report."""


@app.command()
def keygen(
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", help="Directory for the generated Ed25519 PEM keys."),
    ],
) -> None:
    try:
        private_path, public_path, fingerprint = generate_keypair(out_dir)
        typer.echo(f"Private key: {private_path}")
        typer.echo(f"Public key: {public_path}")
        typer.echo(f"Public key fingerprint: {fingerprint}")
    except (OSError, ValueError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def audit(
    target: Annotated[
        str,
        typer.Option(help="Target that must be authorized by the profile allowlist."),
    ],
    profile: Annotated[
        Path,
        typer.Option(help="Path to the audit profile YAML."),
    ] = Path("examples/perfil_rapido.yaml"),
    nmap_xml: Annotated[
        Path,
        typer.Option(help="Path to an existing Nmap XML file."),
    ] = ...,
    check_tls: Annotated[
        bool,
        typer.Option(
            "--check-tls",
            help="Perform a scope-authorized TLS handshake on port 443.",
        ),
    ] = False,
    check_http: Annotated[
        bool,
        typer.Option(
            "--check-http",
            help="Inspect HTTP security headers and same-host redirects.",
        ),
    ] = False,
    http_port: Annotated[
        int,
        typer.Option(
            "--http-port",
            min=1,
            max=65535,
            help="HTTP port to inspect when --check-http is enabled.",
        ),
    ] = 80,
    zap_report: Annotated[
        Path | None,
        typer.Option(
            "--zap-report",
            help="Ingest an existing OWASP ZAP JSON or XML report without network access.",
        ),
    ] = None,
    report_format: Annotated[
        Literal["html", "pdf"],
        typer.Option(
            "--format",
            help="Report format. PDF falls back to HTML when WeasyPrint is unavailable.",
        ),
    ] = "html",
    output: Annotated[
        Path | None,
        typer.Option(help="Output file path. Defaults to reports/<target>.<format>."),
    ] = None,
    json_out: Annotated[
        Path | None,
        typer.Option(
            "--json-out",
            help="Write the deterministic structured audit verdict as JSON.",
        ),
    ] = None,
    cbom_out: Annotated[
        Path | None,
        typer.Option(
            "--cbom-out",
            help="Export the cryptographic inventory as CycloneDX 1.6 JSON.",
        ),
    ] = None,
    sign_key: Annotated[
        Path | None,
        typer.Option(
            "--sign-key",
            help="Sign the JSON verdict with an Ed25519 private key.",
        ),
    ] = None,
) -> None:
    try:
        if sign_key is not None and json_out is None:
            raise ValueError("--sign-key requires --json-out to write the signed verdict.")
        audit_profile = load_profile(profile)
        orchestrator = Orchestrator(audit_profile)
        audit_plan = orchestrator.build_plan(target)
        authorized_target = audit_plan.authorized_target
        try:
            with nmap_xml.open("r", encoding="utf-8", newline="") as xml_file:
                raw_xml = xml_file.read()
        except OSError as exc:
            raise OSError(f"Could not read Nmap XML file at {nmap_xml}") from exc

        scan_result = ScanResult(
            scanner_name="nmap",
            target=authorized_target,
            raw_output=raw_xml,
            exit_code=0,
        )
        evidence = orchestrator.collect_results((scan_result,))[0]
        http_analysis = None
        if check_http or audit_profile.httpx.enabled:
            http_result = HTTPXScanner(
                orchestrator.scope_manager,
                port=http_port,
            ).run(
                authorized_target,
                timeout_seconds=audit_profile.httpx.timeout_seconds,
            )
            http_analysis = HTTPXAnalysis.model_validate_json(http_result.raw_output)

        tls_analysis = None
        if check_tls or audit_profile.tls.enabled:
            tls_result = TLSAnalyzer(orchestrator.scope_manager).run(
                authorized_target,
                timeout_seconds=audit_profile.tls.timeout_seconds,
            )
            tls_analysis = TLSAnalysis.model_validate_json(tls_result.raw_output)

        if audit_profile.zap.enabled and zap_report is None:
            raise ValueError(
                "The profile enables ZAP ingestion; provide --zap-report with an existing report file."
            )
        zap_analysis = None
        if zap_report is not None:
            zap_result = ZAPScanner(
                orchestrator.scope_manager,
                zap_report,
            ).run(
                authorized_target,
                timeout_seconds=audit_profile.zap.timeout_seconds,
            )
            zap_analysis = ZAPAnalysis.model_validate_json(zap_result.raw_output)

        validated_evidence = orchestrator.validate_evidence(
            authorized_target,
            audit_plan.resolved_addresses,
            evidence,
            tls_analysis=tls_analysis,
            http_analysis=http_analysis,
            zap_analysis=zap_analysis,
        )
        risk_report = RiskEngine().evaluate(
            validated_evidence.evidence,
            validated_evidence.tls_analysis,
            validated_evidence.http_analysis,
            validated_evidence.zap_analysis,
            asset_criticality=audit_profile.asset_criticality,
            data_retention_years=audit_profile.data_retention_years,
            discarded_evidence=validated_evidence.discarded_evidence,
        )
        analysis = AIAnalyst().analyze(
            risk_report.model_dump_json(),
            evidence.raw_xml_sha256,
        )
        verdict_payload: dict[str, object] = {
            **risk_report.model_dump(mode="json"),
            "evidence_sha256": evidence.raw_xml_sha256,
            "evidence_hashes": {
                "nmap_xml": evidence.raw_xml_sha256,
                **(
                    {"zap_report": zap_analysis.raw_report_sha256}
                    if zap_analysis is not None
                    else {}
                ),
            },
            "legacy_tls_protocols": (
                list(validated_evidence.tls_analysis.legacy_protocols_supported)
                if validated_evidence.tls_analysis is not None
                else []
            ),
            "asset_criticality": audit_profile.asset_criticality,
            "data_retention_years": audit_profile.data_retention_years,
        }
        signature: SignatureBlock | None = None
        if sign_key is not None:
            signature = sign_verdict(verdict_payload, sign_key)
            verdict_payload["signature"] = signature.model_dump(mode="json")
        if json_out is not None:
            _write_json(verdict_payload, json_out)
        if cbom_out is not None:
            _write_json(export_cyclonedx_cbom(verdict_payload), cbom_out)
        html_content = render_html(
            risk_report,
            analysis,
            evidence.raw_xml_sha256,
            validated_evidence.tls_analysis,
            validated_evidence.http_analysis,
            validated_evidence.zap_analysis,
            signature=signature,
        )

        output_path = output or _default_output_path(authorized_target, report_format)
        if report_format == "pdf":
            try:
                written_path = write_pdf(html_content, output_path)
            except PdfUnavailableError as exc:
                html_path = output_path.with_suffix(".html")
                _write_html(html_content, html_path)
                typer.secho(f"Warning: {exc}", fg=typer.colors.YELLOW, err=True)
                typer.echo(f"HTML fallback report: {html_path}")
                if cbom_out is not None:
                    typer.echo(f"CycloneDX CBOM generated: {cbom_out}")
                if signature is not None:
                    _echo_signature(signature)
                return
        else:
            written_path = _write_html(html_content, output_path)

        typer.echo(f"Report generated: {written_path}")
        if json_out is not None:
            typer.echo(f"JSON verdict generated: {json_out}")
        if cbom_out is not None:
            typer.echo(f"CycloneDX CBOM generated: {cbom_out}")
        if signature is not None:
            _echo_signature(signature)
    except (OSError, PermissionError, ValueError, TypeError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def diff(
    baseline_json: Annotated[
        Path,
        typer.Argument(help="Baseline audit verdict JSON."),
    ],
    current_json: Annotated[
        Path,
        typer.Argument(help="Current audit verdict JSON."),
    ],
    report_format: Annotated[
        Literal["text", "html"],
        typer.Option("--format", help="Diff output format."),
    ] = "text",
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Write HTML diff to this path."),
    ] = None,
) -> None:
    try:
        baseline = _read_json(baseline_json)
        current = _read_json(current_json)
        audit_diff = compare_audits(baseline, current)
        if report_format == "html":
            if audit_diff.warning:
                typer.secho(
                    audit_diff.warning,
                    fg=typer.colors.YELLOW,
                    err=True,
                )
            output_path = output or Path("reports/audit-diff.html")
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(render_diff_html(audit_diff), encoding="utf-8")
            typer.echo(f"Diff report generated: {output_path}")
        else:
            typer.echo(render_diff_text(audit_diff))
    except (OSError, PermissionError, ValueError, TypeError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc


@app.command()
def verify(
    audit_json: Annotated[
        Path,
        typer.Argument(help="Signed audit verdict JSON."),
    ],
    pub_key: Annotated[
        Path,
        typer.Option("--pub-key", help="Ed25519 public key PEM used to verify the verdict."),
    ],
) -> None:
    try:
        signature = verify_verdict(_read_json(audit_json), pub_key)
        typer.echo("Integrity: valid (SHA-256)")
        typer.echo("Signature: valid (Ed25519)")
        typer.echo(f"Public key fingerprint: {signature.public_key_fingerprint}")
    except SignatureVerificationError as exc:
        typer.secho(f"Verification failed: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    except (OSError, PermissionError, ValueError, TypeError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc


def _read_json(path: Path) -> dict[str, object]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON audit verdict at {path}") from exc
    if not isinstance(payload, dict):
        raise TypeError(f"Audit verdict at {path} must be a JSON object")
    return payload


def _default_output_path(target: str, report_format: str) -> Path:
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", target).strip("._-")[:100]
    return Path("reports") / f"{safe_target or 'audit'}.{report_format}"


def _write_html(html_content: str, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        output_path.write_text(html_content, encoding="utf-8")
    except OSError as exc:
        raise OSError(f"Could not write HTML report to {output_path}") from exc
    return output_path


def _write_json(payload: dict[str, object], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        output_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise OSError(f"Could not write JSON verdict to {output_path}") from exc
    return output_path


def _echo_signature(signature: SignatureBlock) -> None:
    typer.echo("Signed (Ed25519)")
    typer.echo(f"Public key fingerprint: {signature.public_key_fingerprint}")


if __name__ == "__main__":
    app()
