import re
from pathlib import Path
from typing import Annotated, Literal

import typer

from sentinel_ai.analysis.ai_analyst import AIAnalyst
from sentinel_ai.analysis.risk_engine import RiskEngine
from sentinel_ai.core.config import load_profile
from sentinel_ai.core.execution import ScanResult
from sentinel_ai.core.orchestrator import Orchestrator
from sentinel_ai.reporting.html_report import render_html
from sentinel_ai.reporting.pdf_report import PdfUnavailableError, write_pdf
from sentinel_ai.scanners.httpx import HTTPXAnalysis, HTTPXScanner
from sentinel_ai.scanners.tls import TLSAnalysis, TLSAnalyzer
from sentinel_ai.scanners.zap import ZAPAnalysis, ZAPScanner

app = typer.Typer(
    help="Analyze authorized Nmap and web evidence and generate audit reports."
)


@app.callback()
def main() -> None:
    """Analyze existing scan evidence and generate an audit report."""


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
) -> None:
    try:
        audit_profile = load_profile(profile)
        orchestrator = Orchestrator(audit_profile)
        authorized_target = orchestrator.scope_manager.authorize_target(target)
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

        risk_report = RiskEngine().evaluate(
            evidence,
            tls_analysis,
            http_analysis,
            zap_analysis,
        )
        analysis = AIAnalyst().analyze(
            risk_report.model_dump_json(),
            evidence.raw_xml_sha256,
        )
        html_content = render_html(
            risk_report,
            analysis,
            evidence.raw_xml_sha256,
            tls_analysis,
            http_analysis,
            zap_analysis,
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
                return
        else:
            written_path = _write_html(html_content, output_path)

        typer.echo(f"Report generated: {written_path}")
    except (OSError, PermissionError, ValueError, TypeError) as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc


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


if __name__ == "__main__":
    app()
