import hashlib
from pathlib import Path

from typer.testing import CliRunner

from sentinel_ai import cli

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_PROFILE = _PROJECT_ROOT / "examples" / "perfil_rapido.yaml"
_SAMPLE_XML = _PROJECT_ROOT / "examples" / "sample_nmap.xml"
_RUNNER = CliRunner()


def _audit_args(output: Path, report_format: str = "html") -> list[str]:
    return [
        "audit",
        "--target",
        "127.0.0.1",
        "--profile",
        str(_PROFILE),
        "--nmap-xml",
        str(_SAMPLE_XML),
        "--format",
        report_format,
        "--output",
        str(output),
    ]


def test_cli_generates_html_report_with_evidence_hash(tmp_path):
    output = tmp_path / "report.html"

    result = _RUNNER.invoke(cli.app, _audit_args(output))

    assert result.exit_code == 0, result.output
    html = output.read_text(encoding="utf-8")
    xml_hash = hashlib.sha256(_SAMPLE_XML.read_bytes()).hexdigest()
    assert "Executive summary" in html
    assert "Severity summary" in html
    assert "Open network service observed" in html
    assert "ISO/IEC 27001:2022" in html
    assert xml_hash in html
    assert "PDF fallback" not in result.output


def test_cli_rejects_target_outside_allowlist(tmp_path):
    output = tmp_path / "report.html"
    args = _audit_args(output)
    args[2] = "example.com"

    result = _RUNNER.invoke(cli.app, args)

    assert result.exit_code == 1
    assert "not authorized" in result.output
    assert not output.exists()


def test_pdf_request_falls_back_to_html_when_pdf_support_is_unavailable(
    tmp_path,
    monkeypatch,
):
    def unavailable(*args, **kwargs):
        raise cli.PdfUnavailableError("PDF system libraries are unavailable.")

    monkeypatch.setattr(cli, "write_pdf", unavailable)
    output = tmp_path / "report.pdf"

    result = _RUNNER.invoke(cli.app, _audit_args(output, "pdf"))

    assert result.exit_code == 0, result.output
    assert "PDF system libraries are unavailable" in result.output
    assert "HTML fallback report" in result.output
    assert output.with_suffix(".html").exists()
