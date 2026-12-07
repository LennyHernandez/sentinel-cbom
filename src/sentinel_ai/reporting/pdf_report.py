from pathlib import Path


class PdfUnavailableError(RuntimeError):
    pass


def write_pdf(html_content: str, output_path: str | Path) -> Path:
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as exc:
        raise PdfUnavailableError(
            "PDF export requires WeasyPrint and its system libraries. "
            "Install the optional dependency with `pip install -e '.[pdf]'`."
        ) from exc

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        HTML(string=html_content).write_pdf(path)
    except OSError as exc:
        raise PdfUnavailableError(
            "PDF export failed because a WeasyPrint system library is unavailable. "
            "Install the required system libraries or use HTML output."
        ) from exc
    return path
