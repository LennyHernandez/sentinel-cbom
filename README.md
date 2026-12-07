# Sentinel AI

Security audit harness with explicit scope authorization, deterministic risk
analysis, evidence integrity hashes, and offline report generation.

## Install

```powershell
python -m pip install -e ".[dev]"
```

## Generate an HTML report from existing evidence

```powershell
sentinel-ai audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --format html
```

The CLI validates the target against the profile's `scope_allowlist.json`, reads
an existing Nmap XML file, computes its SHA-256 hash, and writes the report under
`reports/` by default. It does not execute Nmap or make network connections.

To request PDF output, install the optional dependency:

```powershell
python -m pip install -e ".[pdf]"
sentinel-ai audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --format pdf
```

WeasyPrint may require platform-specific system libraries. If PDF export is
unavailable, the CLI reports the reason and writes an HTML fallback instead.