# Sentinel CBOM

[![CI](https://github.com/LennyHernandez/sentinel-cbom/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LennyHernandez/sentinel-cbom/actions/workflows/ci.yml)

**A scope-controlled security audit harness for Nmap evidence, TLS posture,
HTTP security headers, and passive OWASP ZAP reports.**

Sentinel CBOM combines authorized checks with deterministic risk analysis,
evidence integrity hashes, and HTML/PDF reporting. 

![Sentinel CBOM architecture](docs/architecture.png)

## Architecture

```mermaid
flowchart TD
    User["CLI + audit profile"] --> Scope["Scope Manager<br/>target and allowlist validation"]
    Scope --> Nmap["Existing Nmap XML"]
    Scope --> TLS["TLS Analyzer<br/>optional bounded handshakes"]
    Scope --> HTTP["HTTP inspector<br/>optional bounded GET"]
    Scope --> ZAP["Existing ZAP JSON/XML<br/>offline ingestion"]
    Nmap --> Evidence["Evidence Collector<br/>normalized Nmap data + SHA-256"]
    TLS --> Risk["Deterministic Risk Engine"]
    HTTP --> Risk
    ZAP --> Risk
    Evidence --> Risk
    Risk --> Analyst["Offline AI Analyst<br/>structured templates"]
    Analyst --> Reports["HTML / optional PDF report"]
    Evidence -. "integrity digest" .-> Reports
    ZAP -. "source report digest" .-> Reports
```

![Sentinel CBOM generated report preview](docs/report-preview.png)

## Features

- **Scope first:** targets are checked against `scope_allowlist.json`; active
  network checks authorize DNS results and pin requests to an approved IP.
- **Nmap:** securely ingests an existing XML file, normalizes hosts and services,
  and records a SHA-256 hash of the original evidence. The CLI does not execute
  Nmap.
- **TLS:** optionally performs bounded TLS handshakes and reports certificate,
  protocol, cipher-suite, and post-quantum group observations.
- **HTTP:** optionally inspects security headers, same-host redirects, and
  passive technology hints. It does not crawl, submit forms, or run scripts.
- **OWASP ZAP:** reads an existing JSON/XML report only; it does not start ZAP
  or send requests. Report URLs are scope-checked, XML DTD/entities are
  rejected, cookie evidence is redacted, and the original report is hashed.
- **Risk and reporting:** deterministic findings include severity and ISO/IEC
  27001 / OWASP mappings. Executive analysis is offline and reports are
  available in HTML, with optional PDF export.

## Post-Quantum Readiness, CBOM & Historical Diff (`v1.4.0`)

`sentinel-cbom` generates a lightweight **Cryptographic Bill of Materials
(CBOM)** and a deterministic **Crypto Posture Score (0–100)** evaluating
exposure to *Harvest Now, Decrypt Later* (HNDL) attacks and certificate
crypto-agility, weighted by `asset_criticality` and `data_retention_years` in
the audit profile.

```bash
# Export structured JSON assessment alongside the HTML/PDF report
sentinel-cbom audit \
  --target scanme.nmap.org \
  --profile examples/perfil_rapido.yaml \
  --nmap-xml examples/sample_nmap.xml \
  --check-tls \
  --format html --output reports/audit.html \
  --json-out reports/baseline.json

# Compare two assessments to track PQC migration progress
sentinel-cbom diff reports/baseline.json reports/current.json
```

Audit verdicts retain finding provenance (`evidence_source`,
`verification_status`, and `source_sha256`). Nmap, ZAP, TLS, or HTTPX evidence
that does not match the audited target or its authorized resolved addresses is
excluded and listed as `discarded_evidence`. The score's `score_breakdown`
records its deterministic point changes; accepted TLS 1.0/1.1 deduct 20 points
and cap the label at `Transitional-Legacy`, while a confirmed weak cipher
deducts 15. `sentinel-cbom diff` warns when comparing different audit targets.
The independent **Crypto Agility Score (0–100)** scores certificate rotation,
legacy TLS support, certificate key strength, and modern/hybrid negotiation.
Historical diffs show both score deltas and classify matching endpoints as
`migrated_to_pqc`, `legacy_tls_remediated`, `regressed`, or `unchanged`.
The audit can also export an advanced CBOM as CycloneDX 1.6 JSON, with
deterministic obsolescence classifications and migration recommendations:

```powershell
sentinel-cbom audit --target scanme.nmap.org --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --check-tls --json-out reports/audit.json --cbom-out reports/cbom.cdx.json
```

The CBOM identifies deprecated TLS 1.0/1.1, transitional TLS 1.2, modern TLS
1.3, classical versus ML-KEM hybrid key exchange, weak SHA-1/RSA primitives,
and certificate expiration risk.

Generate an Ed25519 key pair, sign an exported verdict, and verify its
integrity and authorship:

```bash
sentinel-cbom keygen --out-dir keys
sentinel-cbom audit \
  --target scanme.nmap.org \
  --profile examples/perfil_rapido.yaml \
  --nmap-xml examples/sample_nmap.xml \
  --format html --output reports/signed-audit.html \
  --json-out reports/signed-audit.json \
  --sign-key keys/sentinel_signing_private.pem
sentinel-cbom verify reports/signed-audit.json \
  --pub-key keys/sentinel_signing_public.pem
```

Keep the private key secure and distribute the public-key fingerprint through a
trusted channel.

## Quick start

### Local Python install

Python 3.11 or newer is required.

```powershell
python -m pip install -e ".[dev]"
sentinel-cbom audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --format html
```

The generated report is written under `reports/`. The included profile uses
the local sample allowlist and leaves active HTTP/TLS checks disabled.

### Docker (includes PDF support)

The image installs WeasyPrint and its native Pango/Harfbuzz libraries. Build it
from the repository root:

```powershell
docker build -t sentinel-cbom:local .
New-Item -ItemType Directory -Force reports | Out-Null
docker run --rm -v "${PWD}/reports:/app/reports" sentinel-cbom:local audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --format html
```

For PDF, change `--format html` to `--format pdf`. The report directory is
mounted from the host so generated files persist after the container exits.
The image runs as an unprivileged user; on Linux, ensure the mounted `reports/`
directory is writable by container UID `10001`.

The container includes the example profile, allowlist, and Nmap fixture. For
your own input files, mount them into the container and pass their container
paths. Network checks from inside Docker can only reach targets reachable from
that container; configure scope explicitly before using `--check-http` or
`--check-tls`.

### Run the prebuilt image from GitHub Container Registry

The GitHub Actions workflow publishes `latest` from `main`, both `vX.Y.Z` and
`X.Y.Z` tags for version releases, and a `sha-*` tag. Pull the prebuilt image
and run an audit without building locally:

```powershell
docker pull ghcr.io/lennyhernandez/sentinel-cbom:latest
New-Item -ItemType Directory -Force reports | Out-Null
docker run --rm -v "${PWD}/reports:/app/reports" ghcr.io/lennyhernandez/sentinel-cbom:latest audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --format html --output reports/audit.html
```

Add `--check-tls` or `--check-http` to opt in to the corresponding authorized
network checks. Reports written under `/app/reports` persist in the mounted
host directory.

If the package is private, authenticate first with
`docker login ghcr.io -u <github-user>` using a personal access token with
`read:packages`.

## Optional checks and inputs

### TLS posture

```powershell
sentinel-cbom audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --check-tls --format html
```

TLS runs only after target authorization. It is limited to five handshakes
within the profile timeout. The baseline handshake validates the certificate;
additional protocol/cipher/group probes inspect handshake metadata only. A
post-quantum group probe uses the OpenSSL CLI with only `X25519MLKEM768`
configured and confirms support only when OpenSSL explicitly reports that
group as negotiated. The Docker image includes OpenSSL 3.5; on the host, the
OpenSSL CLI must be installed and available on `PATH`. If the client cannot
test the group, the report marks it unassessed rather than treating that as
evidence of server support or lack of support.

### HTTP security headers

```powershell
sentinel-cbom audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --check-http --http-port 8080 --format html
```

HTTP inspection uses a bounded GET, follows at most five same-host redirects,
and does not follow cross-host redirects, nonstandard web ports, or
HTTPS-to-HTTP downgrades. The profile's `httpx.enabled` setting also activates
this check.

### Passive OWASP ZAP report ingestion

```powershell
sentinel-cbom audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --zap-report path/to/zap-report.json --format html
```

Use an existing ZAP JSON or XML report. Ingestion is local and offline; reports
are limited to 20 MiB and every reported URL must be authorized by the
allowlist. If `zap.enabled` is set in the profile, provide `--zap-report`.

### PDF output

For a local install, install the optional extra:

```powershell
python -m pip install -e ".[pdf]"
sentinel-cbom audit --target 127.0.0.1 --profile examples/perfil_rapido.yaml --nmap-xml examples/sample_nmap.xml --format pdf
```

On systems where WeasyPrint's native libraries are unavailable, the CLI reports
the issue and writes an HTML fallback. The Docker image includes its Linux
native dependencies.

## Scope and limitations

- Only audit assets you own or have explicit written authorization to assess.
- The allowlist is a guardrail, not a substitute for authorization.
- Nmap evidence is supplied as a file; Sentinel CBOM does not execute Nmap.
- TLS and HTTP checks make network connections only when explicitly enabled by
  a CLI flag or profile.
- ZAP ingestion never runs active tests.
- Technology/version strings are observations, not proof of a vulnerability.
- Risk scores are deterministic prioritization values, not CVSS scores or
  compliance certification.
- Reports can contain sensitive assessment details. Keep generated files out of
  public repositories; `reports/` is git-ignored.

## Development

```powershell
python -m pip install -e ".[dev]"
pytest
ruff check .
```
