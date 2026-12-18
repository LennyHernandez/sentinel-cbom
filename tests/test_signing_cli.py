import hashlib
import json
from pathlib import Path

from typer.testing import CliRunner

from sentinel_cbom import cli
from sentinel_cbom.core.signing import canonical_json_bytes

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_PROFILE = _PROJECT_ROOT / "examples" / "perfil_rapido.yaml"
_SAMPLE_XML = _PROJECT_ROOT / "examples" / "sample_nmap.xml"
_RUNNER = CliRunner()


def test_keygen_audit_sign_and_verify_detects_tampering(tmp_path):
    key_directory = tmp_path / "keys"
    keygen_result = _RUNNER.invoke(
        cli.app,
        ["keygen", "--out-dir", str(key_directory)],
    )

    assert keygen_result.exit_code == 0, keygen_result.output
    private_key = key_directory / "sentinel_signing_private.pem"
    public_key = key_directory / "sentinel_signing_public.pem"
    assert private_key.exists()
    assert public_key.exists()

    json_output = tmp_path / "signed-audit.json"
    html_output = tmp_path / "signed-audit.html"
    audit_result = _RUNNER.invoke(
        cli.app,
        [
            "audit",
            "--target",
            "127.0.0.1",
            "--profile",
            str(_PROFILE),
            "--nmap-xml",
            str(_SAMPLE_XML),
            "--format",
            "html",
            "--output",
            str(html_output),
            "--json-out",
            str(json_output),
            "--sign-key",
            str(private_key),
        ],
    )

    assert audit_result.exit_code == 0, audit_result.output
    signed_payload = json.loads(json_output.read_text(encoding="utf-8"))
    assert signed_payload["signature"]["algorithm"] == "Ed25519"
    fingerprint = signed_payload["signature"]["public_key_fingerprint"]
    assert "Signed (Ed25519)" in audit_result.output
    html = html_output.read_text(encoding="utf-8")
    assert "Signed (Ed25519)" in html
    assert fingerprint in html

    verify_result = _RUNNER.invoke(
        cli.app,
        ["verify", str(json_output), "--pub-key", str(public_key)],
    )
    assert verify_result.exit_code == 0, verify_result.output
    assert "Integrity: valid (SHA-256)" in verify_result.output
    assert "Signature: valid (Ed25519)" in verify_result.output

    signed_payload["target"] = "tampered.example"
    json_output.write_text(
        json.dumps(signed_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    integrity_failure = _RUNNER.invoke(
        cli.app,
        ["verify", str(json_output), "--pub-key", str(public_key)],
    )
    assert integrity_failure.exit_code == 1
    assert "SHA-256 integrity check failed" in integrity_failure.output

    unsigned_payload = {
        key: value for key, value in signed_payload.items() if key != "signature"
    }
    signed_payload["signature"]["integrity_sha256"] = hashlib.sha256(
        canonical_json_bytes(unsigned_payload)
    ).hexdigest()
    json_output.write_text(
        json.dumps(signed_payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    signature_failure = _RUNNER.invoke(
        cli.app,
        ["verify", str(json_output), "--pub-key", str(public_key)],
    )
    assert signature_failure.exit_code == 1
    assert "Ed25519 signature verification failed" in signature_failure.output
