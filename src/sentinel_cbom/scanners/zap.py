import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field

from sentinel_cbom.core.execution import BaseScanner, ScanResult
from sentinel_cbom.scope.authorization import ScopeManager
from sentinel_cbom.scope.target_validator import normalize_target

_MAX_REPORT_BYTES = 20 * 1024 * 1024
_XML_DECLARATION_PATTERN = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_COOKIE_VALUE_PATTERN = re.compile(
    r"(?i)(cookie\s*[:=]\s*[^=;,\s]+)=([^;,\s]+)"
)
_ZAPSeverity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


class ZAPAlert(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    plugin_id: str | None = None
    name: str
    severity: _ZAPSeverity
    description: str
    url: str | None = None
    method: str | None = None
    parameter: str | None = None
    evidence: str | None = None
    solution: str | None = None


class ZAPAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    source_format: Literal["json", "xml"]
    raw_report_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    alerts: tuple[ZAPAlert, ...]


class ZAPScanner(BaseScanner):
    def __init__(
        self,
        scope_manager: ScopeManager,
        report_path: str | Path,
    ) -> None:
        self.scope_manager = scope_manager
        self.report_path = Path(report_path)

    @property
    def name(self) -> Literal["zap"]:
        return "zap"

    def run(self, target: str, *, timeout_seconds: float) -> ScanResult:
        if timeout_seconds <= 0:
            raise ValueError("ZAP report ingestion timeout must be greater than zero")

        authorized_target = self.scope_manager.authorize_target(target)
        try:
            report_size = self.report_path.stat().st_size
            if report_size > _MAX_REPORT_BYTES:
                raise ValueError(
                    f"ZAP report exceeds the {_MAX_REPORT_BYTES}-byte size limit"
                )
            report_data = self.report_path.read_bytes()
        except OSError as exc:
            raise OSError(f"Could not read ZAP report at {self.report_path}") from exc
        if len(report_data) > _MAX_REPORT_BYTES:
            raise ValueError(
                f"ZAP report exceeds the {_MAX_REPORT_BYTES}-byte size limit"
            )

        stripped_data = report_data.lstrip()
        if stripped_data.startswith((b"{", b"[")):
            analysis = _parse_json_report(
                report_data,
                authorized_target,
                self.scope_manager,
            )
        else:
            analysis = _parse_xml_report(
                report_data,
                authorized_target,
                self.scope_manager,
            )

        return ScanResult(
            scanner_name=self.name,
            target=authorized_target,
            raw_output=analysis.model_dump_json(),
            exit_code=0,
        )


def _parse_json_report(
    report_data: bytes,
    target: str,
    scope_manager: ScopeManager,
) -> ZAPAnalysis:
    try:
        report = json.loads(report_data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("ZAP JSON report is invalid") from exc
    if not isinstance(report, dict):
        raise TypeError("ZAP JSON report root must be an object")

    alerts: list[ZAPAlert] = []
    sites = report.get("site")
    if isinstance(sites, dict):
        sites = [sites]
    if isinstance(sites, list):
        for site in sites:
            if not isinstance(site, dict):
                raise TypeError("ZAP JSON report contains an invalid site entry")
            site_url = _first_string(site, "@name", "name", "url")
            site_alerts = site.get("alerts", [])
            for alert in _as_list(site_alerts):
                alerts.extend(
                    _parse_json_alert(alert, site_url, target, scope_manager)
                )
    elif isinstance(report.get("alerts"), list):
        for alert in report["alerts"]:
            alerts.extend(_parse_json_alert(alert, None, target, scope_manager))
    else:
        raise TypeError("ZAP JSON report does not contain a site or alerts list")

    return ZAPAnalysis(
        target=target,
        source_format="json",
        raw_report_sha256=hashlib.sha256(report_data).hexdigest(),
        alerts=tuple(alerts),
    )


def _parse_json_alert(
    raw_alert: object,
    site_url: str | None,
    target: str,
    scope_manager: ScopeManager,
) -> list[ZAPAlert]:
    if not isinstance(raw_alert, dict):
        raise TypeError("ZAP JSON report contains an invalid alert entry")

    name = _first_string(raw_alert, "alert", "name")
    if name is None:
        raise ValueError("ZAP alert is missing its name")
    plugin_id = _first_string(raw_alert, "pluginid", "pluginId")
    severity = _parse_severity(
        _first_string(raw_alert, "riskcode", "risk", "riskdesc")
    )
    description = _first_string(raw_alert, "desc", "description") or (
        "Alert reported by OWASP ZAP."
    )
    solution = _first_string(raw_alert, "solution")
    instances = _as_list(raw_alert.get("instances")) or [{}]
    parsed: list[ZAPAlert] = []
    for instance in instances:
        if not isinstance(instance, dict):
            raise TypeError("ZAP alert contains an invalid instance entry")
        raw_url = _first_string(instance, "uri", "url") or _first_string(
            raw_alert,
            "url",
        )
        validated_url = _validate_report_url(
            raw_url or site_url,
            target,
            scope_manager,
        )
        evidence = _first_string(instance, "evidence") or _first_string(
            raw_alert,
            "evidence",
        )
        if evidence and "cookie" in name.casefold():
            evidence = "Cookie evidence redacted."
        elif evidence:
            evidence = _redact_cookie_values(evidence[:1000])

        parsed.append(
            ZAPAlert(
                plugin_id=plugin_id,
                name=name[:500],
                severity=severity,
                description=description[:4000],
                url=validated_url,
                method=_first_string(instance, "method"),
                parameter=_first_string(instance, "param", "parameter"),
                evidence=evidence,
                solution=solution[:4000] if solution else None,
            )
        )
    return parsed


def _parse_xml_report(
    report_data: bytes,
    target: str,
    scope_manager: ScopeManager,
) -> ZAPAnalysis:
    try:
        xml_text = report_data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("ZAP XML reports must use UTF-8 encoding") from exc
    if _XML_DECLARATION_PATTERN.search(xml_text):
        raise ValueError("ZAP XML reports containing DTD or entity declarations are not accepted")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError("ZAP XML report is invalid") from exc

    alerts: list[ZAPAlert] = []
    sites = root.findall(".//site")
    for site in sites:
        site_host = site.get("host")
        site_scheme = "https" if site.get("ssl", "").casefold() == "true" else "http"
        site_url = site.get("name") or (
            f"{site_scheme}://{site_host}" if site_host else None
        )
        for raw_alert in site.findall("./alerts/alertitem"):
            instances = raw_alert.findall("./instances/instance") or [None]
            for instance in instances:
                raw_url = _xml_value(instance, "uri") if instance is not None else None
                validated_url = _validate_report_url(
                    raw_url or site_url,
                    target,
                    scope_manager,
                )
                name = _xml_value(raw_alert, "alert")
                if not name:
                    raise ValueError("ZAP XML alert is missing its name")
                evidence = _xml_value(instance, "evidence") if instance is not None else None
                if evidence and "cookie" in name.casefold():
                    evidence = "Cookie evidence redacted."
                elif evidence:
                    evidence = _redact_cookie_values(evidence[:1000])

                alerts.append(
                    ZAPAlert(
                        plugin_id=raw_alert.get("pluginid"),
                        name=name[:500],
                        severity=_parse_severity(_xml_value(raw_alert, "riskcode")),
                        description=(
                            _xml_value(raw_alert, "desc")
                            or "Alert reported by OWASP ZAP."
                        )[:4000],
                        url=validated_url,
                        method=(
                            _xml_value(instance, "method")
                            if instance is not None
                            else None
                        ),
                        parameter=(
                            _xml_value(instance, "param")
                            if instance is not None
                            else None
                        ),
                        evidence=evidence,
                        solution=(
                            (_xml_value(raw_alert, "solution") or "")[:4000] or None
                        ),
                    )
                )

    if not sites:
        raise ValueError("ZAP XML report does not contain any site entries")
    return ZAPAnalysis(
        target=target,
        source_format="xml",
        raw_report_sha256=hashlib.sha256(report_data).hexdigest(),
        alerts=tuple(alerts),
    )


def _validate_report_url(
    url: str | None,
    target: str,
    scope_manager: ScopeManager,
) -> str:
    if not url:
        return target
    candidate = url if "://" in url else f"http://{url}"
    try:
        parts = urlsplit(candidate)
        report_hostname = parts.hostname
        report_port = parts.port
    except ValueError as exc:
        raise ValueError("ZAP report contains a URL with an invalid host or port") from exc
    if parts.scheme not in {"http", "https"} or report_hostname is None:
        raise ValueError("ZAP report contains a URL that is not HTTP(S)")
    if parts.username is not None or parts.password is not None:
        raise ValueError("ZAP report URLs containing user credentials are not accepted")

    report_host = normalize_target(report_hostname)
    scope_manager.authorize_target(report_host)
    safe_host = f"[{report_host}]" if ":" in report_host else report_host
    safe_netloc = safe_host
    if report_port is not None:
        safe_netloc = f"{safe_netloc}:{report_port}"
    return urlunsplit((parts.scheme, safe_netloc, parts.path, "", ""))


def _parse_severity(value: str | None) -> _ZAPSeverity:
    if value is None:
        return "INFO"
    normalized = value.casefold()
    if normalized.strip() in {"3", "high"} or "high" in normalized:
        return "HIGH"
    if normalized.strip() in {"2", "medium"} or "medium" in normalized:
        return "MEDIUM"
    if normalized.strip() in {"1", "low"} or "low" in normalized:
        return "LOW"
    if normalized.strip() in {"4", "critical"} or "critical" in normalized:
        return "CRITICAL"
    return "INFO"


def _first_string(mapping: dict[str, object], *keys: str) -> str | None:
    for key in keys:
        value = mapping.get(key)
        if value is not None and not isinstance(value, (dict, list)):
            text = str(value).strip()
            if text:
                return text
    return None


def _as_list(value: object) -> list[object]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _xml_value(element: ET.Element | None, child_name: str) -> str | None:
    if element is None:
        return None
    child = element.find(child_name)
    if child is None or child.text is None:
        return None
    value = child.text.strip()
    return value or None


def _redact_cookie_values(evidence: str) -> str:
    return _COOKIE_VALUE_PATTERN.sub(r"\1=[REDACTED]", evidence)
