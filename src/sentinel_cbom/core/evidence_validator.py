import hashlib
import ipaddress
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel

from sentinel_cbom.analysis.evidence import (
    DiscardedEvidence,
    EvidenceRecord,
    NmapOutput,
)
from sentinel_cbom.scanners.httpx import HTTPXAnalysis
from sentinel_cbom.scanners.tls import TLSAnalysis
from sentinel_cbom.scanners.zap import ZAPAnalysis
from sentinel_cbom.scope.target_validator import normalize_target


@dataclass(frozen=True)
class EvidenceValidationResult:
    evidence: EvidenceRecord
    tls_analysis: TLSAnalysis | None
    http_analysis: HTTPXAnalysis | None
    zap_analysis: ZAPAnalysis | None
    discarded_evidence: tuple[DiscardedEvidence, ...]


class EvidenceValidator:
    """Keep only evidence tied to the audited host or its authorized addresses."""

    def __init__(self, target: str, authorized_ips: tuple[str, ...]) -> None:
        self.target = normalize_target(target)
        self._authorized_networks = tuple(
            _as_network(address) for address in authorized_ips
        )

    def validate(
        self,
        evidence: EvidenceRecord,
        *,
        tls_analysis: TLSAnalysis | None = None,
        http_analysis: HTTPXAnalysis | None = None,
        zap_analysis: ZAPAnalysis | None = None,
    ) -> EvidenceValidationResult:
        discarded: list[DiscardedEvidence] = []
        admitted_hosts = []
        for host in evidence.normalized_output.hosts:
            matching_hostnames = tuple(
                hostname
                for hostname in host.hostnames
                if self._host_matches(hostname)
            )
            matching_addresses = tuple(
                address
                for address in host.addresses
                if self._host_matches(address)
            )
            if matching_hostnames or matching_addresses:
                admitted_hosts.append(
                    host.model_copy(
                        update={
                            "hostnames": matching_hostnames,
                            "addresses": matching_addresses,
                        }
                    )
                )
            else:
                discarded.append(
                    DiscardedEvidence(
                        evidence_source="nmap_xml",
                        reason="target_mismatch",
                        observed_host=_observed_host(host.hostnames, host.addresses),
                        source_sha256=evidence.raw_xml_sha256,
                    )
                )

        filtered_evidence = evidence.model_copy(
            update={
                "normalized_output": NmapOutput(hosts=tuple(admitted_hosts)),
                "target": self.target,
            }
        )

        validated_tls = tls_analysis
        if tls_analysis is not None and not (
            self._host_matches(tls_analysis.target)
            and self._host_matches(tls_analysis.resolved_ip)
        ):
            discarded.append(
                self._discard_probe(
                    "tls_probe",
                    tls_analysis.target
                    if not self._host_matches(tls_analysis.target)
                    else tls_analysis.resolved_ip,
                    tls_analysis,
                )
            )
            validated_tls = None

        validated_http = http_analysis
        if http_analysis is not None and not self._http_analysis_matches(http_analysis):
            discarded.append(
                self._discard_probe(
                    "httpx_probe",
                    _url_host(http_analysis.initial_url) or http_analysis.target,
                    http_analysis,
                )
            )
            validated_http = None

        validated_zap = zap_analysis
        if zap_analysis is not None:
            admitted_alerts = []
            for alert in zap_analysis.alerts:
                observed_host = _url_host(alert.url)
                if observed_host is not None and self._host_matches(observed_host):
                    admitted_alerts.append(alert)
                else:
                    discarded.append(
                        DiscardedEvidence(
                            evidence_source="zap_report",
                            reason="target_mismatch",
                            observed_host=observed_host or "unknown",
                            source_sha256=zap_analysis.raw_report_sha256,
                        )
                    )
            validated_zap = zap_analysis.model_copy(
                update={"target": self.target, "alerts": tuple(admitted_alerts)}
            )

        return EvidenceValidationResult(
            evidence=filtered_evidence,
            tls_analysis=validated_tls,
            http_analysis=validated_http,
            zap_analysis=validated_zap,
            discarded_evidence=tuple(
                sorted(
                    discarded,
                    key=lambda item: (
                        item.evidence_source,
                        item.observed_host,
                        item.source_sha256,
                    ),
                )
            ),
        )

    def _host_matches(self, host: str) -> bool:
        try:
            normalized = normalize_target(host)
        except ValueError:
            return False
        if normalized == self.target:
            return True
        try:
            address = ipaddress.ip_address(normalized)
        except ValueError:
            return False
        return any(address in network for network in self._authorized_networks)

    def _http_analysis_matches(self, analysis: HTTPXAnalysis) -> bool:
        if not self._host_matches(analysis.target):
            return False
        return all(
            (host := _url_host(url)) is not None and self._host_matches(host)
            for url in (analysis.initial_url, analysis.final_url)
        )

    @staticmethod
    def _discard_probe(
        source: Literal["tls_probe", "httpx_probe"],
        observed_host: str,
        artifact: BaseModel,
    ) -> DiscardedEvidence:
        return DiscardedEvidence(
            evidence_source=source,
            reason="target_mismatch",
            observed_host=observed_host,
            source_sha256=_artifact_sha256(artifact),
        )


def _as_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"Authorized resolved address is invalid: {value!r}") from exc


def _url_host(url: str | None) -> str | None:
    if not url:
        return None
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _observed_host(hostnames: tuple[str, ...], addresses: tuple[str, ...]) -> str:
    if hostnames:
        return hostnames[0]
    if addresses:
        return addresses[0]
    return "unknown"


def _artifact_sha256(artifact: BaseModel) -> str:
    return hashlib.sha256(artifact.model_dump_json().encode("utf-8")).hexdigest()
