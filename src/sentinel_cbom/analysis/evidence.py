import hashlib
import xml.etree.ElementTree as ET
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel_cbom.core.execution import ScanResult


class ServiceEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None


class PortEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol: str
    port: int = Field(ge=0, le=65535)
    state: str | None = None
    service: ServiceEvidence | None = None


class HostEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    addresses: tuple[str, ...]
    hostnames: tuple[str, ...]
    status: str | None = None
    ports: tuple[PortEvidence, ...]


class NmapOutput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    hosts: tuple[HostEvidence, ...]


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    scanner_name: str
    target: str
    raw_xml_sha256: str
    normalized_output: NmapOutput

    def to_json(self) -> str:
        return self.model_dump_json()


class DiscardedEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_source: Literal["nmap_xml", "zap_report", "tls_probe", "httpx_probe"]
    reason: Literal["target_mismatch"]
    observed_host: str
    source_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class EvidenceCollector:
    def collect(self, result: ScanResult) -> EvidenceRecord:
        if result.scanner_name != "nmap":
            raise ValueError(
                f"No evidence parser is registered for {result.scanner_name!r}"
            )

        try:
            root = ET.fromstring(result.raw_output)
        except ET.ParseError as exc:
            raise ValueError("Nmap output is not valid XML") from exc

        if root.tag != "nmaprun":
            raise ValueError("XML root element must be 'nmaprun'")

        return EvidenceRecord(
            scanner_name=result.scanner_name,
            target=result.target,
            raw_xml_sha256=hashlib.sha256(
                result.raw_output.encode("utf-8")
            ).hexdigest(),
            normalized_output=NmapOutput(
                hosts=tuple(self._parse_host(host) for host in root.findall("host"))
            ),
        )

    @staticmethod
    def _parse_host(host: ET.Element) -> HostEvidence:
        status_element = host.find("status")
        status = status_element.get("state") if status_element is not None else None
        addresses = tuple(
            address
            for element in host.findall("address")
            if (address := element.get("addr")) is not None
        )
        hostnames = tuple(
            hostname
            for element in host.findall("./hostnames/hostname")
            if (hostname := element.get("name")) is not None
        )
        ports = tuple(
            EvidenceCollector._parse_port(port)
            for port in host.findall("./ports/port")
        )
        return HostEvidence(
            addresses=addresses,
            hostnames=hostnames,
            status=status,
            ports=ports,
        )

    @staticmethod
    def _parse_port(port: ET.Element) -> PortEvidence:
        try:
            port_number = int(port.attrib["portid"])
        except (KeyError, ValueError) as exc:
            raise ValueError("Nmap port element has an invalid portid") from exc

        state_element = port.find("state")
        service_element = port.find("service")
        service = (
            ServiceEvidence(
                name=service_element.get("name"),
                product=service_element.get("product"),
                version=service_element.get("version"),
                extra_info=service_element.get("extrainfo"),
            )
            if service_element is not None
            else None
        )
        protocol = port.get("protocol")
        if protocol is None:
            raise ValueError("Nmap port element is missing its protocol")

        return PortEvidence(
            protocol=protocol,
            port=port_number,
            state=state_element.get("state") if state_element is not None else None,
            service=service,
        )
