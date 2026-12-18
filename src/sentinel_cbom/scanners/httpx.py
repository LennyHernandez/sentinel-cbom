import http.client
import ipaddress
import socket
import ssl
import time
from html.parser import HTMLParser
from typing import Literal
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict

from sentinel_cbom.core.execution import (
    BaseScanner,
    ScanResult,
    resolve_and_authorize_target,
)
from sentinel_cbom.scope.authorization import ScopeManager
from sentinel_cbom.scope.target_validator import normalize_target

_MAX_REDIRECTS = 5
_MAX_RESPONSE_BYTES = 64 * 1024
_MAX_HEADER_VALUE_LENGTH = 512
_SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
)
_TECHNOLOGY_HEADERS = (
    "server",
    "x-powered-by",
    "x-generator",
    "x-aspnet-version",
    "x-runtime",
)
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class HTTPHeaderObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    present: bool
    value: str | None = None


class HTTPRedirect(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    status_code: int
    from_url: str
    to_url: str
    followed: bool
    reason: str | None = None


class HTTPXAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    initial_url: str
    final_url: str
    status_code: int | None
    http_to_https_redirected: bool
    security_headers: tuple[HTTPHeaderObservation, ...]
    redirects: tuple[HTTPRedirect, ...]
    technologies: tuple[str, ...]
    detail: str | None = None


class _TechnologyParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.generators: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "meta":
            return
        attributes = {key.lower(): value for key, value in attrs}
        content = attributes.get("content")
        if (attributes.get("name") or "").casefold() == "generator" and content:
            self.generators.append(content[:_MAX_HEADER_VALUE_LENGTH])


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        port: int,
        address: str,
        timeout: float,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._resolved_address = address

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._resolved_address, self.port),
            timeout=self.timeout,
            source_address=self.source_address,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: int,
        address: str,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(
            host=host,
            port=port,
            timeout=timeout,
            context=context,
        )
        self._resolved_address = address

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._resolved_address, self.port),
            timeout=self.timeout,
            source_address=self.source_address,
        )
        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except (OSError, ssl.SSLError):
            raw_socket.close()
            raise


class HTTPXScanner(BaseScanner):
    def __init__(self, scope_manager: ScopeManager, port: int = 80) -> None:
        if not 1 <= port <= 65535:
            raise ValueError("HTTP port must be between 1 and 65535")
        self.scope_manager = scope_manager
        self.port = port

    @property
    def name(self) -> Literal["httpx"]:
        return "httpx"

    def run(self, target: str, *, timeout_seconds: float) -> ScanResult:
        if timeout_seconds <= 0:
            raise ValueError("HTTP timeout must be greater than zero")

        normalized_target = normalize_target(target)
        try:
            ipaddress.ip_network(normalized_target, strict=False)
        except ValueError:
            pass
        else:
            try:
                ipaddress.ip_address(normalized_target)
            except ValueError as exc:
                raise ValueError("HTTP analysis requires a single IP address or domain") from exc

        resolved_addresses = resolve_and_authorize_target(
            normalized_target,
            self.scope_manager,
        )
        resolved_ip = resolved_addresses[0]
        initial_url = _initial_url(normalized_target, self.port)
        analysis = self._inspect(
            normalized_target,
            resolved_ip,
            initial_url,
            timeout_seconds,
        )
        return ScanResult(
            scanner_name=self.name,
            target=normalized_target,
            raw_output=analysis.model_dump_json(),
            exit_code=0 if analysis.status_code is not None else 1,
        )

    def _inspect(
        self,
        target: str,
        resolved_ip: str,
        initial_url: str,
        timeout_seconds: float,
    ) -> HTTPXAnalysis:
        deadline = time.monotonic() + timeout_seconds
        current_url = initial_url
        visited_urls = {current_url}
        redirects: list[HTTPRedirect] = []
        technologies: set[str] = set()
        status_code: int | None = None
        response_headers: dict[str, str] = {}
        final_url = current_url
        response_body = b""
        detail: str | None = None
        http_to_https_redirected = False

        for redirect_count in range(_MAX_REDIRECTS + 1):
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                detail = "HTTP request timeout budget expired."
                break

            try:
                status_code, response_headers, response_body = _request_once(
                    current_url,
                    resolved_ip,
                    timeout,
                )
            except (OSError, http.client.HTTPException, ValueError) as exc:
                detail = str(exc)
                break

            final_url = current_url
            technologies.update(_technologies_from_headers(response_headers))
            technologies.update(
                _technologies_from_html(response_headers, response_body)
            )

            location = response_headers.get("location")
            if status_code not in _REDIRECT_STATUSES or not location:
                break

            try:
                next_url = urljoin(current_url, location[:2048])
                current_parts = urlsplit(current_url)
                next_parts = urlsplit(next_url)
            except ValueError:
                redirects.append(
                    HTTPRedirect(
                        status_code=status_code,
                        from_url=_sanitize_url_for_report(current_url),
                        to_url="[invalid redirect URL]",
                        followed=False,
                        reason="Redirect URL is malformed.",
                    )
                )
                break
            if current_parts.scheme == "http" and next_parts.scheme == "https":
                http_to_https_redirected = True

            reason = _redirect_block_reason(
                target,
                self.port,
                current_parts,
                next_parts,
                next_url,
                visited_urls,
            )
            if reason is None and redirect_count >= _MAX_REDIRECTS:
                reason = f"Maximum of {_MAX_REDIRECTS} redirects reached."
            followed = reason is None
            redirects.append(
                HTTPRedirect(
                    status_code=status_code,
                    from_url=_sanitize_url_for_report(current_url),
                    to_url=_sanitize_url_for_report(next_url),
                    followed=followed,
                    reason=reason,
                )
            )
            if not followed:
                break

            current_url = next_url
            visited_urls.add(current_url)

        return HTTPXAnalysis(
            target=target,
            initial_url=_sanitize_url_for_report(initial_url),
            final_url=_sanitize_url_for_report(final_url),
            status_code=status_code,
            http_to_https_redirected=http_to_https_redirected,
            security_headers=tuple(
                HTTPHeaderObservation(
                    name=name,
                    present=(value := response_headers.get(name.casefold())) is not None,
                    value=value,
                )
                for name in _SECURITY_HEADERS
            ),
            redirects=tuple(redirects),
            technologies=tuple(sorted(technologies)),
            detail=detail,
        )


def _initial_url(target: str, port: int) -> str:
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        formatted_host = target
    else:
        formatted_host = f"[{target}]" if address.version == 6 else target

    formatted_host_port = (
        formatted_host if port == 80 else f"{formatted_host}:{port}"
    )
    return urlunsplit(("http", formatted_host_port, "/", "", ""))


def _sanitize_url_for_report(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))


def _request_once(
    url: str,
    resolved_ip: str,
    timeout: float,
) -> tuple[int, dict[str, str], bytes]:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or parts.hostname is None:
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")

    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    default_port = 443 if parts.scheme == "https" else 80
    host_header = f"[{host}]" if ":" in host else host
    if port != default_port:
        host_header = f"{host_header}:{port}"
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    if parts.scheme == "https":
        connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
            host,
            port,
            resolved_ip,
            timeout,
            ssl.create_default_context(),
        )
    else:
        connection = _PinnedHTTPConnection(host, port, resolved_ip, timeout)

    try:
        connection.request(
            "GET",
            path,
            headers={
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.1",
                "Accept-Encoding": "identity",
                "Connection": "close",
                "Host": host_header,
                "User-Agent": "Sentinel-CBOM-Audit/0.1",
            },
        )
        response = connection.getresponse()
        headers = {
            name.casefold(): value[:_MAX_HEADER_VALUE_LENGTH]
            for name, value in response.getheaders()
        }
        content_type = headers.get("content-type", "").casefold()
        body = response.read(_MAX_RESPONSE_BYTES) if "html" in content_type else b""
        return response.status, headers, body
    finally:
        connection.close()


def _redirect_block_reason(
    target: str,
    initial_port: int,
    current_parts: SplitResult,
    next_parts: SplitResult,
    next_url: str,
    visited_urls: set[str],
) -> str | None:
    if next_parts.scheme not in {"http", "https"} or next_parts.hostname is None:
        return "Redirect uses a non-HTTP(S) URL."
    if next_parts.username is not None or next_parts.password is not None:
        return "Redirect URL contains user information."

    try:
        redirect_host = normalize_target(next_parts.hostname)
        redirect_port = next_parts.port or (
            443 if next_parts.scheme == "https" else 80
        )
    except ValueError:
        return "Redirect URL has an invalid host or port."

    if redirect_host != target:
        return "Cross-host redirect was not followed."
    if redirect_port not in {80, 443, initial_port}:
        return "Redirect to a non-standard web port was not followed."
    if current_parts.scheme == "https" and next_parts.scheme == "http":
        return "HTTPS-to-HTTP downgrade was not followed."
    if next_url in visited_urls:
        return "Redirect loop detected."
    return None


def _technologies_from_headers(headers: dict[str, str]) -> set[str]:
    technologies: set[str] = set()
    for header in _TECHNOLOGY_HEADERS:
        value = headers.get(header)
        if value:
            technologies.add(f"{header}: {value}")
    return technologies


def _technologies_from_html(
    headers: dict[str, str],
    body: bytes,
) -> set[str]:
    if not body or "html" not in headers.get("content-type", "").casefold():
        return set()
    parser = _TechnologyParser()
    parser.feed(body.decode("utf-8", errors="replace"))
    return {f"HTML generator: {generator}" for generator in parser.generators}
