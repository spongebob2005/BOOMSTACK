"""HTTPS fetching from the configured registry only.

Every URL is checked before a request is made: it must be HTTPS and point at the registry's own
host and port, or at the one other host where the registry keeps its files, as PyPI does. Redirects
are not followed, because a redirect could move the download to a host nobody checked. Bodies are
streamed and stop at a byte cap, so a hostile or broken server cannot exhaust memory. A read timeout
only limits the wait for the next bytes, so a server that sends one now and then could keep a
download going for days; the deadline limits the whole request. The ``Fetcher`` protocol lets tests
and the scan pipeline swap in other sources without network access.
"""

from __future__ import annotations

from typing import Protocol
from urllib.parse import urlsplit

import requests

from .. import __version__
from ..deadline import Deadline, OutOfTime, run_until
from ..untrusted import parse_length

_CHUNK_BYTES = 64 * 1024


class FetchError(Exception):
    """A download did not produce a usable body. ``signal_id`` names the finding to report."""

    signal_id = "acquisition.fetch_failed"


class NotFound(FetchError):
    signal_id = "acquisition.not_found"


class ResponseTooLarge(FetchError):
    signal_id = "archive.limit_exceeded"


class UrlRefused(FetchError):
    signal_id = "acquisition.host_mismatch"


class RedirectRefused(FetchError):
    signal_id = "acquisition.redirect_refused"


class FetchTimedOut(FetchError):
    signal_id = "acquisition.out_of_time"


def check_json_parts(body: bytes, max_parts: int) -> None:
    """Raise ``ResponseTooLarge`` for JSON that would take far more memory than its size suggests.

    An empty list has two bytes in the text and more than fifty in memory, so the byte cap alone
    does not bound what a hostile document takes. Counting is much faster than parsing. It includes
    the same characters inside strings, so it can only be too high.
    """
    parts = sum(body.count(character) for character in (b"{", b"[", b",", b":"))
    if parts > max_parts:
        raise ResponseTooLarge(f"response has {parts} JSON parts, over the {max_parts} cap")


class Fetcher(Protocol):
    def get(self, url: str, *, accept: str, max_bytes: int) -> bytes:
        """Return the full body of ``url`` or raise ``FetchError``."""
        ...


def _no_auth(request: requests.PreparedRequest) -> requests.PreparedRequest:
    return request


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.scheme, host, port


def _redirect_host(location: str) -> str:
    # The Location header is server data and only used in a message; a malformed one must still
    # end as a refused redirect rather than a parsing error.
    try:
        return urlsplit(location).hostname or "unknown host"
    except ValueError:
        return "a malformed location"


class RequestsFetcher:
    """Fetcher backed by ``requests``, bound to one registry and, if it has one, its file host."""

    def __init__(
        self,
        registry: str,
        *,
        connect_timeout_s: float,
        read_timeout_s: float,
        deadline: Deadline,
        file_host: str | None = None,
        session: requests.Session | None = None,
    ) -> None:
        self._origins = []
        for url in (registry, file_host):
            if url is None:
                continue
            scheme, host, port = _origin(url)
            if scheme != "https" or not host:
                raise ValueError(f"registry must be an https URL, got {url!r}")
            self._origins.append((scheme, host, port))
        self._timeout = (connect_timeout_s, read_timeout_s)
        self._deadline = deadline
        self._session = session or requests.Session()
        # Proxy and CA bundle settings still come from the environment. Setting an explicit
        # no-op auth stops requests from attaching credentials it would otherwise read from
        # ~/.netrc: a scan never needs to authenticate.
        self._session.auth = _no_auth
        self._user_agent = f"boomstack/{__version__}"

    def check_url(self, url: str) -> None:
        # Tarball URLs come from registry data, so a malformed one (bad port, broken IPv6
        # literal) must become a handled refusal, not an exception that ends the scan.
        try:
            parts = urlsplit(url)
            origin = _origin(url)
        except ValueError as exc:
            raise UrlRefused(f"refusing a malformed URL: {exc}") from exc
        if parts.username or parts.password:
            raise UrlRefused(f"refusing a URL with credentials: {parts.hostname}")
        if origin not in self._origins:
            hosts = ", ".join(host for _, host, _ in self._origins)
            raise UrlRefused(
                f"refusing {parts.scheme}://{parts.hostname}: only the configured registry "
                f"({hosts}) over https is allowed"
            )

    def get(self, url: str, *, accept: str, max_bytes: int) -> bytes:
        self.check_url(url)
        # In a thread of its own: looking up the host, the TLS handshake and reading the headers
        # can each be drawn out by the other side, with no point in between to check the time.
        try:
            return run_until(
                self._deadline, lambda: self._request(url, accept, max_bytes), name="download"
            )
        except OutOfTime as exc:
            raise FetchTimedOut("the time limit for the scan was reached") from exc

    def _request(self, url: str, accept: str, max_bytes: int) -> bytes:
        self._deadline.check()
        headers = {"Accept": accept, "User-Agent": self._user_agent}
        try:
            response = self._session.get(
                url, headers=headers, stream=True, allow_redirects=False, timeout=self._timeout
            )
        except requests.RequestException as exc:
            raise FetchError(f"network error: {type(exc).__name__}") from exc
        try:
            return self._read_body(response, max_bytes)
        except requests.RequestException as exc:
            raise FetchError(f"network error while reading: {type(exc).__name__}") from exc
        finally:
            response.close()

    def _read_body(self, response: requests.Response, max_bytes: int) -> bytes:
        status = response.status_code
        if 300 <= status < 400:
            location = _redirect_host(response.headers.get("Location", ""))
            raise RedirectRefused(f"refusing a redirect (HTTP {status}) to {location}")
        if status == 404:
            raise NotFound("HTTP 404")
        if status != 200:
            raise FetchError(f"HTTP {status}")

        declared = parse_length(response.headers.get("Content-Length", ""))
        if declared is not None and declared > max_bytes:
            raise ResponseTooLarge(f"response declares {declared} bytes, over the {max_bytes} cap")

        body = bytearray()
        for chunk in response.iter_content(_CHUNK_BYTES):
            self._deadline.check()
            body += chunk
            if len(body) > max_bytes:
                raise ResponseTooLarge(f"response exceeded the {max_bytes} byte cap")
        return bytes(body)
