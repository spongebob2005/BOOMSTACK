import pytest
import requests

from boomstack.acquisition.fetch import (
    FetchError,
    NotFound,
    RedirectRefused,
    RequestsFetcher,
    ResponseTooLarge,
    UrlRefused,
)

REGISTRY = "https://registry.npmjs.org"


class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None, error=None):
        self.status_code = status
        self.headers = headers or {}
        self._body = body
        self._error = error
        self.closed = False

    def iter_content(self, size):
        if self._error:
            raise self._error
        for i in range(0, len(self._body), 4):
            yield self._body[i : i + 4]

    def close(self):
        self.closed = True


class FakeSession:
    def __init__(self, response=None, error=None):
        self.response = response
        self.error = error
        self.calls = []
        self.auth = None

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error:
            raise self.error
        return self.response


def fetcher(session):
    return RequestsFetcher(REGISTRY, connect_timeout_s=5, read_timeout_s=30, session=session)


def test_reads_body_without_following_redirects_and_with_timeouts():
    session = FakeSession(FakeResponse(body=b"tarball-bytes"))
    assert fetcher(session).get(f"{REGISTRY}/a/-/a-1.0.0.tgz", accept="*/*", max_bytes=100) == (
        b"tarball-bytes"
    )
    _, kwargs = session.calls[0]
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True
    assert kwargs["timeout"] == (5, 30)
    assert session.response.closed


def test_netrc_credentials_are_never_attached():
    session = FakeSession(FakeResponse())
    fetcher(session)
    assert session.auth is not None  # an explicit auth stops requests from reading ~/.netrc


@pytest.mark.parametrize(
    "url",
    [
        "http://registry.npmjs.org/a",
        "https://evil.example/a.tgz",
        "https://registry.npmjs.org.evil.example/a.tgz",
        "https://registry.npmjs.org:8443/a.tgz",
        "https://user:pw@registry.npmjs.org/a.tgz",
        "https://registry.npmjs.org:99999/a.tgz",
        "https://registry.npmjs.org:abc/a.tgz",
        "https://[bad/a.tgz",
    ],
)
def test_foreign_or_insecure_urls_are_refused_before_any_request(url):
    session = FakeSession(FakeResponse())
    with pytest.raises(UrlRefused):
        fetcher(session).get(url, accept="*/*", max_bytes=100)
    assert session.calls == []


def test_redirect_is_refused():
    response = FakeResponse(status=302, headers={"Location": "https://cdn.example/x.tgz"})
    with pytest.raises(RedirectRefused, match="cdn.example"):
        fetcher(FakeSession(response)).get(f"{REGISTRY}/a", accept="*/*", max_bytes=100)


def test_status_codes():
    with pytest.raises(NotFound):
        fetcher(FakeSession(FakeResponse(status=404))).get(
            f"{REGISTRY}/a", accept="*/*", max_bytes=1
        )
    with pytest.raises(FetchError, match="HTTP 500"):
        fetcher(FakeSession(FakeResponse(status=500))).get(
            f"{REGISTRY}/a", accept="*/*", max_bytes=1
        )


def test_declared_and_streamed_size_caps():
    declared = FakeResponse(body=b"x", headers={"Content-Length": "1000"})
    with pytest.raises(ResponseTooLarge, match="declares"):
        fetcher(FakeSession(declared)).get(f"{REGISTRY}/a", accept="*/*", max_bytes=100)
    # A server can omit or understate Content-Length; the stream itself is capped too.
    streamed = FakeResponse(body=b"x" * 101)
    with pytest.raises(ResponseTooLarge, match="exceeded"):
        fetcher(FakeSession(streamed)).get(f"{REGISTRY}/a", accept="*/*", max_bytes=100)


def test_network_errors_become_fetch_errors():
    session = FakeSession(error=requests.ConnectionError("boom"))
    with pytest.raises(FetchError, match="ConnectionError"):
        fetcher(session).get(f"{REGISTRY}/a", accept="*/*", max_bytes=100)
    broken = FakeResponse(error=requests.exceptions.ChunkedEncodingError("cut"))
    with pytest.raises(FetchError, match="while reading"):
        fetcher(FakeSession(broken)).get(f"{REGISTRY}/a", accept="*/*", max_bytes=100)


def test_registry_must_be_https():
    with pytest.raises(ValueError):
        RequestsFetcher("http://registry.npmjs.org", connect_timeout_s=1, read_timeout_s=1)


def test_malformed_redirect_location_is_still_a_refused_redirect():
    response = FakeResponse(status=301, headers={"Location": "http://[bad"})
    with pytest.raises(RedirectRefused, match="malformed location"):
        fetcher(FakeSession(response)).get(f"{REGISTRY}/a", accept="*/*", max_bytes=100)


@pytest.mark.parametrize("header", ["\u00b2", "9" * 5000, "-1", "x", ""])
def test_an_unusable_content_length_is_ignored_and_the_body_still_capped(header):
    small = FakeResponse(body=b"ok", headers={"Content-Length": header})
    got = fetcher(FakeSession(small)).get(f"{REGISTRY}/a", accept="x", max_bytes=10)
    assert got == b"ok"
    large = FakeResponse(body=b"x" * 50, headers={"Content-Length": header})
    with pytest.raises(ResponseTooLarge):
        fetcher(FakeSession(large)).get(f"{REGISTRY}/a", accept="x", max_bytes=10)
