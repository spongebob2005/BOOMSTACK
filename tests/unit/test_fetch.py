import itertools
import json
import threading
import time

import pytest
import requests

from boomstack.acquisition.fetch import (
    FetchError,
    FetchTimedOut,
    NotFound,
    RedirectRefused,
    RequestsFetcher,
    ResponseTooLarge,
    UrlRefused,
    check_json_parts,
)
from boomstack.deadline import NO_DEADLINE, Deadline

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


def fetcher(session, deadline=NO_DEADLINE):
    return RequestsFetcher(
        REGISTRY, connect_timeout_s=5, read_timeout_s=30, deadline=deadline, session=session
    )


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


def pypi_fetcher(session):
    return RequestsFetcher(
        "https://pypi.org",
        file_host="https://files.pythonhosted.org",
        connect_timeout_s=5,
        read_timeout_s=30,
        deadline=NO_DEADLINE,
        session=session,
    )


@pytest.mark.parametrize(
    "url", ["https://pypi.org/simple/a/", "https://files.pythonhosted.org/packages/a-1.0.tar.gz"]
)
def test_a_registry_can_keep_its_files_on_a_host_of_their_own(url):
    got = pypi_fetcher(FakeSession(FakeResponse(body=b"ok"))).get(url, accept="*/*", max_bytes=10)
    assert got == b"ok"


@pytest.mark.parametrize(
    "url",
    [
        "http://files.pythonhosted.org/packages/a-1.0.tar.gz",
        "https://files.pythonhosted.org:8443/packages/a-1.0.tar.gz",
        "https://user:pw@files.pythonhosted.org/packages/a-1.0.tar.gz",
        "https://pythonhosted.org/packages/a-1.0.tar.gz",
        "https://files.pythonhosted.org.evil.example/packages/a-1.0.tar.gz",
        "https://registry.npmjs.org/a",
    ],
)
def test_no_third_host_is_allowed(url):
    session = FakeSession(FakeResponse())
    with pytest.raises(UrlRefused):
        pypi_fetcher(session).get(url, accept="*/*", max_bytes=100)
    assert session.calls == []


def test_a_redirect_between_the_two_hosts_is_refused_too():
    response = FakeResponse(
        status=302, headers={"Location": "https://files.pythonhosted.org/packages/a-1.0.tar.gz"}
    )
    with pytest.raises(RedirectRefused):
        pypi_fetcher(FakeSession(response)).get("https://pypi.org/a", accept="*/*", max_bytes=100)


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
        RequestsFetcher(
            "http://registry.npmjs.org",
            connect_timeout_s=1,
            read_timeout_s=1,
            deadline=NO_DEADLINE,
        )
    with pytest.raises(ValueError):
        RequestsFetcher(
            REGISTRY,
            file_host="http://files.pythonhosted.org",
            connect_timeout_s=1,
            read_timeout_s=1,
            deadline=NO_DEADLINE,
        )


class DrippingResponse(FakeResponse):
    """One byte at a time, so that a limit on the wait for the next one never applies."""

    sent = 0

    def iter_content(self, size):
        for _ in itertools.count():
            time.sleep(0.01)
            self.sent += 1
            yield b"x"


def test_a_download_that_never_ends_is_stopped():
    response = DrippingResponse()
    with pytest.raises(FetchTimedOut):
        fetcher(FakeSession(response), Deadline(0.1)).get(
            f"{REGISTRY}/a", accept="*/*", max_bytes=10**9
        )
    time.sleep(0.1)  # the download ends by itself at the next byte
    sent = response.sent
    time.sleep(0.1)
    assert response.sent == sent
    assert response.closed


def test_a_server_that_does_not_answer_is_not_waited_for():
    release = threading.Event()

    class StuckSession(FakeSession):
        def get(self, url, **kwargs):
            release.wait()

    started = time.monotonic()
    try:
        with pytest.raises(FetchTimedOut):
            fetcher(StuckSession(), Deadline(0.1)).get(f"{REGISTRY}/a", accept="*/*", max_bytes=1)
        assert time.monotonic() - started < 5
    finally:
        release.set()


def test_nothing_is_requested_once_the_time_is_up():
    session = FakeSession(FakeResponse())
    with pytest.raises(FetchTimedOut):
        fetcher(session, Deadline(0)).get(f"{REGISTRY}/a", accept="*/*", max_bytes=1)
    assert session.calls == []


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


def test_json_is_measured_by_its_parts_and_not_only_by_its_size():
    body = b'{"a":[1,2],"b":{}}'  # two braces, one bracket, two colons and two commas
    check_json_parts(body, 7)
    with pytest.raises(ResponseTooLarge, match="7 JSON parts, over the 6 cap"):
        check_json_parts(body, 6)


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16", "utf-32"])
def test_json_in_another_encoding_is_measured_too(encoding):
    # The parser accepts these as well.
    with pytest.raises(ResponseTooLarge):
        check_json_parts(json.dumps([[]] * 100).encode(encoding), 100)
