"""Known-malicious lookup: what OSV says about one exact version of a package.

The lookup runs after the version is resolved and before its tarball is downloaded, so a version
that an advisory names as malicious is blocked without its code ever being fetched.

OSV (https://osv.dev) merges the OpenSSF malicious-packages feed, whose ids start with ``MAL-``,
and GitHub's advisory database, which tags malware with CWE-506 (embedded malicious code). Either
marks the version as known malicious. Some records of malicious releases have neither, those of
Python's advisory database (``PYSEC-``) above all. They are recognised by their wording, which is
weaker evidence than a classification: such a version is scanned as usual and gets a warning. All
other advisories are ordinary vulnerabilities: BoomStack looks for malicious packages rather than
vulnerable ones, so those are listed for information and add nothing to the score.

OSV's answers are untrusted network data. An answer that cannot be read in full is a failed lookup,
never a clean one, and a failed lookup leaves the scan incomplete. Only when OSV cannot be reached
at all is the answer of an earlier successful lookup of the same version used, if it is recent
enough, and the report says that it came from the cache and when it was recorded. A malformed
answer is not replaced by a cached one: OSV did answer, and what it said cannot be read.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal, Protocol

import requests

from . import __version__
from .deadline import Deadline, OutOfTime, run_until
from .models import Ecosystem, Evidence, PackageIdentity, PluginFinding, Severity
from .untrusted import parse_json, parse_length

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_ADVISORY_URL = "https://osv.dev/vulnerability/"
PLUGIN_ID = "known-malicious"
PLUGIN_VERSION = "0.1.0"
MALWARE_CWE = "CWE-506"

# OSV's own spelling, which is case-sensitive: it refuses a query for "pypi".
_OSV_ECOSYSTEMS: Mapping[Ecosystem, str] = {"npm": "npm", "pypi": "PyPI"}

# v4 has a file for each answer; up to v3 all of them were in one, which is not read any more.
CACHE_SCHEMA = "boomstack.osv-cache/v4"
# Enough for every version a team scans in a while; the oldest answers are dropped first.
_MAX_CACHED_ANSWERS = 5000
_DROPPED_AT_ONCE = 500  # so that a full cache is not sorted again for every new answer
_MAX_ANSWER_BYTES = 8 * 1024 * 1024  # lodash 4.17.15 with five advisories was 27 KB in Dec 2026
_MAX_PAGES = 10
_MAX_PAGE_TOKEN_CHARS = 2000
_MAX_EVIDENCE = 5
_CHUNK_BYTES = 64 * 1024
# OSV ids such as MAL-2025-20690, GHSA-c2m4-w5hm-vqjw or CVE-2017-16074. Ids are shown in reports
# and used in URLs, so anything else is rejected rather than escaped.
_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*-[A-Za-z0-9._:-]{1,80}\Z")

# Phrases that say the package itself carried malware. Ordinary advisories use the same words for
# something else ("a malicious file can crash the server"), so the word alone means nothing.
_PAYLOAD = (
    r"(?:malicious (?:code|payload|dropper|script|binary|software|crypto\w*)|malware|back-?door"
    r"|trojan|(?:credential|crypto|wallet)[- ]?(?:steal|harvest|min)\w*|obfuscated)"
    r"(?! (?:execution|injection))"  # "has a malicious code execution vulnerability"
)
_MALWARE_WORDING_RE = re.compile(
    "|".join(
        [
            r"^(?:embedded |hidden |code[- ]execution )?(?:malicious (?:code|package|dropper"
            r"|versions?|releases?)|malware|back-?door) (?:in|of|package) ",
            r"^(?:malicious (?:npm|pypi) package|trojani[sz]ed|compromise of)\b",
            r"\b(?:is|are) malware\b",
            r"\b(?:contain(?:s|ed)?|include[sd]|ship(?:s|ped)?|ha(?:s|d|ve)"
            rf"|published (?:[\w,]+ ){{0,3}}containing) (?:[\w-]+,? ){{0,4}}{_PAYLOAD}",
            r"\b(?:malicious|trojani[sz]ed|compromised|backdoored) "
            r"(?:versions?|releases?|packages?) (?:was |were )?"
            r"(?:made|published|uploaded|released|pushed)\b",
        ]
    ),
    re.IGNORECASE,
)
# The wording is looked for in the first sentences only. Further down, an advisory describes how a
# weakness is exploited.
_MAX_WORDING_CHARS = 300


class AdvisoryError(Exception):
    """OSV could not be asked: network error, timeout or an error status."""

    signal_id = "advisory.unreachable"


class InvalidAnswer(AdvisoryError):
    """OSV answered, but the answer cannot be read in full."""

    signal_id = "advisory.invalid_answer"


@dataclass(frozen=True, slots=True)
class Advisory:
    id: str
    # From OSV: untrusted text, rendered only as an evidence excerpt. The start of the description
    # if the advisory has no summary, as for a quarter of those about PyPI projects.
    summary: str
    cwe_ids: tuple[str, ...] = ()

    @property
    def malicious(self) -> bool:
        # Always derived from the id and CWE ids, never stored, so no source (an OSV answer or
        # the cache file) can carry a flag that contradicts the advisory it describes.
        return self.id.startswith("MAL-") or MALWARE_CWE in self.cwe_ids

    @property
    def describes_malware(self) -> bool:
        """The text says that the release was malicious, but nothing classifies it as such."""
        text = self.summary[:_MAX_WORDING_CHARS]
        return not self.malicious and bool(_MALWARE_WORDING_RE.search(text))


@dataclass(frozen=True, slots=True)
class AdvisoryResult:
    status: Literal["ok", "failed"]
    advisories: tuple[Advisory, ...] = ()
    detail: str = ""  # why the lookup failed, or why a cached answer was used
    failure_signal: str = ""  # the signal of a failed lookup
    recorded_at: datetime | None = None  # set when the answer came from the cache

    @property
    def malicious(self) -> tuple[Advisory, ...]:
        return tuple(a for a in self.advisories if a.malicious)

    @property
    def suspected(self) -> tuple[Advisory, ...]:
        return tuple(a for a in self.advisories if a.describes_malware)

    @property
    def vulnerable(self) -> tuple[Advisory, ...]:
        return tuple(a for a in self.advisories if not (a.malicious or a.describes_malware))

    def describe(self, spec: str) -> str:
        """One line for the report's advisory stage."""
        if self.status == "failed":
            return f"OSV lookup failed: {self.detail}"
        if self.malicious:
            ids = ", ".join(a.id for a in self.malicious[:_MAX_EVIDENCE])
            text = f"OSV lists {spec} as malicious ({ids})"
        elif self.suspected:
            ids = ", ".join(a.id for a in self.suspected[:_MAX_EVIDENCE])
            text = f"OSV has an advisory that describes {spec} as malicious ({ids})"
        elif self.vulnerable:
            count = len(self.vulnerable)
            text = f"OSV: no malicious-package advisory; {count} known vulnerabilities"
        else:
            text = f"OSV: no advisories for {spec}"
        return f"{text}; {self.detail}" if self.detail else text


class AdvisoryLookup(Protocol):
    def lookup(self, identity: PackageIdentity) -> AdvisoryResult:
        """What is known about this exact version. Never raises; failures are a result."""
        ...


def parse_osv_page(document: Any) -> tuple[list[Advisory], str | None]:
    """The advisories and the next page token of one decoded OSV answer.

    Raises ``InvalidAnswer`` if any part is malformed: skipping an unreadable advisory could drop
    the one that marks the package as malicious.
    """
    if not isinstance(document, dict):
        raise InvalidAnswer("the answer is not a JSON object")
    vulns = document.get("vulns", [])
    if not isinstance(vulns, list):
        raise InvalidAnswer("'vulns' is not a list")
    token = document.get("next_page_token")
    if token is not None and (
        not isinstance(token, str) or not token or len(token) > _MAX_PAGE_TOKEN_CHARS
    ):
        raise InvalidAnswer("'next_page_token' is not a usable token")
    return [_advisory(entry) for entry in vulns], token


def _advisory(entry: Any) -> Advisory:
    if not isinstance(entry, dict):
        raise InvalidAnswer("an advisory is not a JSON object")
    advisory_id = entry.get("id")
    if not isinstance(advisory_id, str) or not _ID_RE.match(advisory_id):
        raise InvalidAnswer("an advisory has no valid id")
    summary = entry.get("summary", "")
    if not isinstance(summary, str):
        raise InvalidAnswer(f"advisory {advisory_id} has a summary that is not text")
    details = entry.get("details", "")
    if not isinstance(details, str):
        raise InvalidAnswer(f"advisory {advisory_id} has 'details' that are not text")
    specific = entry.get("database_specific")
    if specific is None:
        specific = {}
    if not isinstance(specific, dict):
        raise InvalidAnswer(f"advisory {advisory_id} has malformed 'database_specific'")
    cwes = specific.get("cwe_ids")
    if cwes is None:
        cwes = []
    if not isinstance(cwes, list) or not all(isinstance(c, str) for c in cwes):
        raise InvalidAnswer(f"advisory {advisory_id} has malformed 'cwe_ids'")
    text = summary.strip() or details.strip()[:_MAX_WORDING_CHARS]
    return Advisory(advisory_id, text, tuple(cwes))


def _no_auth(request: requests.PreparedRequest) -> requests.PreparedRequest:
    return request


class OsvClient:
    """Asks OSV's query API, with the answer cache as a fallback when OSV cannot be reached."""

    def __init__(
        self,
        *,
        connect_timeout_s: float,
        read_timeout_s: float,
        deadline: Deadline,
        cache: AdvisoryCache | None = None,
        cache_max_age: timedelta = timedelta(0),
        session: requests.Session | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._timeout = (connect_timeout_s, read_timeout_s)
        self._deadline = deadline
        self._cache = cache
        self._cache_max_age = cache_max_age
        self._clock = clock
        self._session = session or requests.Session()
        # As for the registry: an explicit no-op auth stops requests from sending credentials it
        # would otherwise read from ~/.netrc. The lookup never needs to authenticate.
        self._session.auth = _no_auth
        self._headers = {"Accept": "application/json", "User-Agent": f"boomstack/{__version__}"}

    def lookup(self, identity: PackageIdentity) -> AdvisoryResult:
        try:
            advisories = self._query_in_time(identity)
        except InvalidAnswer as exc:
            # OSV answered and the answer is unreadable: an older cached answer must not stand in
            # for it, or a current answer that marks the version malicious could be replaced.
            return _failed(exc)
        except AdvisoryError as exc:
            return self._from_cache(identity, exc)
        if self._cache is not None:
            self._cache.store(identity, advisories, self._clock())
        return AdvisoryResult("ok", tuple(advisories))

    def _query_in_time(self, identity: PackageIdentity) -> list[Advisory]:
        # A cached answer can stand in for a slow one, so the lookup as a whole, with all its
        # pages, gets the time one request may take and leaves the rest of the scan's to the scan.
        limit = self._deadline.sooner(sum(self._timeout))
        try:
            return run_until(limit, lambda: self._query(identity, limit), name="advisories")
        except OutOfTime as exc:
            if self._deadline.expired:
                raise AdvisoryError("the time limit for the scan was reached") from exc
            raise AdvisoryError("OSV did not answer in time") from exc

    def _query(self, identity: PackageIdentity, limit: Deadline) -> list[Advisory]:
        advisories: list[Advisory] = []
        seen: set[str] = set()
        token: str | None = None
        for _ in range(_MAX_PAGES):
            body: dict[str, Any] = {
                "package": {
                    "name": identity.name,
                    "ecosystem": _OSV_ECOSYSTEMS[identity.ecosystem],
                },
                "version": identity.version,
            }
            if token:
                body["page_token"] = token
            page, token = parse_osv_page(self._post(body, limit))
            for advisory in page:
                if advisory.id not in seen:
                    seen.add(advisory.id)
                    advisories.append(advisory)
            if token is None:
                return advisories
        raise InvalidAnswer(f"the answer has more than {_MAX_PAGES} pages")

    def _post(self, body: dict[str, Any], limit: Deadline) -> Any:
        limit.check()
        try:
            response = self._session.post(
                OSV_QUERY_URL,
                json=body,
                headers=self._headers,
                stream=True,
                allow_redirects=False,
                timeout=self._timeout,
            )
        except requests.Timeout as exc:
            raise AdvisoryError("OSV did not answer in time") from exc
        except requests.RequestException as exc:
            raise AdvisoryError(f"network error: {type(exc).__name__}") from exc
        try:
            raw = self._read_body(response, limit)
        except requests.Timeout as exc:
            raise AdvisoryError("OSV did not finish its answer in time") from exc
        except requests.RequestException as exc:
            raise AdvisoryError(f"network error while reading: {type(exc).__name__}") from exc
        finally:
            response.close()
        try:
            return parse_json(raw)
        except ValueError as exc:
            raise InvalidAnswer("the answer is not valid JSON") from exc

    @staticmethod
    def _read_body(response: requests.Response, limit: Deadline) -> bytes:
        # Redirects are not followed: an answer from a host nobody chose is no answer.
        if response.status_code != 200:
            raise AdvisoryError(f"OSV answered HTTP {response.status_code}")
        declared = parse_length(response.headers.get("Content-Length", ""))
        if declared is not None and declared > _MAX_ANSWER_BYTES:
            raise InvalidAnswer(f"the answer declares {declared} bytes, over the cap")
        body = bytearray()
        for chunk in response.iter_content(_CHUNK_BYTES):
            limit.check()
            body += chunk
            if len(body) > _MAX_ANSWER_BYTES:
                raise InvalidAnswer(f"the answer exceeded {_MAX_ANSWER_BYTES} bytes")
        return bytes(body)

    def _from_cache(self, identity: PackageIdentity, error: AdvisoryError) -> AdvisoryResult:
        failed = _failed(error)
        if self._cache is None:
            return failed
        cached = self._cache.load(identity)
        if cached is None:
            return failed
        advisories, recorded_at = cached
        age = self._clock() - recorded_at
        # A time in the future means the clock or the file is wrong; neither answer is trusted.
        if not timedelta(0) <= age <= self._cache_max_age:
            return failed
        stamp = recorded_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
        return AdvisoryResult(
            "ok",
            tuple(advisories),
            detail=f"answer recorded at {stamp}, used because {error}",
            recorded_at=recorded_at,
        )


def _failed(error: AdvisoryError) -> AdvisoryResult:
    return AdvisoryResult("failed", detail=str(error), failure_signal=error.signal_id)


def default_cache_path() -> Path:
    return Path.home() / ".boomstack" / "osv-cache"


def _cache_key(identity: PackageIdentity) -> str:
    # The ecosystem is part of the key because unrelated packages can share a name and version:
    # a clean answer for one must never stand in for the other.
    return f"{identity.ecosystem}:{identity.spec}"


class AdvisoryCache:
    """Answers of successful lookups, one file in ``folder`` for each ecosystem, name and version.

    Only answers that OSV actually gave are stored. An unreadable or malformed file is treated as
    no answer at all, so a damaged cache can make a lookup fail but never pass. Each advisory keeps
    its id and CWE ids, and whether it marks the version as malicious is worked out from them again
    on every read, so an answer cannot contradict itself.

    Several scans use the folder at the same time. With a file for each answer they have nothing to
    share: no scan can undo what another one stored, and none has to wait.

    The folder lies in the user's own home folder. Anyone who can write to it can also write a false
    answer; that is why a cached answer is used only when OSV cannot be reached, only for a limited
    time, and always named as cached in the report.
    """

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def load(self, identity: PackageIdentity) -> tuple[list[Advisory], datetime] | None:
        key = _cache_key(identity)
        try:
            entry = parse_json(self._file(key).read_bytes())
            if (entry["schema"], entry["package"]) != (CACHE_SCHEMA, key):
                return None
            recorded_at = datetime.fromisoformat(entry["recorded_at"])
            items = entry["advisories"]
            if recorded_at.tzinfo is None or not isinstance(items, list):
                return None
            advisories = [_cached_advisory(item) for item in items]
        except (OSError, KeyError, TypeError, ValueError):
            return None
        return advisories, recorded_at

    def store(
        self, identity: PackageIdentity, advisories: Sequence[Advisory], now: datetime
    ) -> None:
        key = _cache_key(identity)
        entry = {
            "schema": CACHE_SCHEMA,
            "package": key,
            "recorded_at": now.astimezone(UTC).isoformat(),
            "advisories": [
                {"id": a.id, "summary": a.summary, "cwe_ids": list(a.cwe_ids)} for a in advisories
            ],
        }
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            # Written to a temporary file and renamed, so a crash never leaves half an answer.
            fd, temp = tempfile.mkstemp(dir=self.folder, suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(entry, handle, ensure_ascii=True)
                os.replace(temp, self._file(key))
            except BaseException:
                Path(temp).unlink(missing_ok=True)
                raise
            self._drop_oldest()
        except OSError:
            # The cache only helps when OSV is unreachable later; failing to write it must not
            # fail a scan whose lookup succeeded.
            return

    def _file(self, key: str) -> Path:
        # A name can hold characters that a file name cannot, and differ from another one only in
        # its case, which many file systems ignore.
        return self.folder / f"{hashlib.sha256(key.encode()).hexdigest()}.json"

    def _drop_oldest(self) -> None:
        with os.scandir(self.folder) as entries:
            files = list(entries)
        if len(files) <= _MAX_CACHED_ANSWERS:
            return
        ages = []
        for file in files:
            with suppress(OSError):  # another scan may be doing the same
                ages.append((file.stat().st_mtime, file.path))
        for _, path in sorted(ages)[: len(files) - _MAX_CACHED_ANSWERS + _DROPPED_AT_ONCE]:
            with suppress(OSError):
                os.unlink(path)


def _cached_advisory(item: Any) -> Advisory:
    """One stored advisory, validated as strictly as OSV's own answer; raises ValueError if not."""
    if not isinstance(item, dict) or set(item) != {"id", "summary", "cwe_ids"}:
        raise ValueError("a cached advisory has unexpected fields")
    advisory_id, summary, cwes = item["id"], item["summary"], item["cwe_ids"]
    if not isinstance(advisory_id, str) or not _ID_RE.match(advisory_id):
        raise ValueError("a cached advisory has no valid id")
    if not isinstance(summary, str):
        raise ValueError("a cached advisory has a summary that is not text")
    if not isinstance(cwes, list) or not all(isinstance(c, str) for c in cwes):
        raise ValueError("a cached advisory has malformed CWE ids")
    return Advisory(advisory_id, summary, tuple(cwes))


def advisory_findings(result: AdvisoryResult, spec: str) -> list[PluginFinding]:
    """Findings for a failed lookup, a malicious version, or known vulnerabilities."""
    if result.status == "failed":
        return [
            _finding(
                result.failure_signal or AdvisoryError.signal_id,
                Severity.INFO,
                [Evidence("url", OSV_QUERY_URL, result.detail)],
                "The known-malicious lookup in OSV did not finish, so the scan is incomplete.",
            )
        ]
    findings = []
    if result.malicious:
        ids = ", ".join(a.id for a in result.malicious[:_MAX_EVIDENCE])
        findings.append(
            _finding(
                "advisory.known_malicious",
                Severity.CRITICAL,
                _evidence(result.malicious),
                f"OSV lists {spec} as a malicious package ({ids}); it was not downloaded.",
            )
        )
    if result.suspected:
        ids = ", ".join(a.id for a in result.suspected[:_MAX_EVIDENCE])
        findings.append(
            _finding(
                "advisory.describes_malware",
                Severity.HIGH,
                _evidence(result.suspected),
                f"An advisory in OSV ({ids}) describes {spec} as a malicious release. It is not "
                "classified as malware there, so this rests on its wording: read it before you "
                "install the package.",
            )
        )
    if result.vulnerable:
        findings.append(
            _finding(
                "advisory.vulnerable",
                Severity.INFO,
                _evidence(result.vulnerable),
                f"OSV lists {len(result.vulnerable)} known vulnerabilities for {spec}. BoomStack "
                "looks for malicious packages, so these are reported for information only.",
            )
        )
    return findings


def _evidence(advisories: Sequence[Advisory]) -> list[Evidence]:
    return [Evidence("url", OSV_ADVISORY_URL + a.id, a.summary) for a in advisories[:_MAX_EVIDENCE]]


def _finding(
    signal: str, severity: Severity, evidence: list[Evidence], explanation: str
) -> PluginFinding:
    return PluginFinding(
        plugin_id=PLUGIN_ID,
        plugin_version=PLUGIN_VERSION,
        status="finding",
        signal_id=signal,
        severity=severity,
        confidence=1.0,
        evidence=tuple(evidence),
        explanation=explanation,
    )
