"""Find secrets and personal data in the text of an AI call.

Every pattern is a plain alternation or a bounded or possessive repetition, so matching time stays
proportional to the text. Numbers that follow a published checksum (cards, Aadhaar, IBAN) must
pass it. Patterns miss what has no fixed shape, such as a name in a sentence, and they do not see
through encodings; a clean result means that nothing known was found.

Each kind alone is enough to lift a call above the trusted level (tests/unit/test_ai_detect.py).
That matters beyond the score: a call is then either forwarded with none of these values in it or
redacted, so the redacted start of a chat stays the same as the chat grows. Services that sign
their reasoning refuse a chat whose earlier messages changed.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass

from ..models import Severity


@dataclass(frozen=True, slots=True)
class Kind:
    signal: str
    label: str  # name used in a placeholder, as in [EMAIL_1]
    severity: Severity
    confidence: float
    title: str  # for people: "email address"

    @property
    def is_secret(self) -> bool:
        return self.signal.startswith("secret.")


PRIVATE_KEY = Kind("secret.private_key", "PRIVATE_KEY", Severity.CRITICAL, 0.95, "private key")
API_KEY = Kind("secret.api_key", "API_KEY", Severity.HIGH, 0.95, "API key or token")
PASSWORD = Kind("secret.password", "PASSWORD", Severity.HIGH, 0.7, "password or secret")
CARD = Kind("personal.card", "CARD", Severity.HIGH, 0.9, "payment card number")
AADHAAR = Kind("personal.aadhaar", "AADHAAR", Severity.HIGH, 0.85, "Aadhaar number")
IBAN = Kind("personal.iban", "IBAN", Severity.HIGH, 0.9, "bank account (IBAN)")
SSN = Kind("personal.ssn", "SSN", Severity.HIGH, 0.8, "social security number")
PAN = Kind("personal.pan", "PAN", Severity.MEDIUM, 0.8, "Indian tax number (PAN)")
EMAIL = Kind("personal.email", "EMAIL", Severity.MEDIUM, 0.9, "email address")
PHONE = Kind("personal.phone", "PHONE", Severity.MEDIUM, 0.7, "phone number")
CONFIDENTIAL = Kind(
    "confidential.marker", "CONFIDENTIAL_TEXT", Severity.MEDIUM, 0.7, "text marked confidential"
)
KINDS: tuple[Kind, ...] = (
    PRIVATE_KEY,
    API_KEY,
    PASSWORD,
    CARD,
    AADHAAR,
    IBAN,
    SSN,
    PAN,
    EMAIL,
    PHONE,
    CONFIDENTIAL,
)
BY_LABEL = {kind.label: kind for kind in KINDS}

PLACEHOLDER_RE = re.compile(rf"\[({'|'.join(BY_LABEL)})_([1-9][0-9]{{0,6}})\]")


@dataclass(frozen=True, slots=True)
class Match:
    kind: Kind
    start: int
    end: int
    value: str
    # Recognised by the words around it, so the same value elsewhere in the call would be missed.
    by_context: bool = False


_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----")
_KEY_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----")

_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    # OpenAI, Anthropic, OpenRouter. A digit is required: "sk-" also starts CSS class names.
    r"sk-(?=[A-Za-z_-]{0,60}+[0-9])[A-Za-z0-9_-]{20,}+"
    r"|gh[oprsu]_[A-Za-z0-9]{36,}+|github_pat_[A-Za-z0-9_]{22,}+|glpat-[A-Za-z0-9_-]{20,}+"
    r"|(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])|AIza[A-Za-z0-9_-]{35}"
    r"|xox[abeoprs]-[A-Za-z0-9-]{10,}+|[rs]k_live_[A-Za-z0-9]{16,}+|whsec_[A-Za-z0-9+/=]{20,}+"
    r"|npm_[A-Za-z0-9]{36,}+|pypi-[A-Za-z0-9_-]{50,}+|hf_[A-Za-z0-9]{30,}+|gsk_[A-Za-z0-9]{40,}+"
    r"|xai-[A-Za-z0-9]{40,}+|SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{30,}+"
    r"|eyJ[A-Za-z0-9_-]{8,}+\.eyJ[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+"  # JSON Web Token
    r")"
)

_NAME_WORDS = (
    r"(?:pass(?:word|wd|phrase|code)|pwd|secret|credential|"
    r"(?:api|access|private|secret|signing|encryption)[_-]?key|token)s?"
)
_QUOTED_SECRET_RE = re.compile(
    _NAME_WORDS + r"""\\?["']?[ \t]{0,4}(?::=|=>|[:=])[ \t]{0,4}\\?(["'])([^"'\n\\]{4,500})""",
    re.IGNORECASE,
)
_BARE_SECRET_RE = re.compile(
    _NAME_WORDS + r"""["']?[ \t]{0,4}[:=][ \t]{0,4}([^\s"'`<>\[\]{}()$,;]{6,500}+)(?![(\[])""",
    re.IGNORECASE,
)
# A line of an .env file: any value counts, because nothing but configuration looks like this.
_ENV_SECRET_RE = re.compile(
    r"^[ \t]{0,8}(?:export[ \t]{1,4})?[A-Z0-9_]{0,60}"
    r"(?:PASSWORD|PASSWD|SECRET|TOKEN|KEY|CREDENTIALS?)(?:_[A-Z0-9]{1,20})?=([^\s\"'`<>\[\]{}()$]{6,500}+)(?![(\[])",
    re.MULTILINE,
)
_SPOKEN_SECRET_RE = re.compile(
    r"\b(?:password|passphrase|passcode|pin)[ \t]{1,4}(?:is|was)[ \t:]{1,4}[\"'`]?"
    r"([^\s\"'`]{4,200})",
    re.IGNORECASE,
)
_URL_SECRET_RE = re.compile(
    r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{0,100}:([^\s\"'<>]{1,200})@(?=[\w\[.-])",
    re.IGNORECASE,
)
# The name of a JSON field whose whole value is a secret.
_SECRET_FIELD_RE = re.compile(
    r"(?:.*[_-])?(?:pass(?:word|wd|phrase|code)|pwd|secret|credentials?|(?:api|access|private|"
    r"secret)[_-]?key|(?:(?:auth|access|refresh|bearer|authorization|id|session)[_-]?)?token)",
    re.IGNORECASE,
)
_NOT_A_SECRET_RE = re.compile(
    r"x+|\*+|\.+|-+|(?:your|my|the|some|example|sample|dummy|test)[_-].*|changeme|change_me|"
    r"password|passwd|secret|token|none|null|true|false|undefined|required|optional|redacted|"
    r"string|(?:process|os|import)\..*|env\..*|%.*%|"
    # Words in brackets stand for a value. Anything else in brackets can be one.
    r"\[[a-z][a-z _-]*\]|<[a-z][a-z _-]*>",
    re.IGNORECASE,
)

_EMAIL_RE = re.compile(
    # With the accented Latin letters, but not with letters of scripts that put no space before it.
    r"(?<![A-Za-z0-9\u00c0-\u024f._%+-])[A-Za-z0-9\u00c0-\u024f._%+-]{1,64}"
    r"@(?:[A-Za-z0-9\u00c0-\u024f-]{1,63}\.){1,8}[A-Za-z]{2,24}"
    r"(?![A-Za-z0-9])"
)
_EXTENSION = r"(?:[ ]?(?:x|ext\.?)[ ]?[0-9]{1,6})?"
_INTERNATIONAL_PHONE_RE = re.compile(
    r"(?<![\w+])\+[1-9][0-9 ().-]{6,22}[0-9]" + _EXTENSION + r"(?![0-9A-Za-z_])"
)
_US_PHONE_RE = re.compile(
    r"(?<![\w.+-])(?:1[-. ])?(?:\([2-9][0-9]{2}\)[ .-]?|[2-9][0-9]{2}[-.])[2-9][0-9]{2}[-.][0-9]{4}"
    + _EXTENSION
    + r"(?![\w-]|\.[0-9])"
)
_INDIAN_MOBILE_RE = re.compile(
    r"(?<![\w.+-])(?:0|91[ -]?)?[6-9][0-9]{4}[ -]?[0-9]{5}(?![\w-]|\.[0-9])"
)
_CARD_RE = re.compile(
    r"(?<![\w.-])(?:[2-6][0-9]{3}([ -]?)[0-9]{4}\1[0-9]{4}\1[0-9]{4}|"
    r"3[47][0-9]{2}([ -]?)[0-9]{6}\2[0-9]{5}|"
    r"3(?:0[0-5]|[689][0-9])[0-9]([ -]?)[0-9]{6}\3[0-9]{4})(?![0-9A-Za-z_])"  # Diners Club
)
_AADHAAR_RE = re.compile(
    r"(?<![\w.-])[2-9][0-9]{3}([ -]?)[0-9]{4}\1[0-9]{4}(?![0-9A-Za-z_]|[ -][0-9]{4}(?![0-9]))"
)
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z](?![A-Za-z0-9])")
_SSN_RE = re.compile(r"(?<![\w-])(?!000|666|9)[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}(?![\w-])")
# The British number in its own form: some letters are not used in it.
_NINO_RE = re.compile(
    r"(?<![A-Za-z0-9])[ABCEGHJ-PRSTW-Z][ABCEGHJ-NPRSTW-Z]"
    r"([ ]?)[0-9]{2}\1[0-9]{2}\1[0-9]{2}\1[A-D](?![A-Za-z0-9])"
)
_IBAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}")
_IBAN_LENGTHS = {
    "AE": 23, "AT": 20, "BE": 16, "CH": 21, "CY": 28, "CZ": 24, "DE": 22, "DK": 18, "EE": 20,
    "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GR": 27, "HR": 21, "HU": 28, "IE": 22, "IL": 23,
    "IT": 27, "LT": 20, "LU": 20, "LV": 21, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PT": 25,
    "QA": 29, "RO": 24, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "TR": 26, "UA": 29,
}  # fmt: skip
_CONFIDENTIAL_RE = re.compile(
    r"\b(?:strictly|highly|company|private and|private &|proprietary and|proprietary &)"
    r"[ \t]{1,4}confidential\b|\bconfidential[ \t]{1,4}(?:and|&)[ \t]{1,4}proprietary\b|"
    r"\binternal[ \t]{1,4}use[ \t]{1,4}only\b|\bdo[ \t]{1,4}not[ \t]{1,4}distribute\b|"
    r"\bnot[ \t]{1,4}for[ \t]{1,4}(?:public[ \t]{1,4})?(?:distribution|release)\b",
    re.IGNORECASE,
)


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, digit in enumerate(reversed(digits)):
        value = int(digit) * (2 if i % 2 else 1)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


_VERHOEFF_D = (
    "0123456789", "1234067895", "2340178956", "3401289567", "4012395678",
    "5987604321", "6598710432", "7659821043", "8765932104", "9876543210",
)  # fmt: skip
_VERHOEFF_P = (
    "0123456789", "1576283094", "5803796142", "8916043527",
    "9453126870", "4286573901", "2793806415", "7046913258",
)  # fmt: skip


def verhoeff_ok(digits: str) -> bool:
    check = 0
    for i, digit in enumerate(reversed(digits)):
        check = int(_VERHOEFF_D[check][int(_VERHOEFF_P[i % 8][int(digit)])])
    return check == 0


# Values that only the words before them give away, as in "**PIN:** 4802", "| PIN | 4802 |",
# "<Pin>4802" or "the pin for the door is 4802". Between the two is markup, and at most a short
# phrase of the same sentence.
_MARKUP = r"[ \t*_\"'`|:=>,]{1,60}+"
_GAP = (
    _MARKUP + r"(?:(?:of|at|on|to|like|such[ \t]as|(?:[^.:;\n|]{0,70}?[ \t])?(?:is|be|was)|"
    r"[^.,:;\n|]{1,30}:)" + _MARKUP + r")?"
)
_NAMED_PASSWORD_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:password|passphrase|passcode|passwd|pwd)s?" + _GAP +
    r"([^\s\"'`<>|()\[\]{}]{6,200}+)(?![(\[])",
    re.IGNORECASE,
)  # fmt: skip
_NAMED_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:api|access|secret|auth)[ _-]?(?:key|token)s?" + _GAP +
    r"([A-Za-z0-9_.+/=-]{16,500}+)(?![(\[])",
    re.IGNORECASE,
)  # fmt: skip
# "PIN code 411038" is an Indian postal code.
_NAMED_PIN_RE = re.compile(
    r"(?<![\w-])pin(?![ _-]?code[^0-9]{1,60}[1-8][0-9]{5}(?![0-9]))(?:[ _-]?(?:code|number|no\.?))?"
    + _GAP + r"([0-9]{4,8})(?![\w-]|[.,][0-9])",
    re.IGNORECASE,
)  # fmt: skip
_NAMED_SSN_RE = re.compile(
    r"\b(?:ssn|(?:social|national)[ \t](?:security|insurance)(?:[ \t](?:number|no\.?))?)" + _GAP +
    r"([0-9]{3}[- ]?[0-9]{2}[- ]?[0-9]{4}|[0-9]{3}([- ]?)[0-9]{3}\2[0-9]{3}"  # US, Canada
    r"|[A-Z]{2}[ ]?[0-9]{2}[ ]?[0-9]{2}[ ]?[0-9]{2}[ ]?[A-Z])(?![\w-])",  # United Kingdom
    re.IGNORECASE,
)  # fmt: skip
_NAMED_PHONE_RE = re.compile(
    r"\b(?:(?:tele)?phone|tel|mobile|cell|whatsapp|fax|call|contact)"
    r"(?:[ _-]?(?:number|no\.?|us|me))?"
    + _GAP + r"(\(?[0-9][0-9 ().-]{5,18}[0-9]" + _EXTENSION + r")(?![\w-])",
    re.IGNORECASE,
)  # fmt: skip
_REACHED_AT_RE = re.compile(
    r"\b(?:reach|contact|call|fax)(?:ed|ing)?\b[^.\n]{0,70}?[ \t](?:at|on|to)[ \t*]{1,10}"
    r"(\(?[0-9][0-9 ().-]{5,18}[0-9]" + _EXTENSION + r")(?![\w-])",
    re.IGNORECASE,
)
_DATE_RE = re.compile(
    r"(?:(?:19|20)[0-9]{2}([-./])[01]?[0-9]\1[0-3]?[0-9]"
    r"|[0-3]?[0-9]([-./])[0-3]?[0-9]\2(?:19|20)[0-9]{2})(?![0-9])"
)
_ALGORITHM_RE = re.compile(r"(?:sha|md|base|utf|aes|rsa|oauth|pbkdf|argon|bcrypt)[0-9a-z-]*", re.I)


def _digits(text: str) -> str:
    return "".join(c for c in text if "0" <= c <= "9")


def _is_real_secret(value: str) -> bool:
    return not _NOT_A_SECRET_RE.fullmatch(value) and not PLACEHOLDER_RE.search(value)


def is_secret_field(name: str, value: str) -> bool:
    """True for a JSON field such as "password" whose value is the secret itself."""
    return (
        4 <= len(value) <= 5000
        and not any(c.isspace() for c in value)
        and _SECRET_FIELD_RE.fullmatch(name[-100:]) is not None
        and _is_real_secret(value)
    )


def _private_keys(text: str) -> Iterator[Match]:
    position = 0
    while begin := _PRIVATE_KEY_RE.search(text, position):
        end = _KEY_END_RE.search(text, begin.end())
        # Without an end, everything after the header can be key material.
        position = end.end() if end else len(text)
        yield Match(PRIVATE_KEY, begin.start(), position, text[begin.start() : position])


def _looks_chosen(value: str) -> bool:
    """True if a word of a sentence is more likely a password than a word."""
    if _ALGORITHM_RE.fullmatch(value) or not re.search(r"[A-Za-z]", value):
        return False
    if re.match(r"https?:", value, re.IGNORECASE):  # "Reset your password https://..."
        return False
    if re.search(r"[A-Za-z0-9][@#$%^&*!][A-Za-z0-9]", value):
        return True
    if not re.search(r"[0-9]", value):
        return False
    # "8-characters" and "256-bit" have digits and letters too.
    return value.isalnum() or re.search(r"[@#$%^&*!]", value) is not None


def _named(text: str) -> Iterator[Match]:
    """Values recognised by the name before them. The patterns allow for markup in between."""

    def match(kind: Kind, found: re.Match[str], value: str) -> Match:
        return Match(kind, found.start(1), found.start(1) + len(value), value, by_context=True)

    for found in _NAMED_PASSWORD_RE.finditer(text):
        value = found[1].rstrip(".,;:?*_")
        if len(value) >= 6 and _is_real_secret(value) and _looks_chosen(value):
            yield match(PASSWORD, found, value)
    for found in _NAMED_KEY_RE.finditer(text):
        value = found[1].rstrip(".")
        if (
            len(value) >= 16
            and len(_digits(value)) >= 2
            and re.search(r"[A-Za-z]", value)
            and _is_real_secret(value)
        ):
            yield match(PASSWORD, found, value)
    for found in _NAMED_PIN_RE.finditer(text):
        yield match(PASSWORD, found, found[1])
    for found in _NAMED_SSN_RE.finditer(text):
        yield match(SSN, found, found[1])
    for pattern in (_NAMED_PHONE_RE, _REACHED_AT_RE):
        for found in pattern.finditer(text):
            if 7 <= len(
                _digits(re.split("[xe]", found[1].lower())[0])
            ) <= 15 and not _DATE_RE.match(found[1]):
                yield match(PHONE, found, found[1])


def _passwords(text: str) -> Iterator[Match]:
    def match(found: re.Match[str], group: int, value: str) -> Match:
        start = found.start(group)
        return Match(PASSWORD, start, start + len(value), value, by_context=True)

    for found in _QUOTED_SECRET_RE.finditer(text):
        if _is_real_secret(found[2]) and not found[2].isspace():
            yield match(found, 2, found[2])
    for found in _BARE_SECRET_RE.finditer(text):
        value = found[1].rstrip(".:!?")
        # In source code the right-hand side is usually a name; a secret has digits as well.
        if (
            len(value) >= 6
            and re.search(r"[0-9]", value)
            and re.search(r"[A-Za-z]", value)
            and _is_real_secret(value)
        ):
            yield match(found, 1, value)
    for found in _ENV_SECRET_RE.finditer(text):
        if _is_real_secret(found[1]):
            yield match(found, 1, found[1])
    for found in _SPOKEN_SECRET_RE.finditer(text):
        value = found[1].rstrip(".,;:!?)")
        if len(value) >= 4 and re.search(r"[0-9@#$%^&*!_+=]", value) and _is_real_secret(value):
            yield match(found, 1, value)
    for found in _URL_SECRET_RE.finditer(text):
        if not re.match(r"[0-9]{1,5}/", found[1]) and _is_real_secret(found[1]):
            yield match(found, 1, found[1])


def _numbers(text: str) -> Iterator[Match]:
    for found in _CARD_RE.finditer(text):
        if luhn_ok(_digits(found[0])):
            yield Match(CARD, found.start(), found.end(), found[0])
    for found in _AADHAAR_RE.finditer(text):
        if verhoeff_ok(_digits(found[0])):
            yield Match(AADHAAR, found.start(), found.end(), found[0])
    for found in _INTERNATIONAL_PHONE_RE.finditer(text):
        if 8 <= len(_digits(re.split("[xe]", found[0])[0])) <= 15:
            yield Match(PHONE, found.start(), found.end(), found[0])
    for kind, pattern in (
        (PHONE, _US_PHONE_RE),
        (PHONE, _INDIAN_MOBILE_RE),
        (SSN, _SSN_RE),
        (SSN, _NINO_RE),
        (PAN, _PAN_RE),
    ):
        for found in pattern.finditer(text):
            yield Match(kind, found.start(), found.end(), found[0])
    for found in _IBAN_RE.finditer(text):
        length = _IBAN_LENGTHS.get(found[0][:2])
        if length is None:
            continue
        end, seen = found.start(), 0
        while end < found.end() and seen < length:
            seen += text[end] != " "
            end += 1
        value = text[found.start() : end]
        compact = value.replace(" ", "")
        rearranged = "".join(str(int(c, 36)) for c in compact[4:] + compact[:4])
        if seen == length and int(rearranged) % 97 == 1:
            yield Match(IBAN, found.start(), end, value)


def _confidential(text: str) -> Iterator[Match]:
    """The whole text around a marker: a heading says nothing about where the content ends.

    A marker inside a fenced code block covers that block only.
    """
    marks = [found.start() for found in _CONFIDENTIAL_RE.finditer(text)]
    if not marks:
        return
    fences = [found.end() for found in re.finditer(r"^[ \t]{0,3}```[^\n]*\n?", text, re.MULTILINE)]
    ends = [found.start() for found in re.finditer(r"^[ \t]{0,3}```", text, re.MULTILINE)]
    blocks = [(fences[i], ends[i + 1]) for i in range(0, len(fences) - 1, 2)]
    covered = set()
    for mark in marks:
        block = next(((a, b) for a, b in blocks if a <= mark < b), None)
        if block is None:
            covered = {(0, len(text))}
            break
        covered.add(block)
    for start, end in sorted(covered):
        yield Match(CONFIDENTIAL, start, end, text[start:end])


def find_sensitive(text: str) -> list[Match]:
    """Every match in ``text``, in order of position. Matches can overlap."""
    found = [*_private_keys(text), *_passwords(text), *_numbers(text), *_confidential(text)]
    found += [Match(API_KEY, m.start(), m.end(), m[0]) for m in _API_KEY_RE.finditer(text)]
    if "@" in text:
        found += [
            Match(EMAIL, m.start(), m.end(), m[0])
            for m in _EMAIL_RE.finditer(text)
            if not m[0].startswith("git@")  # the address of a repository, not of a person
        ]
    found += _named(text)
    # Two patterns can find the same value. The one that found it by its name is kept.
    different = {(m.kind, m.start, m.end): m for m in found}
    return sorted(different.values(), key=lambda m: (m.start, -m.end))


def without_overlaps(matches: list[Match]) -> list[Match]:
    """The longest matches that do not overlap, in order of position."""
    kept: list[Match] = []  # in order of position, so only the neighbours can overlap
    for match in sorted(matches, key=lambda m: (m.start - m.end, m.start)):
        i = bisect_left(kept, match.start, key=lambda m: m.start)
        if (i == 0 or kept[i - 1].end <= match.start) and (
            i == len(kept) or match.end <= kept[i].start
        ):
            kept.insert(i, match)
    return kept
