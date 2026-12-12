"""Tolerant JWT/JWS/JWE parsing. No verification beyond structure checks."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from urllib.parse import unquote

__all__ = [
    "JWT_RE",
    "TokenRecord",
    "decode_segment",
    "extract_candidates",
    "find_jwt_candidates",
    "parse_token",
    "redact_tokens_in_text",
    "strip_bearer",
]

# Three segments (JWS) or five (JWE), base64url alphabet (padding tolerated),
# signature may be empty. The 5-segment alternative comes first and allows
# empty segments: a 'dir' JWE has an empty encrypted-key segment, and silently
# matching only its last three segments would invent a different token. The
# lookarounds stop a valid-looking prefix of a 4- or 6-segment string from
# being extracted as if it were a whole token.
_SEGMENT = r"[A-Za-z0-9_-]{4,}={0,2}"
_MAYBE_SEGMENT = r"(?:[A-Za-z0-9_-]+={0,2})?"
JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])"
    rf"(?:{_SEGMENT}(?:\.{_MAYBE_SEGMENT}){{4}}|{_SEGMENT}\.{_SEGMENT}\.{_MAYBE_SEGMENT})"
    r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
)
# Second pass for shapes the fast pattern misses: a header or payload segment
# under 4 chars ({} encodes to 'e30') and the empty payload segment of an
# RFC 7797 detached token. Matches here are accepted only after the header
# and payload segments actually decode to JSON, so version strings and
# filenames in prose do not become tokens.
_BROAD_JWS_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])"
    r"[A-Za-z0-9_-]+={0,2}\.[A-Za-z0-9_-]*={0,2}\.(?:[A-Za-z0-9_-]*={0,2})"
    r"(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])"
)
_TOKEN_LINE_RE = re.compile(
    r"^(?=\S{8,}$)[A-Za-z0-9_-]+={0,2}(?:\.[A-Za-z0-9_-]*={0,2})*$"
)
# Far above any real token (x5c chains included); caps parser work on abuse input.
_MAX_TOKEN_CHARS = 1_000_000


@dataclass
class TokenRecord:
    index: int
    source: str
    token: str
    kind: str  # "JWS", "JWE", or "malformed"
    header: dict | None = None
    claims: object = None
    header_dupes: list[str] = field(default_factory=list)
    claims_dupes: list[str] = field(default_factory=list)
    parse_errors: list[str] = field(default_factory=list)
    signature: bytes = b""
    signing_input: str = ""
    parts: list[str] = field(default_factory=list)
    detached_payload: bool = False
    # True when a payload segment decoded to a JSON value. A decoded JSON
    # null leaves claims as None, so this separates it from a detached
    # payload, where claims is also None but nothing was decoded.
    claims_decoded: bool = False

    @property
    def fingerprint(self) -> str:
        # surrogatepass: a lone-surrogate argument (non-UTF-8 argv bytes on
        # POSIX) must fingerprint, not raise UnicodeEncodeError.
        return hashlib.sha256(
            self.token.encode("utf-8", "surrogatepass")
        ).hexdigest()[:16]

    @property
    def alg(self) -> object:
        if isinstance(self.header, dict):
            return self.header.get("alg")
        return None


def strip_bearer(value: str) -> str:
    text = value.strip()
    if text.lower().startswith("bearer "):
        return text[7:].strip()
    return text


def decode_segment(segment: str) -> bytes:
    # JOSE compact serialization is base64url: '+' and '/' are not in the
    # alphabet, however lenient a decoder could be. Missing padding is the
    # normal case; correctly (or over-) padded input is tolerated by
    # stripping trailing '=' and re-padding from the core length.
    core = segment.strip().rstrip("=")
    if re.fullmatch(r"[A-Za-z0-9_-]*", core) is None or len(core) % 4 == 1:
        raise ValueError("invalid base64url segment: bad alphabet or length")
    padded = core + "=" * (-len(core) % 4)
    translated = padded.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(translated, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid base64url segment: {exc}") from exc


def _parse_json_text(
    text: str, label: str, errors: list[str]
) -> tuple[object, list[str]]:
    duplicates: list[str] = []

    def hook(pairs: list[tuple[str, object]]) -> dict:
        seen: set[str] = set()
        for key, _value in pairs:
            if key in seen and key not in duplicates:
                duplicates.append(key)
            seen.add(key)
        return dict(pairs)

    def reject_constant(name: str) -> object:
        # Python's json accepts NaN/Infinity by default; JSON does not.
        raise ValueError(f"non-standard JSON constant {name}")

    try:
        parsed = json.loads(
            text, object_pairs_hook=hook, parse_constant=reject_constant
        )
        return parsed, duplicates
    except json.JSONDecodeError as exc:
        errors.append(f"{label} segment is not valid JSON: {exc}")
        return None, []
    except RecursionError:
        errors.append(f"{label} segment JSON is nested too deeply")
        return None, []
    except ValueError as exc:
        # Includes parse_constant above and absurd integers (over 4300
        # digits Python refuses to convert). Both are one malformed token,
        # not a traceback.
        errors.append(f"{label} segment is not valid JSON: {exc}")
        return None, []


def _decode_json_segment(
    segment: str, label: str, errors: list[str]
) -> tuple[object, list[str]]:
    try:
        raw = decode_segment(segment)
    except ValueError as exc:
        errors.append(f"{label} segment: {exc}")
        return None, []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{label} segment is not valid UTF-8: {exc}")
        return None, []
    return _parse_json_text(text, label, errors)


def _is_plausible_jws(candidate: str) -> bool:
    """Validation gate for the broad second-pass pattern (see _BROAD_JWS_RE)."""
    parts = candidate.split(".")
    if len(parts) != 3:
        return False
    errors: list[str] = []
    header, _dupes = _decode_json_segment(parts[0], "header", errors)
    if errors or not isinstance(header, dict):
        return False
    if parts[1] == "":
        # Detached payload (or an empty-payload token worth reporting):
        # only a JOSE-looking header counts, bare 'word..word' prose does not.
        return (
            header.get("b64") is False or "alg" in header or "enc" in header
        )
    errors = []
    _claims, _dupes = _decode_json_segment(parts[1], "claims", errors)
    if errors:
        return False
    if parts[2]:
        try:
            decode_segment(parts[2])
        except ValueError:
            return False
    return True


def _jwt_match_spans(text: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    seen: set[tuple[int, int]] = set()
    for match in JWT_RE.finditer(text):
        span = (match.start(), match.end())
        if span not in seen:
            seen.add(span)
            spans.append((match.start(), match.end(), match.group(0)))
    for match in _BROAD_JWS_RE.finditer(text):
        span = (match.start(), match.end())
        if span in seen:
            continue
        if _is_plausible_jws(match.group(0)):
            seen.add(span)
            spans.append((match.start(), match.end(), match.group(0)))
    spans.sort(key=lambda item: (item[0], item[1]))
    return spans


def find_jwt_candidates(text: str) -> list[str]:
    """All token-shaped strings in text, in order, duplicates kept."""
    return [value for _start, _end, value in _jwt_match_spans(text)]


def redact_tokens_in_text(text: str) -> str:
    pieces: list[str] = []
    cursor = 0
    for start, end, _value in _jwt_match_spans(text):
        if start < cursor:
            continue
        pieces.append(text[cursor:start])
        pieces.append("<token>")
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def parse_token(token: str, source: str, index: int) -> TokenRecord:
    record = TokenRecord(index=index, source=source, token=token.strip(), kind="malformed")
    if len(record.token) > _MAX_TOKEN_CHARS:
        record.parse_errors.append(
            f"token is {len(record.token)} chars, over the "
            f"{_MAX_TOKEN_CHARS} char parser limit"
        )
        record.parts = record.token.split(".")
        return record
    parts = record.token.split(".")
    record.parts = parts
    if len(parts) not in (3, 5):
        record.parse_errors.append(
            f"expected 3 segments (JWS) or 5 (JWE), got {len(parts)}"
        )
        return record
    record.kind = "JWS" if len(parts) == 3 else "JWE"
    record.signing_input = ".".join(parts[:2])

    header_errors_before = len(record.parse_errors)
    header, header_dupes = _decode_json_segment(parts[0], "header", record.parse_errors)
    record.header_dupes = header_dupes
    if len(record.parse_errors) == header_errors_before:
        # Decoding succeeded. A JSON null also lands here with header None,
        # and like every other non-object it is a malformed header.
        if isinstance(header, dict):
            record.header = header
        else:
            record.parse_errors.append("header is not a JSON object")

    if record.kind == "JWS":
        try:
            record.signature = decode_segment(parts[2]) if parts[2] else b""
        except ValueError as exc:
            record.parse_errors.append(f"signature segment: {exc}")
        # RFC 7797: with "b64": false the payload segment is not
        # base64url. Empty means detached (payload supplied outside the
        # token, claims unknowable offline); non-empty is the raw payload
        # text itself. A payload containing '.' cannot be represented in
        # compact form and never reaches this branch (segment count).
        unencoded = (
            isinstance(record.header, dict) and record.header.get("b64") is False
        )
        if unencoded and parts[1] == "":
            record.detached_payload = True
            record.claims = None
        elif unencoded:
            claims_errors_before = len(record.parse_errors)
            claims, claims_dupes = _parse_json_text(
                parts[1], "claims", record.parse_errors
            )
            record.claims_dupes = claims_dupes
            record.claims = claims
            record.claims_decoded = len(record.parse_errors) == claims_errors_before
        else:
            claims_errors_before = len(record.parse_errors)
            claims, claims_dupes = _decode_json_segment(
                parts[1], "claims", record.parse_errors
            )
            record.claims_dupes = claims_dupes
            record.claims = claims
            record.claims_decoded = len(record.parse_errors) == claims_errors_before
    else:
        # JWE: the other four segments are opaque bytes; they must still be
        # base64url. The encrypted-key segment may be empty (direct mode).
        for position, label in (
            (1, "encrypted key"), (2, "initialization vector"),
            (3, "ciphertext"), (4, "authentication tag"),
        ):
            if parts[position]:
                try:
                    decode_segment(parts[position])
                except ValueError as exc:
                    record.parse_errors.append(f"{label} segment: {exc}")
    if record.parse_errors:
        # One root cause, counted once: a token that failed to parse is
        # malformed, not a valid JWS/JWE that also happens to be broken.
        record.kind = "malformed"
    return record


def extract_candidates(text: str, source_prefix: str) -> list[tuple[str, str]]:
    """Pull token candidates out of free text, one source label per hit.

    A line that is only a token (or token-shaped garbage) is taken verbatim so
    malformed tokens still get reported. Other lines are scanned for embedded
    JWT-shaped strings, which is how tokens show up in logs and HAR values.
    """
    found: list[tuple[str, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = strip_bearer(line)
        source = f"{source_prefix}:{lineno}"
        if not stripped:
            continue
        if _TOKEN_LINE_RE.match(stripped):
            found.append((stripped, source))
            continue
        values = find_jwt_candidates(stripped)
        decoded = unquote(stripped)
        if decoded != stripped:
            # Percent-encoded tokens (common in URLs and redirect logs):
            # %2E is a dot, %2D a hyphen, %5F an underscore. Decoding the
            # whole line also re-finds every plain token in it, so only
            # occurrences beyond the plain count are genuinely new tokens;
            # otherwise one '%20' elsewhere on the line doubles the token.
            remaining = Counter(values)
            for value in find_jwt_candidates(decoded):
                if remaining[value] > 0:
                    remaining[value] -= 1
                else:
                    values.append(value)
        for value in values:
            found.append((value, source))
    return found
