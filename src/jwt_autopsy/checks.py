"""Weakness rules for parsed tokens. Analysis only: nothing is forged or sent."""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import hmac
import math
import re
import zlib
from dataclasses import dataclass
from urllib.parse import unquote

from jwt_autopsy.parser import TokenRecord, decode_segment

__all__ = [
    "Finding",
    "SEVERITY_ORDER",
    "analyze_token",
    "apply_collection_checks",
    "check_weak_secret",
    "to_epoch",
]

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SYMMETRIC_ALGS = {"HS256", "HS384", "HS512"}
ASYMMETRIC_ALGS = {
    "RS256", "RS384", "RS512",
    "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512", "ES256K",
    "EdDSA",
}
_HASHES = {"256": hashlib.sha256, "384": hashlib.sha384, "512": hashlib.sha512}
_SQL_WORD_RE = re.compile(
    r"\b(select|union|insert|update|delete|drop|where|from)\b", re.IGNORECASE
)
# '1 OR 1=1' and friends carry none of the keywords or quote characters
# above. Require a left-hand value and an '=' so plain kid segments such
# as 'key-or-v2' or 'android-1' do not trip this.
_SQL_TAUTOLOGY_RE = re.compile(
    r"\b(?:or|and)\b\s*\(?\s*['\"]?\w+['\"]?\s*=\s*['\"]?\w+", re.IGNORECASE
)
# A '..' only means traversal as a whole path segment; 'key..v2' is a
# version-looking identifier, not a parent-directory reference.
_KID_DOTDOT_RE = re.compile(r"(^|[/\\])\.\.(?=$|[/\\])")
# The trailing [A-Z]+ keeps an all-capitals segment (DB_PASSWORD, X-API-SECRET);
# without it such segments produced no token and sensitive names were missed.
_CAMEL_RE = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z][a-z]+|[a-z]+|[0-9]+|[A-Z]+")

_SENSITIVE_FULL_HIGH = {
    "password", "passwd", "pwd", "secret", "secretkey",
    "privatekey", "apikey", "cvv",
}
_SENSITIVE_SEGMENT_HIGH = {"password", "passwd", "pwd", "secret", "apikey", "cvv"}
_SENSITIVE_FULL_MEDIUM = {"creditcard", "ssn"}
_SENSITIVE_SEGMENT_MEDIUM = {"creditcard", "ssn"}

# Claims that decide what a caller may do. Not secrets, but the first values
# worth tampering with when testing whether signature verification is real.
_PRIVILEGE_SEGMENTS = {
    "role", "roles", "admin", "scope", "scp", "groups", "permissions", "tenant",
    "privilege", "privileges", "superuser",
}
_PRIVILEGE_FULL = {"isadmin", "superuser"}

# Fixed signature sizes: HS digest length, ES raw R||S (two coordinates),
# EdDSA signature length. RSA sizes depend on the modulus, handled separately.
_HS_LENGTHS = {"HS256": 32, "HS384": 48, "HS512": 64}
_ES_LENGTHS = {"ES256": 64, "ES384": 96, "ES512": 132, "ES256K": 64}
_EDDSA_LENGTHS = (64, 114)  # Ed25519, Ed448
_RSA_MIN_BYTES = 256  # 2048-bit modulus

_JWE_ENCS = {
    "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512",
    "A128GCM", "A192GCM", "A256GCM",
}
# RFC 7518 fixes the IV and authentication-tag octet lengths per enc:
# 96-bit IVs for GCM, 128-bit IVs and half-hash tags for CBC-HMAC-SHA2.
_JWE_IV_LENGTHS = {
    "A128CBC-HS256": 16, "A192CBC-HS384": 16, "A256CBC-HS512": 16,
    "A128GCM": 12, "A192GCM": 12, "A256GCM": 12,
}
_JWE_TAG_LENGTHS = {
    "A128CBC-HS256": 16, "A192CBC-HS384": 24, "A256CBC-HS512": 32,
    "A128GCM": 16, "A192GCM": 16, "A256GCM": 16,
}
# Header names a crit entry may not claim to extend (RFC 7515 section 4.3).
_CRIT_STANDARD = {
    "alg", "enc", "zip", "jku", "jwk", "kid", "x5u", "x5c", "x5t",
    "x5t#S256", "typ", "cty", "crit",
}


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    detail: str
    remediation: str
    matched_secret: str | None = None


def to_epoch(value: object) -> float | None:
    # RFC 7519 NumericDate is a JSON number. A numeric string is a common
    # issuer bug; flag it (INVALID_TIME_CLAIM) instead of silently accepting.
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            number = float(value)
        except OverflowError:
            # A 400-digit integer is a JSON number, but not a date.
            return None
        return number if math.isfinite(number) else None
    return None


def _short(value: object, limit: int = 120) -> str:
    text = value if isinstance(value, str) else repr(value)
    # Control characters (a kid with a newline, say) go into plain-text
    # findings; replace them so a token cannot forge report lines.
    text = "".join(
        ch if " " <= ch != "\x7f" else "?" for ch in text
    )
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _is_privilege_claim(name: str) -> bool:
    full = re.sub(r"[^a-z0-9]", "", name.lower())
    if full in _PRIVILEGE_FULL:
        return True
    return any(segment in _PRIVILEGE_SEGMENTS for segment in _key_segments(name))


def _canonical_alg(alg_upper: str) -> str | None:
    # Some issuers/verifiers trim surrounding whitespace. Recognising
    # ' HS256 ' / ' none ' here keeps those tokens in the right rule
    # instead of downgrading them to an unknown-alg note.
    wanted = alg_upper.strip().upper()
    for candidate in SYMMETRIC_ALGS | ASYMMETRIC_ALGS:
        if candidate.upper() == wanted:
            return candidate
    return None


def _key_segments(name: str) -> list[str]:
    parts = re.split(r"[^A-Za-z0-9]+", name)
    segments: list[str] = []
    for part in parts:
        if part:
            segments.extend(s.lower() for s in _CAMEL_RE.findall(part))
    return segments


def _sensitive_level(name: str) -> int | None:
    """0 = high, 1 = medium, None = not sensitive. Matches whole segments only,
    so 'passport' never trips the 'password' rule."""
    full = re.sub(r"[^a-z0-9]", "", name.lower())
    if full in _SENSITIVE_FULL_HIGH:
        return 0
    segments = _key_segments(name)
    if any(segment in _SENSITIVE_SEGMENT_HIGH for segment in segments):
        return 0
    # Adjacent segment pairs/triples joined: 'credit_card_number' and
    # 'privateKeyPem' are sensitive even though no single segment or the
    # whole stripped name is in a set above.
    joined = [
        "".join(segments[start : start + size])
        for size in (2, 3)
        for start in range(len(segments) - size + 1)
    ]
    if any(item in _SENSITIVE_FULL_HIGH for item in joined):
        return 0
    if full in _SENSITIVE_FULL_MEDIUM:
        return 1
    if any(segment in _SENSITIVE_SEGMENT_MEDIUM for segment in segments):
        return 1
    if any(item in _SENSITIVE_FULL_MEDIUM for item in joined):
        return 1
    return None


def _walk_claims(node: object, path: str = ""):
    # Iterative preorder walk: deeply nested payloads must not blow the stack.
    stack: list[tuple[object, str, object, bool]] = [(node, path, None, False)]
    while stack:
        current, current_path, key, is_entry = stack.pop()
        if is_entry:
            yield current_path, key, current
        if isinstance(current, dict):
            for child_key, child_value in reversed(list(current.items())):
                child = f"{current_path}.{child_key}" if current_path else str(child_key)
                stack.append((child_value, child, child_key, True))
        elif isinstance(current, list):
            for position in range(len(current) - 1, -1, -1):
                stack.append(
                    (current[position], f"{current_path}[{position}]", None, False)
                )


def _walk_string_values(node: object, path: str = ""):
    stack: list[tuple[object, str]] = [(node, path)]
    while stack:
        current, current_path = stack.pop()
        if isinstance(current, str):
            yield current_path, current
        elif isinstance(current, dict):
            for child_key, child_value in reversed(list(current.items())):
                child = (
                    f"{current_path}.{child_key}" if current_path else str(child_key)
                )
                stack.append((child_value, child))
        elif isinstance(current, list):
            for position in range(len(current) - 1, -1, -1):
                stack.append((current[position], f"{current_path}[{position}]"))


_PHP_SERIALIZED_RE = re.compile(
    r'^(?:a:\d+:\{|O:\d+:"[^"]+":\d+:\{|s:\d+:"|i:\d+;|b:[01];|d:[^;]+;|N;)'
)
_NESTED_B64_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_NESTED_MAX_CHARS = 200_000
_NESTED_MAX_BYTES = 1_000_000


def _try_b64_decode(value: str) -> bytes | None:
    core = value.rstrip("=")
    if len(core) % 4 == 1:
        return None
    padded = core + "=" * (-len(core) % 4)
    translated = padded.replace("-", "+").replace("_", "/")
    try:
        return base64.b64decode(translated, validate=True)
    except (binascii.Error, ValueError):
        return None


def _nested_kind(raw: bytes) -> str | None:
    """Recognizable serialized or compressed payloads hidden in a claim."""
    if raw.startswith(b"\xac\xed\x00\x05"):
        return "Java serialization"
    if len(raw) >= 2 and raw[0] == 0x80 and 2 <= raw[1] <= 9:
        return "Python pickle"
    if raw.startswith(b"\x1f\x8b"):
        try:
            gzip.decompress(raw[:_NESTED_MAX_BYTES])
        except (OSError, EOFError, zlib.error):
            return None
        return "gzip-compressed data"
    if len(raw) >= 2 and raw[0] == 0x78 and (raw[0] * 256 + raw[1]) % 31 == 0:
        try:
            zlib.decompress(raw)
        except zlib.error:
            return None
        return "zlib-compressed data"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _PHP_SERIALIZED_RE.match(text):
        return "PHP serialized string"
    return None


def _nested_encoded(value: object) -> tuple[str, int] | None:
    """(kind, decoded length) for a long string hiding an encoded payload."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if len(text) < 16 or len(text) > _NESTED_MAX_CHARS:
        return None
    if _NESTED_B64_RE.match(text) is None:
        return None
    raw = _try_b64_decode(text)
    if raw is None or len(raw) < 4 or len(raw) > _NESTED_MAX_BYTES:
        return None
    kind = _nested_kind(raw)
    if kind is None:
        return None
    # A gzip/zlib blob may wrap a serialized object; name the inner kind.
    if kind.startswith(("gzip", "zlib")):
        try:
            inner = (
                gzip.decompress(raw)
                if kind.startswith("gzip")
                else zlib.decompress(raw)
            )
        except (OSError, EOFError, zlib.error):
            inner = b""
        inner_kind = _nested_kind(inner) if inner else None
        if inner_kind and not inner_kind.startswith(("gzip", "zlib")):
            kind = f"{kind} wrapping {inner_kind}"
    return kind, len(raw)


def check_weak_secret(record: TokenRecord, candidates: list[bytes]) -> bytes | None:
    """Return the wordlist entry that verifies this token's HMAC, if any.

    Runs only for HS* JWS tokens and only against the caller-supplied list.
    """
    alg = record.alg
    if record.kind != "JWS" or not isinstance(alg, str):
        return None
    if record.detached_payload:
        # The real signing input includes the external payload, which an
        # offline check does not have; signing_input here would be wrong.
        return None
    upper = alg.strip().upper()
    if upper not in SYMMETRIC_ALGS or not record.signature:
        return None
    digestmod = _HASHES[upper[2:]]
    # UTF-8, not ASCII: an unencoded (b64=false) payload may carry unicode.
    # surrogatepass keeps lone-surrogate argv bytes from raising.
    message = record.signing_input.encode("utf-8", "surrogatepass")
    for candidate in candidates:
        expected = hmac.new(candidate, message, digestmod).digest()
        if hmac.compare_digest(expected, record.signature):
            return candidate
    return None


def analyze_token(
    record: TokenRecord,
    *,
    now: float,
    max_lifetime_seconds: int = 24 * 3600,
    wordlist: list[bytes] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []

    def add(code, severity, title, detail, remediation, matched_secret=None):
        findings.append(
            Finding(code, severity, title, detail, remediation, matched_secret)
        )

    if record.parse_errors or record.kind == "malformed":
        # One root finding. Downstream rules would only cascade guesses
        # (for example ALG_MISSING on a header that never decoded).
        detail = "; ".join(record.parse_errors) or "token is not a well-formed JWS or JWE"
        add(
            "MALFORMED_TOKEN", "medium", "Token does not parse cleanly",
            detail,
            "Fix the encoder. A token that strict parsers reject but lenient "
            "ones accept is a classic parser-differential risk; confirm the "
            "issuer and verifier agree on what this token is.",
        )
        return findings

    header = record.header if isinstance(record.header, dict) else {}
    claims = record.claims if isinstance(record.claims, dict) else None

    _check_alg(record, header, add)
    _check_signature_length(record, header, add)
    _check_header_key_sources(header, add)
    _check_kid(header, add)
    _check_header_param_types(header, add)
    if isinstance(record.claims, dict):
        _check_claims(record, claims, now, max_lifetime_seconds, add)
    elif record.kind == "JWS" and (
        record.claims is not None or getattr(record, "claims_decoded", False)
    ):
        payload_type = (
            "null" if record.claims is None else type(record.claims).__name__
        )
        add(
            "CLAIMS_NOT_OBJECT", "medium", "Claims payload is not a JSON object",
            f"Payload decoded to {payload_type}, not an object. "
            "JWT claims sets must be JSON objects.",
            "Issue tokens with a JSON object payload and reject non-object "
            "payloads at verification time.",
        )

    dupes = record.header_dupes + record.claims_dupes
    if dupes:
        add(
            "DUPLICATE_KEYS", "medium", "Duplicate JSON keys in token",
            f"Duplicate keys present: {', '.join(_short(d, 80) for d in dupes)}. JSON parsers "
            "disagree on first-wins vs last-wins, so issuer and verifier may "
            "see different claims (a known smuggling primitive).",
            "Emit each claim once. Verifiers should reject tokens whose "
            "header or payload JSON contains duplicate keys.",
        )

    if record.detached_payload:
        add(
            "DETACHED_PAYLOAD", "info", "Detached payload (RFC 7797)",
            "This JWS uses the RFC 7797 detached payload form (b64=false): "
            "the payload segment is empty and the claims are supplied "
            "outside the token, so they cannot be reviewed offline. "
            "Header and signature-length checks still apply.",
            "Review the payload from its external source. Confirm the "
            "verifier reconstructs the signing input with that same "
            "external payload and rejects b64=false tokens whose crit "
            "header does not list b64.",
        )

    if record.kind == "JWE":
        _check_jwe_segments(record, header, add)
        add(
            "JWE_ENCRYPTED_CLAIMS", "info", "JWE: claims are encrypted",
            "This is a 5-part JWE. Only the header is visible offline; the "
            "claims cannot be reviewed without the decryption key.",
            "Review JWE headers the same way as JWS headers. Decrypt a copy "
            "with the correct key in your own tooling if claim review is needed.",
        )

    if wordlist:
        matched = check_weak_secret(record, wordlist)
        if matched is not None:
            add(
                "WEAK_HMAC_SECRET", "critical", "HMAC secret found in supplied wordlist",
                f"The signing secret verifies against an entry in the supplied "
                f"wordlist ({len(wordlist)} candidates tried, offline only). "
                "Anyone can forge tokens with this secret.",
                "Rotate the secret to a random value of at least 32 bytes and "
                "treat every token signed with the old secret as forgeable. "
                "Anyone with a token and a dictionary can do the same check.",
                matched_secret=matched.decode("utf-8", errors="replace"),
            )
    return findings


_JWE_ALGS = {
    "RSA-OAEP", "RSA-OAEP-256", "RSA1_5",
    "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
    "dir", "A128KW", "A192KW", "A256KW",
    "A128GCMKW", "A192GCMKW", "A256GCMKW",
    "PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW",
}


def _check_alg(record, header, add) -> None:
    alg = header.get("alg")
    if not isinstance(alg, str) or not alg.strip():
        add(
            "ALG_MISSING", "high", "No usable alg header",
            "Header has no string 'alg' value. Verification defaults vary by "
            "library, and a missing alg is how unsigned tokens slip through.",
            "Always set alg explicitly and pin the expected value at "
            "verification time. Never derive the algorithm from the token.",
        )
        if record.kind == "JWE":
            _check_jwe_enc(header, add)
        return
    if record.kind == "JWE":
        if alg not in _JWE_ALGS:
            add(
                "UNEXPECTED_ALG", "medium", "Unknown encryption algorithm",
                f"alg '{_short(alg)}' is not a standard JWE key-management algorithm.",
                "Allow-list the exact JWE algorithms the service uses and "
                "reject everything else.",
            )
        _check_jwe_enc(header, add)
        return
    if alg.strip().lower() == "none":
        note = (
            " Non-canonical spelling is a parser-differential smell on top."
            if alg != "none" else ""
        )
        add(
            "ALG_NONE", "critical", "Unsigned token (alg: none)",
            f"alg is '{_short(alg)}'.{note} The token claims no signature. If the "
            "verifier accepts it, anyone can mint tokens for any user.",
            "Reject alg 'none' at verification and require a signature "
            "(empty signature segment must fail). Remove this token from "
            "any trust decision.",
        )
    else:
        canonical = _canonical_alg(alg.upper())
        if canonical is None:
            add(
                "UNEXPECTED_ALG", "medium", "Unknown signing algorithm",
                f"alg '{_short(alg)}' is not a standard JWS algorithm "
                "(HS/RS/PS/ES families, EdDSA, none).",
                "Allow-list the exact algorithms the service issues and "
                "reject everything else, including near-miss spellings.",
            )
        elif alg != canonical:
            add(
                "ALG_NONSTANDARD_CASE", "medium", "Non-canonical alg spelling",
                f"alg is '{_short(alg)}'; the canonical spelling is '{canonical}'. "
                "Case-sensitive and case-insensitive verifiers will disagree "
                "on this token.",
                "Issuer should emit the canonical spelling. Verifier should "
                "match alg exactly against an allow-list.",
            )
    if record.kind == "JWS" and alg.strip().lower() != "none" and not record.signature:
        add(
            "EMPTY_SIGNATURE", "high", "Empty signature segment",
            "The token has three segments but the signature segment is empty, "
            "yet alg is not 'none'. Some verifiers treat this as unsigned.",
            "Reject tokens with an empty signature segment unless alg is "
            "explicitly 'none' and 'none' is an accepted algorithm (it "
            "normally should not be accepted at all).",
        )


def _check_jwe_enc(header, add) -> None:
    # RFC 7516: the 'enc' header parameter is required for JWE.
    enc = header.get("enc")
    if not isinstance(enc, str) or not enc.strip():
        add(
            "JWE_ENC_MISSING", "medium", "JWE has no usable enc header",
            "A JWE must carry a string 'enc' value naming the content "
            "encryption algorithm. Without it the recipient cannot know "
            "how the ciphertext was produced.",
            "Set enc from the registered JWE content-encryption algorithms "
            "and reject JWE tokens without it.",
        )
    elif enc not in _JWE_ENCS:
        add(
            "UNEXPECTED_ENC", "medium", "Unknown content encryption algorithm",
            f"enc '{_short(enc)}' is not a standard JWE content-encryption "
            "algorithm (A128/A192/A256 CBC-HMAC-SHA2 or GCM families).",
            "Allow-list the exact enc values the service uses and reject "
            "everything else.",
        )
    # RFC 7516 registers exactly one compression value for 'zip': DEF.
    if "zip" in header and header["zip"] != "DEF":
        add(
            "UNEXPECTED_ZIP", "medium", "Unknown compression algorithm",
            f"zip '{_short(header['zip'])}' is not the registered JWE "
            "compression value 'DEF' (DEFLATE). Recipients cannot "
            "decompress an unknown zip value.",
            "Use DEF or omit zip, and reject JWE tokens with any other "
            "zip value at decryption time.",
        )


def _check_jwe_segments(record, header, add) -> None:
    # Encrypted-key, IV, ciphertext, tag: some segments may be empty
    # (encrypted key under 'dir', and only there), but none may be missing
    # bytes the pinned enc requires. One merged finding for the token.
    if len(record.parts) != 5:
        return
    labels = ("encrypted key", "initialization vector", "ciphertext",
              "authentication tag")
    sizes: dict[str, int] = {}
    problems: list[str] = []
    for label, segment in zip(labels, record.parts[1:], strict=True):
        try:
            sizes[label] = len(decode_segment(segment)) if segment else 0
        except ValueError:
            sizes[label] = 0  # parser already reported the encoding error
    alg = header.get("alg")
    # Direct key agreement ('dir', and ECDH-ES without a key-wrapping
    # suffix) derives the content-encryption key directly, so the
    # encrypted-key segment is empty by design (RFC 7518 section 4.6);
    # every other alg wraps or encrypts a key into that segment.
    direct_algs = {"dir", "ECDH-ES"}
    if isinstance(alg, str) and alg.strip() and alg in direct_algs:
        if sizes["encrypted key"] != 0:
            problems.append(
                f"the encrypted-key segment is {sizes['encrypted key']} "
                f"bytes but alg '{_short(alg, 40)}' is direct key "
                "agreement and must carry an empty encrypted-key segment"
            )
    elif isinstance(alg, str) and alg.strip():
        if sizes["encrypted key"] == 0:
            problems.append(
                "the encrypted-key segment is empty but alg "
                f"'{_short(alg, 40)}' is not direct key agreement "
                "('dir' or 'ECDH-ES')"
            )
    if sizes["ciphertext"] == 0:
        problems.append("the ciphertext segment is empty")
    enc = header.get("enc")
    if isinstance(enc, str) and enc in _JWE_IV_LENGTHS:
        iv_size = sizes["initialization vector"]
        if iv_size != _JWE_IV_LENGTHS[enc]:
            problems.append(
                f"the IV is {iv_size} bytes; {enc} always uses "
                f"{_JWE_IV_LENGTHS[enc]} bytes"
            )
        tag_size = sizes["authentication tag"]
        if tag_size != _JWE_TAG_LENGTHS[enc]:
            problems.append(
                f"the authentication tag is {tag_size} bytes; {enc} "
                f"always uses {_JWE_TAG_LENGTHS[enc]} bytes"
            )
    if problems:
        add(
            "JWE_SEGMENT_INVALID", "medium",
            "JWE segment is empty or the wrong size for its enc",
            "Problems: " + "; ".join(problems) + ". A recipient cannot "
            "decrypt a JWE whose segments do not match the algorithms its "
            "header names; lenient parsers that accept it disagree with "
            "strict ones about what this token is.",
            "Reissue with full segments for the pinned alg/enc (only "
            "direct algos 'dir' and 'ECDH-ES' carry an empty "
            "encrypted-key segment) and reject JWE tokens whose IV or "
            "tag length does not match enc.",
        )


def _check_signature_length(record, header, add) -> None:
    """JOSE signature sizes are fixed by alg. A wrong length cannot verify."""
    if record.kind != "JWS" or not record.signature:
        return  # empty is EMPTY_SIGNATURE's job; do not cascade
    alg = header.get("alg")
    if not isinstance(alg, str):
        return
    canonical = _canonical_alg(alg.upper())
    if canonical is None:
        return  # ALG_NONE / UNEXPECTED_ALG already reported
    length = len(record.signature)
    if canonical in _HS_LENGTHS:
        expected = _HS_LENGTHS[canonical]
        if length != expected:
            add(
                "SIGNATURE_LENGTH_MISMATCH", "medium",
                "Signature length does not match alg",
                f"HS* signatures are the raw HMAC output: {canonical} is "
                f"always {expected} bytes. This signature is {length} bytes, "
                "so it cannot verify as "
                f"{canonical}; the token is truncated, tampered with, or "
                "was signed with a different algorithm than it claims.",
                "Reissue with the correct signing algorithm and reject "
                "signatures whose length does not match the pinned alg.",
            )
    elif canonical in _ES_LENGTHS:
        expected = _ES_LENGTHS[canonical]
        coord = expected // 2
        if length != expected:
            add(
                "SIGNATURE_LENGTH_MISMATCH", "medium",
                "Signature length does not match alg",
                f"ES* signatures are the raw R||S concatenation, two "
                f"{coord}-byte coordinates ({expected} bytes total; ES512 "
                f"uses 66-byte P-521 coordinates, so 132 not 128). This "
                f"signature is {length} bytes and cannot verify as {canonical}.",
                "Reissue with the correct signing algorithm and reject "
                "signatures whose length does not match the pinned alg.",
            )
    elif canonical == "EdDSA":
        if length not in _EDDSA_LENGTHS:
            add(
                "SIGNATURE_LENGTH_MISMATCH", "medium",
                "Signature length does not match alg",
                f"EdDSA signatures are 64 bytes (Ed25519) or 114 bytes "
                f"(Ed448). This signature is {length} bytes and cannot "
                "verify as EdDSA.",
                "Reissue with the correct signing algorithm and reject "
                "signatures whose length does not match the pinned alg.",
            )
    elif canonical.startswith(("RS", "PS")):
        if length < _RSA_MIN_BYTES:
            add(
                "SIGNATURE_LENGTH_MISMATCH", "high",
                "RSA signature too short for a 2048-bit-or-better key",
                f"An RSA signature is as long as the modulus: a 2048-bit "
                f"key gives a {_RSA_MIN_BYTES}-byte signature (3072-bit "
                f"gives 384, 4096-bit gives 512), whatever the hash is. "
                f"This signature is {length} bytes, so either the key is "
                "under 2048 bits (a weak key; factoring risk rises fast "
                "below 2048 bits) or the signature is truncated/corrupt "
                "and cannot verify.",
                "Use RSA keys of at least 2048 bits, reissue tokens with "
                "full-length signatures, and reject signatures shorter "
                "than the pinned key size.",
            )


def _header_value_usable(param: str, value: object) -> bool:
    # A null/empty/number-typed jku or x5u points at nothing a verifier
    # could follow; an empty jwk carries no key. Report only values a
    # verifier could actually use, or every unused header is a
    # high-severity false positive.
    if param == "jwk":
        return isinstance(value, dict) and bool(value)
    return isinstance(value, str) and bool(value.strip())


def _check_b64_header(header, add) -> None:
    # RFC 7797: 'b64' is a boolean; when false, 'crit' must list 'b64' so a
    # verifier that does not implement the extension rejects the token
    # instead of verifying a different signing input.
    if "b64" not in header:
        return
    value = header["b64"]
    problem = None
    if not isinstance(value, bool):
        problem = (
            f"b64 is {_short(value, 80)!r}, not a JSON boolean. RFC 7797 "
            "defines b64 as true or false; other types are parser-"
            "differential bait."
        )
    elif value is False:
        crit = header.get("crit")
        if not isinstance(crit, list) or "b64" not in crit:
            problem = (
                "b64 is false but crit does not list 'b64'. RFC 7797 "
                "requires crit to carry b64 when b64 is false, so "
                "verifiers without the extension reject the token "
                "instead of mis-verifying the signing input."
            )
    if problem:
        add(
            "INVALID_B64_HEADER", "medium", "Invalid b64 header (RFC 7797)",
            problem,
            "Set b64 to a JSON boolean, list b64 in crit when it is "
            "false, and reject non-boolean b64 values at verification.",
        )


def _check_header_key_sources(header, add) -> None:
    _check_b64_header(header, add)
    for param, code in (("jku", "JKU_HEADER"), ("x5u", "X5U_HEADER"), ("jwk", "JWK_HEADER")):
        if param in header and _header_value_usable(param, header[param]):
            value = header[param]
            shown = f" ({_short(value)})" if param != "jwk" and isinstance(value, str) else ""
            add(
                code, "high", f"Key material by reference: {param}",
                f"Header carries '{param}'{shown}: the token points at key "
                "material it supplies itself. A verifier that follows it "
                "will trust attacker-chosen keys (the classic jku/jwk/x5u "
                "injection and RS256-to-HS256 confusion setup).",
                f"Ignore '{param}' at verification. Resolve keys only from "
                "your own trusted JWKS or key store, pinned by kid/issuer.",
            )
    if isinstance(header.get("x5c"), list) and header["x5c"]:
        add(
            "X5C_EMBEDDED", "info", "Embedded certificate chain (x5c)",
            "Header carries an x5c chain. That is sometimes legitimate, but "
            "it is only safe if the verifier builds a chain to a trusted "
            "root instead of trusting the embedded leaf.",
            "If x5c is used, require a full chain to a configured trust "
            "anchor and check expiry and key usage.",
        )
    if "crit" in header:
        crit = header["crit"]
        problems: list[str] = []
        names = ""
        if not isinstance(crit, list) or not crit:
            problems.append("crit is not a non-empty array")
            names = _short(crit, 80)
        elif any(not isinstance(c, str) or not c for c in crit):
            problems.append("crit entries must be non-empty strings")
            names = _short(crit, 80)
        else:
            names = ", ".join(_short(c, 80) for c in crit)
            seen: set[str] = set()
            for entry in crit:
                if entry in seen:
                    problems.append(f"'{_short(entry, 80)}' is listed twice")
                seen.add(entry)
                if entry in _CRIT_STANDARD:
                    problems.append(
                        f"'{_short(entry, 80)}' is a standard header parameter"
                    )
                elif entry not in header:
                    problems.append(
                        f"'{_short(entry, 80)}' is not present in the header"
                    )
        if problems:
            add(
                "CRIT_HEADER_INVALID", "medium", "Invalid crit header (RFC 7515)",
                f"crit lists: {names}. Problems: {'; '.join(problems)}. "
                "RFC 7515 requires crit to be a non-empty array of header "
                "parameter names that are present, non-standard, and "
                "understood by the verifier; anything else must be rejected.",
                "Reject tokens with malformed crit headers at verification "
                "and only list extensions the verifier actually implements.",
            )
        else:
            add(
                "CRIT_HEADER", "info", "Critical extensions present (crit)",
                f"Header lists critical extensions: {names}. Per RFC 7515 the "
                "verifier must reject crit extensions it does not understand.",
                "Confirm the verifier rejects unknown crit values instead of "
                "ignoring them.",
            )


def _check_header_param_types(header, add) -> None:
    # kid and typ are strings in RFC 7515. A non-string value is skipped by
    # strict verifiers and stringified by lenient ones, so the two sides
    # can disagree about which key or token type this is.
    bad = [
        f"{name}={_short(header.get(name), 80)!r}"
        for name in ("kid", "typ")
        if name in header and not isinstance(header.get(name), str)
    ]
    if bad:
        add(
            "INVALID_HEADER_PARAM", "low",
            "Header parameter has the wrong type",
            f"{', '.join(bad)} is not a string. RFC 7515 defines kid and "
            "typ as strings; strict verifiers reject other types while "
            "lenient ones stringify them, which is parser-differential "
            "bait.",
            "Emit kid and typ as strings and reject non-string values "
            "at verification.",
        )


def _check_kid(header, add) -> None:
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        return
    decoded = unquote(kid)
    if "/" in decoded or "\\" in decoded or _KID_DOTDOT_RE.search(decoded):
        add(
            "KID_PATH_TRAVERSAL", "medium", "kid looks like a filesystem path",
            f"kid '{_short(kid)}' contains path separators or parent-directory "
            "references. Verifiers that use kid to locate a key file can be "
            "talked into reading other files (traversal / local file tricks).",
            "Treat kid as an opaque identifier: map it through an allow-list "
            "to a key, never build a filesystem path from it.",
        )
    if (
        "'" in decoded or '"' in decoded or ";" in decoded
        or "--" in decoded or "/*" in decoded or _SQL_WORD_RE.search(decoded)
        or _SQL_TAUTOLOGY_RE.search(decoded)
    ):
        add(
            "KID_SQL_SHAPE", "medium", "kid looks injection-shaped",
            f"kid '{_short(kid)}' contains quotes, comment markers, or SQL keywords. "
            "That is a smell that kid reaches a query or a shell somewhere "
            "downstream. This tool reports the shape only; it does not test it.",
            "Use parameterized queries for kid lookups and allow-list kid "
            "values. Manual-test the lookup with your engagement rules.",
        )


def _check_claims(record, claims, now, max_lifetime_seconds, add) -> None:
    if "exp" not in claims:
        add(
            "MISSING_EXP", "high", "No expiry (exp) claim",
            "The token never expires. A leaked or stolen copy stays valid "
            "until the signing key rotates.",
            "Set a short exp for access tokens (minutes to hours), rotate "
            "refresh tokens separately, and reject tokens without exp.",
        )
    exp = to_epoch(claims.get("exp"))
    iat = to_epoch(claims.get("iat"))
    nbf = to_epoch(claims.get("nbf"))
    bad_times = [
        f"{name}={_short(claims.get(name), 80)!r}"
        for name, parsed in (("exp", exp), ("iat", iat), ("nbf", nbf))
        if name in claims and parsed is None
    ]
    if bad_times:
        add(
            "INVALID_TIME_CLAIM", "low", "Time claim is not a numeric date",
            f"{', '.join(bad_times)} is not a NumericDate (a JSON number). "
            "Verifiers differ on whether they ignore, stringify, or reject "
            "it, and string forms are not accepted by strict parsers.",
            "Emit exp/iat/nbf as numeric dates and reject non-numeric "
            "time claims.",
        )
    if exp is not None and exp <= now:
        add(
            "EXPIRED_TOKEN", "info", "Token is expired",
            "exp is at or before the reference time (RFC 7519 requires the "
            "current time to be before exp). Fine for a "
            "captured sample, a finding only if the service still accepts it.",
            "Confirm the verifier rejects expired tokens, and do not reuse "
            "expired tokens in reports beyond the fingerprint.",
        )
    if nbf is not None and nbf > now:
        add(
            "NOT_YET_VALID", "low", "Token is not yet valid (nbf in the future)",
            "nbf is ahead of the reference time. Check clock handling on "
            "both sides; a lenient verifier may accept early use.",
            "Reject tokens before nbf (allowing a small documented clock "
            "skew) and keep issuer and verifier clocks in sync.",
        )
    # Lifetime consistency, merged into one finding per token. Finite but
    # extreme NumericDates (1e308 and -1e308) make exp - iat overflow to
    # infinity; int(infinity) would raise, so that case gets its own wording.
    lifetime_problems: list[str] = []
    if exp is not None and iat is not None:
        lifetime = exp - iat
        if not math.isfinite(lifetime):
            if lifetime > 0:
                add(
                    "LONG_LIVED", "high", "Unusually long-lived token",
                    "exp - iat overflows any plausible token lifetime "
                    "(the two time claims are at opposite extremes). "
                    "Long-lived tokens widen the window after theft or leak.",
                    "Shorten access-token lifetime and use rotating refresh "
                    "tokens with reuse detection instead.",
                )
            else:
                lifetime_problems.append("exp is before iat by an extreme margin")
        elif lifetime <= 0:
            lifetime_problems.append(
                f"exp - iat = {int(lifetime)}s (token is born expired)"
            )
        elif lifetime > max_lifetime_seconds:
            days = lifetime / 86400
            severity = "high" if lifetime > 30 * 86400 else "medium"
            add(
                "LONG_LIVED", severity, "Unusually long-lived token",
                f"exp - iat is {int(lifetime)}s (~{days:.1f} days), over the "
                f"{max_lifetime_seconds // 3600}h review threshold. Long-lived "
                "tokens widen the window after theft or leak.",
                "Shorten access-token lifetime and use rotating refresh "
                "tokens with reuse detection instead.",
            )
    elif exp is not None and iat is None and exp - now > 366 * 86400:
        add(
            "LONG_LIVED", "medium", "Far-future expiry with no iat",
            "No iat claim, and exp is more than a year past the reference "
            "time. Lifetime cannot be bounded from the token alone.",
            "Include iat at issuance and keep exp close to iat for access tokens.",
        )
    if exp is not None and nbf is not None and nbf > exp:
        lifetime_problems.append(
            "nbf is after exp, so the token is never valid at any time"
        )
    if lifetime_problems:
        add(
            "INVALID_LIFETIME", "medium", "Time claims are inconsistent",
            "; ".join(lifetime_problems) + ".",
            "Fix issuance so iat <= nbf < exp, and reject tokens whose "
            "time claims are inconsistent.",
        )

    # RFC 7519 registered string claims. aud is a string or a list of
    # strings; iss, sub and jti are strings. Wrong types are stringified
    # by some verifiers and rejected by others (parser differential), and
    # a numeric iss/aud silently drops out of issuer/audience checks in
    # strict verifiers. Presence is not required; only the type is.
    def _type_name(value: object) -> str:
        if value is None:
            return "null"
        if isinstance(value, bool):
            return "boolean"
        return type(value).__name__

    bad_registered: list[str] = []
    for name in ("iss", "sub", "jti"):
        if name in claims and not isinstance(claims[name], str):
            bad_registered.append(
                f"{name} is {_type_name(claims[name])} (expected string)"
            )
    if "aud" in claims:
        aud_value = claims["aud"]
        if isinstance(aud_value, list):
            for position, item in enumerate(aud_value):
                if not isinstance(item, str):
                    bad_registered.append(
                        f"aud[{position}] is {_type_name(item)} "
                        "(expected string)"
                    )
        elif not isinstance(aud_value, str):
            bad_registered.append(
                f"aud is {_type_name(aud_value)} "
                "(expected string or list of strings)"
            )
    if bad_registered:
        add(
            "INVALID_REGISTERED_CLAIM", "low",
            "Registered claim has the wrong type",
            "; ".join(bad_registered) + ". RFC 7519 defines iss, sub "
            "and jti as strings and aud as a string or list of strings. "
            "Verifiers disagree on wrong-typed values (reject, stringify, "
            "or skip the issuer/audience check), so the same token is "
            "accepted under one verifier and rejected under another.",
            "Emit iss, sub and jti as strings and aud as a string or "
            "list of strings. Reject tokens with wrong-typed "
            "registered claims at verification.",
        )

    sensitive_paths: list[str] = []
    sensitive_level: int | None = None
    privilege_paths: list[str] = []
    for path, key, _value in _walk_claims(claims):
        if not isinstance(key, str):
            continue
        level = _sensitive_level(key)
        if level is not None:
            sensitive_paths.append(path)
            sensitive_level = level if sensitive_level is None else min(
                sensitive_level, level
            )
        if _is_privilege_claim(key):
            privilege_paths.append(path)

    if sensitive_paths:
        shown = ", ".join(_short(p) for p in sensitive_paths[:20])
        if len(sensitive_paths) > 20:
            shown += f", and {len(sensitive_paths) - 20} more"
        add(
            "SENSITIVE_CLAIM", "high" if sensitive_level == 0 else "medium",
            "Sensitive-looking claim name",
            f"Claim(s) {shown} have name(s) that suggest secret or "
            "sensitive data. JWT payloads are base64url, not encrypted: "
            "anyone holding the token can read the value. Values are "
            "redacted in this report.",
            "Remove secrets and sensitive data from token claims. Use opaque "
            "IDs in the token and look the real data up server-side.",
        )
    if privilege_paths:
        shown = ", ".join(_short(p) for p in privilege_paths[:20])
        if len(privilege_paths) > 20:
            shown += f", and {len(privilege_paths) - 20} more"
        add(
            "PRIVILEGE_CLAIM", "info",
            "Privilege-bearing claim (tamper target)",
            f"Claim(s) {shown} decide what the caller may do (role, "
            "scope, admin flag, tenant, and similar). When testing "
            "signature verification, these are the values to try changing "
            "in a copy: if the service accepts a modified value, "
            "verification is not actually happening. Values are not "
            "printed here.",
            "Confirm the service derives privileges from the verified "
            "claims only, and re-checks them server-side after signature "
            "verification succeeds.",
        )

    nested: list[str] = []
    for path, value in _walk_string_values(claims):
        found = _nested_encoded(value)
        if found is not None:
            kind, decoded_len = found
            nested.append(f"{path} ({kind}, {decoded_len} decoded bytes)")
    if nested:
        shown = ", ".join(_short(item, 120) for item in nested[:20])
        if len(nested) > 20:
            shown += f", and {len(nested) - 20} more"
        add(
            "NESTED_ENCODED_CLAIM", "medium",
            "Claim hides an encoded payload",
            f"Claim(s) {shown} decode from base64 to a recognizable "
            "serialized or compressed payload. JWT claims are read by "
            "every holder, and services that decode a nested blob may "
            "deserialize it (pickle, Java, or PHP objects) or trust "
            "compressed data they never inspected. Values are not "
            "printed here.",
            "Keep claims to plain IDs, roles, and times. If a nested "
            "object is required, sign or encrypt it, check its type "
            "before decoding, and never deserialize untrusted claim "
            "values with pickle/Java/PHP unserialization.",
        )

    _ = record  # duplicate-key reporting lives in analyze_token


def apply_collection_checks(
    records: list[TokenRecord], findings_by_index: dict[int, list[Finding]]
) -> None:
    """Batch-level signals: same identity issued under both HMAC and
    asymmetric algorithms is the offline indicator for RS-to-HS confusion.

    One finding per token: every mixed group the token belongs to (by iss
    and/or kid) is listed as evidence in that single finding, and every
    token in a mixed group gets it, symmetric and asymmetric alike.
    """
    groups: dict[tuple[str, object], list[TokenRecord]] = {}
    for record in records:
        if record.kind != "JWS" or record.parse_errors:
            continue
        if not isinstance(record.header, dict):
            continue
        claims = record.claims if isinstance(record.claims, dict) else {}
        keys = []
        issuer = claims.get("iss")
        kid = record.header.get("kid")
        if isinstance(issuer, str) and issuer:
            keys.append(("iss", issuer))
        if isinstance(kid, str) and kid:
            keys.append(("kid", kid))
        for key in keys:
            groups.setdefault(key, []).append(record)

    evidence_by_index: dict[int, list[str]] = {}
    for (kind_label, identity), group in groups.items():
        algs = {
            r.header.get("alg") for r in group if isinstance(r.header, dict)
        }
        symmetric = sorted(
            a.strip()
            for a in algs
            if isinstance(a, str) and a.strip().upper() in SYMMETRIC_ALGS
        )
        asymmetric = sorted(
            {
                _canonical_alg(a.upper())
                for a in algs
                if isinstance(a, str) and _canonical_alg(a.upper()) in ASYMMETRIC_ALGS
            }
        )
        if not (symmetric and asymmetric):
            continue
        evidence = (
            f"{kind_label} '{_short(identity)}' appears with both symmetric "
            f"({', '.join(symmetric)}) and asymmetric "
            f"({', '.join(a for a in asymmetric if a)}) algorithms"
        )
        for grouped in group:
            evidence_by_index.setdefault(grouped.index, []).append(evidence)

    for index, evidence_parts in evidence_by_index.items():
        detail = (
            "Within this collection, "
            + "; ".join(evidence_parts)
            + ". That mix is the offline indicator for RS256-to-HS256 "
            "confusion: if one verifier accepts the asymmetric key as an "
            "HMAC secret, tokens can be forged with the public key."
        )
        findings_by_index.setdefault(index, []).append(
            Finding(
                "ALG_CONFUSION_MIX", "high",
                "Same identity issued under HS* and asymmetric algs",
                detail,
                "Pin one algorithm family per issuer/kid at verification. "
                "Never let the token header choose between HMAC and "
                "RSA/EC verification, and keep public keys out of any "
                "HMAC secret pool.",
            )
        )
