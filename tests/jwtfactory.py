"""Synthetic token builder for tests. Throwaway secrets only."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

NOW = 1_800_000_000  # fixed reference time for deterministic tests
TEST_SECRET = b"unit-test-signing-secret-0123456789"
_HASHES = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def clean_claims(**overrides) -> dict:
    claims = {
        "sub": "user-42",
        "iss": "https://issuer.example.test",
        "aud": "api",
        "iat": NOW - 600,
        "nbf": NOW - 600,
        "exp": NOW + 3600,
    }
    claims.update(overrides)
    return claims


def clean_header(**overrides) -> dict:
    header = {"alg": "HS256", "typ": "JWT", "kid": "key-2024-01"}
    header.update(overrides)
    return header


def make_token(
    header: dict | None = None,
    claims: dict | None = None,
    *,
    secret: bytes = TEST_SECRET,
    raw_header: str | None = None,
    raw_claims: str | None = None,
    signature_segment: str | None = None,
) -> str:
    header_obj = clean_header() if header is None else header
    claims_obj = clean_claims() if claims is None else claims
    header_text = raw_header if raw_header is not None else json.dumps(
        header_obj, separators=(",", ":")
    )
    claims_text = raw_claims if raw_claims is not None else json.dumps(
        claims_obj, separators=(",", ":")
    )
    head = b64url(header_text.encode("utf-8"))
    body = b64url(claims_text.encode("utf-8"))
    signing_input = f"{head}.{body}"
    if signature_segment is not None:
        sig = signature_segment
    elif header_obj.get("alg") in _HASHES:
        digest = hmac.new(
            secret, signing_input.encode("ascii"), _HASHES[header_obj["alg"]]
        ).digest()
        sig = b64url(digest)
    else:
        sig = b64url(b"synthetic-signature-bytes")
    return f"{signing_input}.{sig}"


def make_jwe(header: dict | None = None) -> str:
    header_obj = {"alg": "RSA-OAEP-256", "enc": "A256GCM", "kid": "key-2024-01"}
    if header:
        header_obj.update(header)
    head = b64url(json.dumps(header_obj, separators=(",", ":")).encode("utf-8"))
    # A256GCM sizes per RFC 7518: 12-byte IV, 16-byte tag.
    parts = [
        head,
        b64url(b"encrypted-key"),
        b64url(b"123456789012"),
        b64url(b"ciphertext-bytes"),
        b64url(b"1234567890123456"),
    ]
    return ".".join(parts)
