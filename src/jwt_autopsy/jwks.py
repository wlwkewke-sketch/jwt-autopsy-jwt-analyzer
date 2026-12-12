"""Offline JWKS document audit. The file is read, never fetched."""

from __future__ import annotations

import json
from collections import Counter

from jwt_autopsy.checks import Finding
from jwt_autopsy.parser import decode_segment

__all__ = ["audit_jwks"]

_PRIVATE_PARAMS = ("d", "p", "q", "dp", "dq", "qi", "k")
_EC_COORD_BYTES = {"P-256": 32, "P-384": 48, "P-521": 66, "secp256k1": 32}

_ALG_FAMILY = {
    "RSA": {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
            "RSA-OAEP", "RSA-OAEP-256", "RSA1_5"},
    "EC": {"ES256", "ES384", "ES512", "ES256K",
           "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"},
    "oct": {"HS256", "HS384", "HS512",
            "A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW",
            "A256GCMKW", "PBES2-HS256+A128KW", "PBES2-HS384+A192KW",
            "PBES2-HS512+A256KW", "dir"},
    "OKP": {"EdDSA", "X25519", "X448", "Ed25519", "Ed448"},
}

# Signing-only and encryption-only algs per kty, for use/alg contradictions.
_SIG_ALGS = {
    "RSA": {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512"},
    "EC": {"ES256", "ES384", "ES512", "ES256K"},
    "oct": {"HS256", "HS384", "HS512"},
    "OKP": {"EdDSA", "Ed25519", "Ed448"},
}
_ENC_ALGS = {
    "RSA": {"RSA-OAEP", "RSA-OAEP-256", "RSA1_5"},
    "EC": {"ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"},
    "oct": {"A128KW", "A192KW", "A256KW", "A128GCMKW", "A192GCMKW",
            "A256GCMKW", "PBES2-HS256+A128KW", "PBES2-HS384+A192KW",
            "PBES2-HS512+A256KW", "dir"},
    "OKP": {"X25519", "X448"},
}

_OKP_X_BYTES = {"Ed25519": 32, "X25519": 32, "Ed448": 57, "X448": 56}

# RFC 7518 section 3.4 pins each ES* alg to one curve. RFC 8037 puts
# Ed25519/Ed448 under EdDSA and X25519/X448 under their own names.
_EC_ALG_CRV = {
    "ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "ES256K": "secp256k1",
}
_OKP_ALG_CRVS = {
    "EdDSA": {"Ed25519", "Ed448"},
    "Ed25519": {"Ed25519"}, "Ed448": {"Ed448"},
    "X25519": {"X25519"}, "X448": {"X448"},
}


def _short(value: object, limit: int = 80) -> str:
    text = value if isinstance(value, str) else repr(value)
    text = "".join(ch if " " <= ch != "\x7f" else "?" for ch in text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _decoded(value: object) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return decode_segment(value)
    except ValueError:
        return None


def _uint(value: object) -> int | None:
    raw = _decoded(value)
    return None if raw is None else int.from_bytes(raw, "big")


def parse_jwks(text: str, source: str) -> list:
    try:
        doc = json.loads(text)
    # ValueError also covers an integer literal over sys.get_int_max_str_digits().
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"JWKS in {source} is not valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"JWKS in {source} must be a JSON object with a 'keys' list")
    keys = doc.get("keys")
    if not isinstance(keys, list) or not keys:
        raise ValueError(f"JWKS in {source} has no non-empty 'keys' list")
    return keys


def audit_jwks(text: str, source: str) -> dict:
    """Audit one JWKS document. Key material values are never reported."""
    keys = parse_jwks(text, source)
    entries: list[dict] = []
    kid_counts: Counter = Counter()
    for key in keys:
        if isinstance(key, dict) and isinstance(key.get("kid"), str):
            kid_counts[key["kid"]] += 1

    for index, key in enumerate(keys, start=1):
        findings: list[Finding] = []

        def add(code, severity, title, detail, remediation):
            findings.append(Finding(code, severity, title, detail, remediation))

        if not isinstance(key, dict):
            add(
                "JWKS_KEY_NOT_OBJECT", "medium", "JWKS entry is not a JSON object",
                f"keys[{index - 1}] is {_short(type(key).__name__)}, not an object. "
                "A verifier cannot use this entry as a key.",
                "Emit one JSON object per key with kty and kid, and reject "
                "non-object JWKS entries.",
            )
            entries.append({"index": index, "source": source, "kid": None,
                            "kty": None, "findings": findings})
            continue

        kid = key.get("kid") if isinstance(key.get("kid"), str) else None
        kty = key.get("kty") if isinstance(key.get("kty"), str) else None
        label = f"key {index}" + (f" (kid '{_short(kid)}')" if kid else "")

        private = [name for name in _PRIVATE_PARAMS if name in key]
        if private:
            add(
                "JWKS_PRIVATE_KEY", "critical",
                "JWKS contains private key material",
                f"{label.capitalize()} carries private parameter(s): "
                f"{', '.join(private)}. A JWKS is meant to publish public "
                "keys only; anyone who can read this document can use the "
                "private half. Values are not printed here.",
                "Remove every private parameter from the published JWKS, "
                "rotate the affected key, and treat tokens signed with it "
                "as forgeable by anyone who saw the document.",
            )

        if kty is None:
            add(
                "JWKS_KTY_MISSING", "medium", "JWKS key has no usable kty",
                f"{label.capitalize()} has no string 'kty'. Verifiers guess "
                "the key type from size or alg, and guess wrong differently.",
                "Set kty (RSA, EC, oct, or OKP) on every key and reject "
                "keys without one.",
            )
        elif kty not in _ALG_FAMILY:
            add(
                "JWKS_KTY_UNKNOWN", "medium", "JWKS key has an unknown kty",
                f"{label.capitalize()} has kty '{_short(kty)}', which is not "
                "a registered JWK key type (RSA, EC, oct, OKP).",
                "Allow-list the exact kty values the service issues and "
                "reject everything else.",
            )

        use = key.get("use")
        if use is not None and use not in ("sig", "enc"):
            add(
                "JWKS_USE_INVALID", "low", "JWKS key has an unknown use",
                f"{label.capitalize()} has use '{_short(use)}'; the "
                "registered values are 'sig' and 'enc'. Verifiers that "
                "check use may skip or misapply this key.",
                "Set use to 'sig' for signing keys and 'enc' for "
                "encryption keys, or omit it when one purpose is intended.",
            )
        if not kid and use in (None, "sig"):
            add(
                "JWKS_MISSING_KID", "low", "Signing key has no kid",
                f"{label.capitalize()} is a signing key with no 'kid'. "
                "When several keys share a JWKS, verifiers fall back to "
                "trying keys in order, which hides rotation mistakes.",
                "Give every signing key a kid that matches the kid in "
                "the tokens it signs.",
            )

        alg = key.get("alg")
        if kty in _ALG_FAMILY and isinstance(alg, str) and alg:
            if alg not in _ALG_FAMILY[kty]:
                add(
                    "JWKS_ALG_KTY_MISMATCH", "medium",
                    "JWKS alg does not match kty",
                    f"{label.capitalize()} pairs kty '{_short(kty)}' with "
                    f"alg '{_short(alg)}', which belongs to a different key "
                    "type. Verifiers that trust alg over kty will use the "
                    "key bytes the wrong way.",
                    "Pair each key with an alg from its own family, or "
                    "omit alg and let kty plus use decide.",
                )
            elif use == "sig" and alg in _ENC_ALGS.get(kty, set()):
                add(
                    "JWKS_USE_ALG_MISMATCH", "low",
                    "JWKS use does not match alg",
                    f"{label.capitalize()} is marked use 'sig' but alg "
                    f"'{_short(alg)}' is an encryption algorithm for "
                    f"kty '{_short(kty)}'. Verifiers that honor use will "
                    "skip this key for signing; ones that trust alg will "
                    "try to sign with it.",
                    "Set use to match alg ('sig' for signing algs, 'enc' "
                    "for encryption algs), or omit one of them.",
                )
            elif use == "enc" and alg in _SIG_ALGS.get(kty, set()):
                add(
                    "JWKS_USE_ALG_MISMATCH", "low",
                    "JWKS use does not match alg",
                    f"{label.capitalize()} is marked use 'enc' but alg "
                    f"'{_short(alg)}' is a signing algorithm for "
                    f"kty '{_short(kty)}'. Verifiers that honor use will "
                    "skip this key for signing; ones that trust alg will "
                    "use it the other way.",
                    "Set use to match alg ('sig' for signing algs, 'enc' "
                    "for encryption algs), or omit one of them.",
                )

        if kty == "RSA":
            _check_rsa(key, label, add)
        elif kty == "EC":
            _check_ec(key, label, add)
        elif kty == "OKP":
            _check_okp(key, label, add)
        elif kty == "oct":
            if _decoded(key.get("k")) is None:
                add(
                    "JWKS_OCT_K_MISSING", "medium",
                    "Symmetric key has no usable k",
                    f"{label.capitalize()} is oct but carries no decodable "
                    "secret value 'k'. A published oct key in a JWKS is "
                    "itself a secret disclosure; see the private-material "
                    "check above.",
                    "Do not publish symmetric keys in a JWKS at all. Keep "
                    "HMAC secrets server-side only.",
                )

        entries.append({"index": index, "source": source, "kid": kid,
                        "kty": kty, "findings": findings})

    for kid_value, count in sorted(kid_counts.items()):
        if count < 2:
            continue
        first = next(e for e in entries if e["kid"] == kid_value)
        first["findings"].append(Finding(
            "JWKS_DUPLICATE_KID", "high", "Duplicate kid in JWKS",
            f"kid '{_short(kid_value)}' appears on {count} keys in this "
            "JWKS. A verifier picking by kid can select the wrong key, "
            "and an attacker-added twin key wins the tie unpredictably.",
            "Give every key a unique kid and reject JWKS documents with "
            "duplicate kid values.",
        ))

    return {"source": source, "key_count": len(keys), "keys": entries}


def _check_okp(key: dict, label: str, add) -> None:
    crv = key.get("crv")
    expected = _OKP_X_BYTES.get(crv) if isinstance(crv, str) else None
    okp_alg = key.get("alg")
    allowed_crvs = _OKP_ALG_CRVS.get(okp_alg) if isinstance(okp_alg, str) else None
    if (
        allowed_crvs is not None
        and isinstance(crv, str)
        and crv in _OKP_X_BYTES
        and crv not in allowed_crvs
    ):
        add(
            "JWKS_ALG_KTY_MISMATCH", "medium",
            "JWKS alg does not match crv",
            f"{label.capitalize()} pairs alg '{_short(okp_alg)}' with "
            f"crv '{_short(crv)}', which that alg does not use (RFC 8037: "
            "EdDSA is Ed25519 or Ed448; X25519 and X448 are their own "
            "curves). The key contradicts itself, so verifiers that trust "
            "alg over crv will use it the wrong way.",
            "Pair each OKP key with an alg its crv actually supports, or "
            "omit alg and let crv decide.",
        )
    if not isinstance(crv, str) or not crv:
        add(
            "JWKS_OKP_CRV_MISSING", "medium", "OKP key has no curve",
            f"{label.capitalize()} is OKP but carries no string 'crv'.",
            "Publish crv (Ed25519, Ed448, X25519, or X448) on OKP keys.",
        )
    elif crv not in _OKP_X_BYTES:
        add(
            "JWKS_OKP_CRV_UNKNOWN", "medium", "OKP key names an unknown curve",
            f"{label.capitalize()} has crv '{_short(crv)}', not a curve "
            "this audit knows public value sizes for.",
            "Use a registered OKP curve name and reject unknown crv values.",
        )
    raw = _decoded(key.get("x"))
    if raw is None:
        add(
            "JWKS_OKP_X_MISSING", "medium", "OKP key has no usable x",
            f"{label.capitalize()} is OKP but carries no decodable "
            "public value 'x'.",
            "Publish the base64url-encoded public value for OKP keys.",
        )
    elif expected is not None and len(raw) != expected:
        add(
            "JWKS_OKP_X_INVALID", "medium",
            "OKP public value does not match its curve",
            f"{label.capitalize()}: x is {len(raw)} bytes; {crv} public "
            f"values are always {expected} bytes. A value that does not "
            "fit the named curve cannot be the key the issuer intends.",
            "Publish x at the exact byte length for crv (32 bytes for "
            "Ed25519 and X25519, 57 for Ed448, 56 for X448).",
        )


def _check_rsa(key: dict, label: str, add) -> None:
    if "n" not in key:
        add(
            "JWKS_RSA_N_MISSING", "medium", "RSA key has no modulus",
            f"{label.capitalize()} is RSA but carries no modulus 'n'.",
            "Publish the base64url-encoded modulus for RSA keys.",
        )
        return
    modulus = _uint(key.get("n"))
    if modulus is None:
        add(
            "JWKS_RSA_N_INVALID", "medium", "RSA modulus is not decodable",
            f"{label.capitalize()} has an 'n' that is not valid base64url. "
            "Verifiers will reject or misparse this key.",
            "Publish n as the base64url encoding of the modulus bytes.",
        )
    elif modulus.bit_length() < 2048:
        add(
            "JWKS_RSA_TOO_SMALL", "high", "RSA modulus under 2048 bits",
            f"{label.capitalize()} has a {modulus.bit_length()}-bit modulus. "
            "RSA keys under 2048 bits are within reach of factoring, so "
            "signatures from this key can be forged after the work is done.",
            "Reissue with an RSA key of at least 2048 bits (3072 is a "
            "common step up) and retire the small key.",
        )
    if modulus is not None and modulus % 2 == 0:
        add(
            "JWKS_RSA_N_EVEN", "medium", "RSA modulus is even",
            f"{label.capitalize()} has an even modulus, which cannot be "
            "the product of two odd primes, so it cannot be an RSA key.",
            "Reissue the key with a proper odd RSA modulus and retire "
            "this one.",
        )
    exponent = _uint(key.get("e")) if "e" in key else None
    if "e" not in key:
        add(
            "JWKS_RSA_E_MISSING", "medium", "RSA key has no exponent",
            f"{label.capitalize()} is RSA but carries no exponent 'e'.",
            "Publish the base64url-encoded exponent for RSA keys.",
        )
    elif exponent is None:
        add(
            "JWKS_RSA_E_INVALID", "medium", "RSA exponent is not decodable",
            f"{label.capitalize()} has an 'e' that is not valid base64url.",
            "Publish e as the base64url encoding of the exponent bytes.",
        )
    elif exponent == 1:
        add(
            "JWKS_RSA_E_ONE", "high", "RSA exponent is 1",
            f"{label.capitalize()} has exponent 1. With e=1 the RSA "
            "operation is the identity, so a forged signature value "
            "verifies without any private key.",
            "Reissue the key with a normal exponent (65537 is standard) "
            "and retire this key.",
        )
    elif exponent % 2 == 0:
        add(
            "JWKS_RSA_E_EVEN", "medium", "RSA exponent is even",
            f"{label.capitalize()} has an even exponent, which cannot "
            "work with a phi computed from distinct primes.",
            "Reissue the key with an odd exponent such as 65537.",
        )


def _check_ec(key: dict, label: str, add) -> None:
    crv = key.get("crv")
    expected = _EC_COORD_BYTES.get(crv) if isinstance(crv, str) else None
    ec_alg = key.get("alg")
    required_crv = _EC_ALG_CRV.get(ec_alg) if isinstance(ec_alg, str) else None
    if (
        required_crv is not None
        and isinstance(crv, str)
        and crv in _EC_COORD_BYTES
        and crv != required_crv
    ):
        add(
            "JWKS_ALG_KTY_MISMATCH", "medium",
            "JWKS alg does not match crv",
            f"{label.capitalize()} pairs alg '{_short(ec_alg)}' with "
            f"crv '{_short(crv)}'; RFC 7518 pins {ec_alg} to {required_crv}. "
            "The key contradicts itself, so verifiers that trust alg over "
            "crv will use it the wrong way.",
            "Pair each EC key with the alg for its crv (ES256/P-256, "
            "ES384/P-384, ES512/P-521, ES256K/secp256k1), or omit alg.",
        )
    if not isinstance(crv, str) or not crv:
        add(
            "JWKS_EC_CRV_MISSING", "medium", "EC key has no curve",
            f"{label.capitalize()} is EC but carries no string 'crv'.",
            "Publish crv (P-256, P-384, P-521, or secp256k1) on EC keys.",
        )
    elif crv not in _EC_COORD_BYTES:
        add(
            "JWKS_EC_CRV_UNKNOWN", "medium", "EC key names an unknown curve",
            f"{label.capitalize()} has crv '{_short(crv)}', not a curve "
            "this audit knows coordinate sizes for.",
            "Use a registered curve name and reject unknown crv values.",
        )
    problems = []
    for coord in ("x", "y"):
        raw = _decoded(key.get(coord))
        if raw is None:
            problems.append(f"{coord} is missing or not valid base64url")
        elif expected is not None and len(raw) != expected:
            problems.append(
                f"{coord} is {len(raw)} bytes; {crv} coordinates are "
                f"always {expected} bytes"
            )
    if problems:
        add(
            "JWKS_EC_COORD_INVALID", "medium",
            "EC point does not match its curve",
            f"{label.capitalize()}: " + "; ".join(problems) + ". A point "
            "that does not fit the named curve cannot be the key the "
            "issuer intends, and lenient parsers may pad it into one.",
            "Publish x and y at the exact coordinate length for crv "
            "(32, 48, or 66 bytes) and reject points that do not fit.",
        )
