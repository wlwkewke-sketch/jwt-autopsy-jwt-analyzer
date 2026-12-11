"""Regression tests for defects found by independent testing."""

import io
import json

import pytest
from jwtfactory import NOW, b64url, clean_claims, clean_header, make_token

from jwt_autopsy.cli import main
from jwt_autopsy.output import format_human


def test_deep_header_does_not_crash_human_report(capsys):
    nested = '{"a":' * 2000 + "1" + "}" * 2000
    raw_header = '{"alg":"HS256","x":' + nested + "}"
    token = make_token(raw_header=raw_header)
    code = main(["--now", str(NOW), token])
    out = capsys.readouterr().out
    # Parseable deep header: no findings. Too deep to parse: malformed.
    # Either way the report must render instead of raising.
    assert code in (0, 1)
    assert "Traceback" not in out
    assert "header:" in out


def test_format_human_tolerates_redacted_header_string():
    # build_report redacts a header that is too deep to copy to the string
    # "<redacted>"; the human renderer must not call .get() on it.
    report = {
        "summary": {
            "total": 1,
            "malformed": 0,
            "by_kind": {"JWS": 1, "JWE": 0, "malformed": 1},
            "wordlist_candidates_tried": 0,
            "by_alg": {},
            "by_issuer": {},
            "by_kid": {},
            "findings_by_severity": {
                "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
            },
            "jwks_keys": 0,
            "jwks_findings_by_severity": {
                "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
            },
            "lifetimes_seconds": {"count": 0},
            "duplicate_fingerprints": 0,
        },
        "tokens": [
            {
                "index": 1,
                "source": "argument 1",
                "fingerprint": "0123456789abcdef",
                "kind": "JWS",
                "header": "<redacted>",
                "claims": {"sub": "user-42"},
                "signature": {"length_bytes": 32, "sha256": "0" * 16},
                "parse_errors": [],
                "findings": [],
            }
        ],
        "jwks": [],
    }
    out = format_human(report)
    assert "alg=<redacted>" in out
    assert 'header: "<redacted>"' in out


def test_claim_key_control_characters_cannot_forge_lines(capsys):
    claims = {**clean_claims(), "weird\nkey": "value", "tab\tkey": "value"}
    code = main(["--now", str(NOW), make_token(claims=claims)])
    out = capsys.readouterr().out
    assert code == 0
    assert "weird?key:" in out
    assert "tab?key:" in out
    assert "\nkey:" not in out


@pytest.mark.parametrize("param", ["kid", "typ"])
def test_non_string_kid_and_typ_are_flagged(param, capsys):
    header = clean_header(**{param: 123})
    code = main(["--now", str(NOW), make_token(header=header)])
    out = capsys.readouterr().out
    assert code == 1
    assert "INVALID_HEADER_PARAM" in out


def _uint_b64(value, nbytes=None):
    length = nbytes or max(1, (value.bit_length() + 7) // 8)
    return b64url(value.to_bytes(length, "big"))


def _rsa_key(**overrides):
    key = {
        "kty": "RSA",
        "kid": "rsa-2024-01",
        "use": "sig",
        "alg": "RS256",
        "n": _uint_b64((1 << 2047) + 12345, 256),
        "e": _uint_b64(65537),
    }
    key.update(overrides)
    return key


def _run_jwks(tmp_path, capsys, keys):
    path = tmp_path / "jwks.json"
    path.write_text(json.dumps({"keys": keys}), encoding="utf-8")
    code = main(["--json", "--jwks-file", str(path)])
    payload = json.loads(capsys.readouterr().out)
    codes = [f["code"] for k in payload["jwks"][0]["keys"] for f in k["findings"]]
    return code, codes


def test_jwks_use_alg_contradiction_flagged(tmp_path, capsys):
    code, codes = _run_jwks(tmp_path, capsys, [_rsa_key(use="enc")])
    assert code == 1
    assert codes == ["JWKS_USE_ALG_MISMATCH"]

    code, codes = _run_jwks(tmp_path, capsys, [_rsa_key(use="sig", alg="RSA-OAEP")])
    assert code == 1
    assert codes == ["JWKS_USE_ALG_MISMATCH"]

    code, codes = _run_jwks(tmp_path, capsys, [_rsa_key()])
    assert code == 0
    assert codes == []


def test_jwks_okp_public_value_length_checked(tmp_path, capsys):
    short = {
        "kty": "OKP", "kid": "ok-1", "use": "sig", "alg": "EdDSA",
        "crv": "Ed25519", "x": b64url(b"x" * 8),
    }
    code, codes = _run_jwks(tmp_path, capsys, [short])
    assert code == 1
    assert codes == ["JWKS_OKP_X_INVALID"]

    good = {**short, "x": b64url(b"x" * 32)}
    code, codes = _run_jwks(tmp_path, capsys, [good])
    assert code == 0
    assert codes == []


def test_jwks_stdin_source_label_not_duplicated(monkeypatch, capsys):
    doc = json.dumps({"keys": [_rsa_key()]})
    monkeypatch.setattr("sys.stdin", io.StringIO(doc))
    assert main(["--jwks-file", "-"]) == 0
    out = capsys.readouterr().out
    assert "JWKS stdin: 1 key(s)" in out
    assert "JWKS stdin (JWKS)" not in out
