"""JWKS file audit, nested encoded claims, verdict line, and demo."""

import base64
import gzip
import io
import json
import zlib

from jwtfactory import NOW, b64url, clean_claims, make_token

from jwt_autopsy.cli import main


def _uint_b64(value: int, nbytes: int | None = None) -> str:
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


def _write_jwks(tmp_path, keys):
    path = tmp_path / "jwks.json"
    path.write_text(json.dumps({"keys": keys}), encoding="utf-8")
    return path


def _codes(payload):
    return [f["code"] for k in payload["jwks"][0]["keys"] for f in k["findings"]]


def test_jwks_clean_rsa_key_exit_zero_and_values_hidden(tmp_path, capsys):
    key = _rsa_key()
    path = _write_jwks(tmp_path, [key])
    code = main(["--json", "--jwks-file", str(path)])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert code == 0
    assert _codes(payload) == []
    assert key["n"] not in out
    assert key["e"] not in out
    assert payload["summary"]["jwks_keys"] == 1


def test_jwks_private_material_is_critical_and_hidden(tmp_path, capsys):
    secret_d = _uint_b64(987654321)
    path = _write_jwks(tmp_path, [_rsa_key(d=secret_d)])
    code = main(["--jwks-file", str(path)])
    out = capsys.readouterr().out
    assert code == 1
    assert "JWKS_PRIVATE_KEY" in out
    assert "[CRITICAL]" in out
    assert secret_d not in out


def test_jwks_duplicate_kid_small_rsa_and_e_one(tmp_path, capsys):
    small = _rsa_key(n=_uint_b64((1 << 1023) + 7, 128), e=_uint_b64(1))
    path = _write_jwks(tmp_path, [small, _rsa_key()])
    code = main(["--json", "--jwks-file", str(path)])
    payload = json.loads(capsys.readouterr().out)
    codes = _codes(payload)
    assert code == 1
    assert "JWKS_DUPLICATE_KID" in codes
    assert "JWKS_RSA_TOO_SMALL" in codes
    assert "JWKS_RSA_E_ONE" in codes


def test_jwks_ec_coord_length_and_alg_mismatch(tmp_path, capsys):
    key = {
        "kty": "EC",
        "kid": "ec-1",
        "use": "sig",
        "alg": "RS256",
        "crv": "P-256",
        "x": b64url(b"x" * 16),
        "y": b64url(b"y" * 32),
    }
    path = _write_jwks(tmp_path, [key])
    code = main(["--json", "--jwks-file", str(path)])
    payload = json.loads(capsys.readouterr().out)
    codes = _codes(payload)
    assert code == 1
    assert "JWKS_EC_COORD_INVALID" in codes
    assert "JWKS_ALG_KTY_MISMATCH" in codes


def test_jwks_missing_kid_and_malformed_file(tmp_path, capsys):
    key = _rsa_key()
    del key["kid"]
    path = _write_jwks(tmp_path, [key])
    assert main(["--json", "--jwks-file", str(path)]) == 1
    assert "JWKS_MISSING_KID" in capsys.readouterr().out

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["--jwks-file", str(bad)]) == 2
    assert "error" in capsys.readouterr().err


def test_jwks_overlong_integer_is_reported_as_invalid_json(tmp_path, capsys):
    # json raises a bare ValueError for integers over sys.get_int_max_str_digits().
    bad = tmp_path / "big.json"
    bad.write_text('{"keys": [{"kty": "RSA", "e": ' + "1" * 5000 + "}]}", encoding="utf-8")
    assert main(["--jwks-file", str(bad)]) == 2
    assert "is not valid JSON" in capsys.readouterr().err


def test_jwks_stdin_alone_and_stdin_conflict(monkeypatch, capsys):
    doc = json.dumps({"keys": [_rsa_key()]})
    monkeypatch.setattr("sys.stdin", io.StringIO(doc))
    assert main(["--jwks-file", "-"]) == 0
    assert "JWKS stdin: 1 key(s)" in capsys.readouterr().out

    monkeypatch.setattr("sys.stdin", io.StringIO(doc))
    assert main(["--jwks-file", "-", "--stdin"]) == 2
    assert "stdin can supply either" in capsys.readouterr().err


def _nested_value(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_nested_pickle_gzip_zlib_and_php_claims(capsys):
    cases = {
        "pickle": b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00\x8c\x04demo\x94.",
        "gzip": gzip.compress(b"synthetic demo payload"),
        "zlib": zlib.compress(b"synthetic demo payload"),
        "php": b'a:1:{s:4:"role";s:5:"admin";}',
        "java": b"\xac\xed\x00\x05sr\x00\x08demo",
    }
    for name, raw in cases.items():
        token = make_token(claims=clean_claims(blob=_nested_value(raw)))
        code = main(["--now", str(NOW), token])
        out = capsys.readouterr().out
        assert code == 1, name
        assert "NESTED_ENCODED_CLAIM" in out, name
        assert _nested_value(raw)[:24] not in out or "blob:" not in out


def test_nested_benign_long_base64_does_not_fire(capsys):
    gibberish = _nested_value(bytes(range(48)))
    token = make_token(claims=clean_claims(blob=gibberish, note="short"))
    code = main(["--now", str(NOW), "--json", token])
    payload = json.loads(capsys.readouterr().out)
    codes = [f["code"] for f in payload["tokens"][0]["findings"]]
    assert "NESTED_ENCODED_CLAIM" not in codes
    assert code == 0


def test_verdict_line_first_clean_and_dirty(capsys):
    assert main(["--now", str(NOW), make_token()]) == 0
    first = capsys.readouterr().out.splitlines()[0]
    assert first.startswith("Verdict: clean")

    token = make_token(claims=clean_claims(password="invented-demo-value"))
    assert main(["--now", str(NOW), token]) == 1
    out = capsys.readouterr().out
    assert out.splitlines()[0].startswith("Verdict: 1 finding needs your attention")
    assert "Next step:" in out


def test_jwks_ec_alg_curve_mismatch_and_match(tmp_path, capsys):
    mismatched = {
        "kty": "EC", "kid": "ec-1", "use": "sig", "alg": "ES256",
        "crv": "P-384", "x": b64url(b"x" * 48), "y": b64url(b"y" * 48),
    }
    path = _write_jwks(tmp_path, [mismatched])
    assert main(["--json", "--jwks-file", str(path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    findings = payload["jwks"][0]["keys"][0]["findings"]
    assert [f["code"] for f in findings] == ["JWKS_ALG_KTY_MISMATCH"]
    assert findings[0]["severity"] == "medium"

    matched = {
        **mismatched, "crv": "P-256",
        "x": b64url(b"x" * 32), "y": b64url(b"y" * 32),
    }
    path = _write_jwks(tmp_path, [matched])
    assert main(["--json", "--jwks-file", str(path)]) == 0
    assert _codes(json.loads(capsys.readouterr().out)) == []


def test_jwks_okp_eddsa_curve_mismatch_and_matches(tmp_path, capsys):
    mismatched = {
        "kty": "OKP", "kid": "ok-1", "use": "sig", "alg": "EdDSA",
        "crv": "X25519", "x": b64url(b"x" * 32),
    }
    path = _write_jwks(tmp_path, [mismatched])
    assert main(["--json", "--jwks-file", str(path)]) == 1
    assert "JWKS_ALG_KTY_MISMATCH" in _codes(json.loads(capsys.readouterr().out))

    for crv, size in (("Ed25519", 32), ("Ed448", 57)):
        good = {**mismatched, "crv": crv, "x": b64url(b"x" * size)}
        path = _write_jwks(tmp_path, [good])
        assert main(["--json", "--jwks-file", str(path)]) == 0, crv
        assert _codes(json.loads(capsys.readouterr().out)) == [], crv


def test_jwks_empty_kid_is_missing_and_counts_as_duplicate(tmp_path, capsys):
    path = _write_jwks(tmp_path, [_rsa_key(kid="")])
    assert main(["--json", "--jwks-file", str(path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    findings = payload["jwks"][0]["keys"][0]["findings"]
    assert [(f["code"], f["severity"]) for f in findings] == [
        ("JWKS_MISSING_KID", "low")
    ]

    path = _write_jwks(tmp_path, [_rsa_key(kid=""), _rsa_key(kid="")])
    assert main(["--json", "--jwks-file", str(path)]) == 1
    codes = _codes(json.loads(capsys.readouterr().out))
    assert "JWKS_MISSING_KID" in codes
    assert "JWKS_DUPLICATE_KID" in codes


def test_jwks_rsa_even_modulus_flagged(tmp_path, capsys):
    even = _rsa_key(n=_uint_b64((1 << 2047) + 12346, 256))
    path = _write_jwks(tmp_path, [even])
    assert main(["--json", "--jwks-file", str(path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    findings = payload["jwks"][0]["keys"][0]["findings"]
    assert [(f["code"], f["severity"]) for f in findings] == [
        ("JWKS_RSA_N_EVEN", "medium")
    ]
    assert _codes(payload) == ["JWKS_RSA_N_EVEN"]

    path = _write_jwks(tmp_path, [_rsa_key()])
    assert main(["--json", "--jwks-file", str(path)]) == 0
    assert _codes(json.loads(capsys.readouterr().out)) == []


def test_demo_runs_without_input(capsys):
    code = main(["--now", str(NOW), "--demo"])
    out = capsys.readouterr().out
    assert code == 1
    assert out.splitlines()[0].startswith("Verdict:")
    assert "SENSITIVE_CLAIM" in out
    assert "NESTED_ENCODED_CLAIM" in out
    assert "demo-invented-value" not in out
