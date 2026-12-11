"""Second-review regressions: short/empty segments, detached payloads,
wrong-typed registered claims, overflow crashes, HAR label leaks."""

import hashlib
import hmac
import json

import pytest
from jwtfactory import (
    NOW,
    TEST_SECRET,
    b64url,
    clean_claims,
    clean_header,
    make_jwe,
    make_token,
)

from jwt_autopsy.checks import analyze_token
from jwt_autopsy.cli import main
from jwt_autopsy.har import extract_har_tokens
from jwt_autopsy.output import format_duration
from jwt_autopsy.parser import extract_candidates, parse_token


def findings_for(token, *, wordlist=None, now=NOW):
    record = parse_token(token, "test", 1)
    return record, analyze_token(record, now=now, wordlist=wordlist)


def codes_for(token, **kwargs):
    _record, found = findings_for(token, **kwargs)
    return {f.code: f for f in found}


def make_detached(*, secret=TEST_SECRET, crit=True, sign_message=None):
    header = {"alg": "HS256", "typ": "JWT", "kid": "key-2024-01", "b64": False}
    if crit:
        header["crit"] = ["b64"]
    head = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    external = '{"sub":"detached-user","exp":1800003600}'
    message = sign_message if sign_message is not None else f"{head}.{external}"
    sig = b64url(
        hmac.new(secret, message.encode("utf-8"), hashlib.sha256).digest()
    )
    return f"{head}..{sig}"


# --- extraction: short segments and detached payloads ---


def test_empty_claims_token_extracted_from_log_line():
    token = make_token(raw_claims="{}")
    values = [v for v, _s in extract_candidates(f"x {token} y", "f")]
    assert values == [token]
    record = parse_token(token, "t", 1)
    assert record.kind == "JWS"
    assert record.claims == {}


def test_short_header_and_list_claims_extracted_from_log_line():
    short_header = (
        "e30."
        + b64url(b'{"sub":"x","exp":1800003600}')
        + "."
        + b64url(b"x" * 32)
    )
    values = [v for v, _s in extract_candidates(f"x {short_header} y", "f")]
    assert values == [short_header]

    list_claims = make_token(raw_claims="[]")
    values = [v for v, _s in extract_candidates(f"x {list_claims} y", "f")]
    assert values == [list_claims]


def test_benign_dotted_prose_is_not_extracted():
    for text in (
        "release-1.2.3 shipped today",
        "see file.tar.gz in the archive",
        "version 10.20.30 build 7",
        "host example.com/path.txt here",
        "word..another word",
    ):
        assert extract_candidates(text, "f") == [], text


def test_detached_payload_token_arg_and_embedded():
    token = make_detached()
    record, found = findings_for(token)
    assert record.kind == "JWS"
    assert record.detached_payload is True
    assert record.claims is None
    assert record.parse_errors == []
    codes = {f.code for f in found}
    assert "DETACHED_PAYLOAD" in codes
    assert "MALFORMED_TOKEN" not in codes
    assert "MISSING_EXP" not in codes  # claims are external, not missing

    values = [v for v, _s in extract_candidates(f"x {token} y", "f")]
    assert values == [token]
    assert extract_candidates(token, "f")[0][0] == token


def test_detached_without_b64_crit_listing_flagged():
    token = make_detached(crit=False)
    finding = codes_for(token)["INVALID_B64_HEADER"]
    assert finding.severity == "medium"
    assert "crit" in finding.detail

    bad_type = make_token(header=clean_header(b64="false"))
    assert "INVALID_B64_HEADER" in codes_for(bad_type)


def test_empty_payload_without_b64_is_malformed_not_detached():
    token = make_detached()
    # Same shape but the header has no b64=false (plain HS256 header).
    plain_head = b64url(b'{"alg":"HS256","typ":"JWT"}')
    empty_tok = f"{plain_head}..{token.split('.')[2]}"
    record, found = findings_for(empty_tok)
    assert record.detached_payload is False
    assert record.kind == "malformed"
    assert [f.code for f in found] == ["MALFORMED_TOKEN"]


def test_unencoded_payload_parsed_as_raw_claims():
    header = {"alg": "HS256", "typ": "JWT", "crit": ["b64"], "b64": False}
    head = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    raw = '{"name":"snowman-\\u2603","sub":"raw-user","exp":1800003600}'
    sig = b64url(
        hmac.new(TEST_SECRET, f"{head}.{raw}".encode(), hashlib.sha256).digest()
    )
    record, _found = findings_for(f"{head}.{raw}.{sig}")
    assert record.kind == "JWS"
    assert record.parse_errors == []
    assert record.claims["sub"] == "raw-user"


def test_weak_secret_skipped_for_detached_but_checked_for_raw_unicode():
    weak = b"weak-raw-secret"
    # Detached: a signature over "header." alone must not match, because
    # the real signing input carries the external payload.
    isolated = make_detached(secret=weak, sign_message=None)
    # Re-sign over the bare header segment to build the discriminating case.
    head = isolated.split(".")[0]
    bare_sig = b64url(
        hmac.new(weak, f"{head}.".encode(), hashlib.sha256).digest()
    )
    detached_bare = f"{head}..{bare_sig}"
    assert "WEAK_HMAC_SECRET" not in codes_for(detached_bare, wordlist=[weak])

    # Raw unencoded payload with a unicode character: signing input is
    # UTF-8, and the weak secret must be found without raising.
    header = {"alg": "HS256", "crit": ["b64"], "b64": False}
    rhead = b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    raw = '{"name":"☃","exp":1800003600}'
    rsig = b64url(
        hmac.new(weak, f"{rhead}.{raw}".encode(), hashlib.sha256).digest()
    )
    found = codes_for(f"{rhead}.{raw}.{rsig}", wordlist=[weak])
    assert found["WEAK_HMAC_SECRET"].severity == "critical"


# --- wrong-typed registered claims ---


@pytest.mark.parametrize(
    "claims",
    [
        clean_claims(iss=123),
        clean_claims(iss=None),
        clean_claims(sub=["user-42"]),
        clean_claims(sub=True),
        clean_claims(jti=42),
        clean_claims(aud=123),
        clean_claims(aud=["api", 42]),
        clean_claims(aud={"api": 1}),
    ],
)
def test_wrong_typed_registered_claims_flagged_low(claims):
    finding = codes_for(make_token(claims=claims))["INVALID_REGISTERED_CLAIM"]
    assert finding.severity == "low"


def test_wrong_typed_registered_claims_merge_into_one_finding():
    claims = clean_claims(iss=123, sub=7, aud=["api", 9])
    _record, found = findings_for(make_token(claims=claims))
    hits = [f for f in found if f.code == "INVALID_REGISTERED_CLAIM"]
    assert len(hits) == 1
    for name in ("iss", "sub", "aud[1]"):
        assert name in hits[0].detail


def test_valid_registered_claim_shapes_stay_clean():
    assert "INVALID_REGISTERED_CLAIM" not in codes_for(
        make_token(claims=clean_claims(aud=["api", "api2"]))
    )
    assert codes_for(make_token(claims=clean_claims(aud=["api", "api2"]))) == {}


# --- lifetime invariants and overflow safety ---


def test_nbf_after_exp_is_invalid_lifetime():
    claims = clean_claims(iat=NOW - 600, nbf=NOW + 10000, exp=NOW + 3600)
    codes = codes_for(make_token(claims=claims))
    finding = codes["INVALID_LIFETIME"]
    assert finding.severity == "medium"
    assert "nbf" in finding.detail


def test_invalid_lifetime_merges_exp_and_nbf_problems():
    claims = clean_claims(iat=NOW + 100, nbf=NOW + 200, exp=NOW)
    _record, found = findings_for(make_token(claims=claims))
    hits = [f for f in found if f.code == "INVALID_LIFETIME"]
    assert len(hits) == 1


@pytest.mark.parametrize(
    "raw,code",
    [
        ('{"exp":1e308,"iat":-1e308}', "LONG_LIVED"),
        ('{"exp":-1e308,"iat":1e308}', "INVALID_LIFETIME"),
    ],
)
def test_extreme_finite_lifetimes_do_not_raise(raw, code):
    _record, found = findings_for(make_token(raw_claims=raw))
    assert code in {f.code for f in found}


def test_format_duration_shows_second_component_and_survives_inf():
    assert format_duration(4200) == "1h 10m"
    assert format_duration(5400) == "1h 30m"
    assert format_duration(61) == "1m 1s"
    assert format_duration(90000) == "1d 1h"
    assert format_duration(float("inf")) == "inf"


# --- JWE invariants ---


def test_ecdh_es_direct_empty_encrypted_key_is_clean_dir_nonempty_flagged():
    parts = make_jwe({"alg": "ECDH-ES"}).split(".")
    parts[1] = ""
    assert "JWE_SEGMENT_INVALID" not in codes_for(".".join(parts))

    parts = make_jwe({"alg": "dir"}).split(".")
    assert "JWE_SEGMENT_INVALID" in codes_for(".".join(parts))

    parts = make_jwe({"alg": "ECDH-ES"}).split(".")
    assert "JWE_SEGMENT_INVALID" in codes_for(".".join(parts))

    parts = make_jwe({"alg": "ECDH-ES+A128KW"}).split(".")
    parts[1] = ""
    assert "JWE_SEGMENT_INVALID" in codes_for(".".join(parts))


def test_jwe_zip_must_be_def():
    assert "UNEXPECTED_ZIP" not in codes_for(make_jwe({"zip": "DEF"}))
    assert "UNEXPECTED_ZIP" not in codes_for(make_jwe())
    finding = codes_for(make_jwe({"zip": "BOGUS"}))["UNEXPECTED_ZIP"]
    assert finding.severity == "medium"


# --- HAR extraction and label leaks ---


def _har(entries):
    return json.dumps({"log": {"entries": entries}})


def test_har_redirect_url_scanned():
    token = make_token()
    doc = _har([{
        "request": {
            "method": "GET",
            "url": "https://api.example.test/start",
            "headers": [],
            "cookies": [],
        },
        "response": {
            "status": 302,
            "headers": [],
            "cookies": [],
            "redirectURL": f"https://api.example.test/cb?access_token={token}",
            "content": {"text": ""},
        },
    }])
    assert [v for v, _s in extract_har_tokens(doc, "x.har")] == [token]


def test_har_short_claims_and_detached_tokens_extracted():
    empty_claims = make_token(raw_claims="{}")
    detached = make_detached()
    url = f"https://api.example.test/cb?access_token={empty_claims}"
    doc = _har([{
        "request": {
            "method": "GET",
            "url": url,
            "headers": [
                {"name": "Authorization", "value": f"Bearer {empty_claims}"},
                {"name": "X-Detached", "value": detached},
            ],
            "cookies": [],
        }
    }])
    values = [v for v, _s in extract_har_tokens(doc, "x.har")]
    assert empty_claims in values
    assert detached in values


def test_har_source_label_redacts_short_claims_token_in_path():
    token = make_token(raw_claims="{}")
    doc = _har([{
        "request": {
            "method": "GET",
            "url": f"https://api.example.test/reset/{token}",
            "headers": [],
            "cookies": [],
        }
    }])
    found = extract_har_tokens(doc, "x.har")
    assert [v for v, _s in found] == [token]
    assert token not in found[0][1]
    assert "<token>" in found[0][1]


def test_har_method_and_newline_label_leaks_closed():
    token = make_token()
    doc = _har([{
        "request": {
            "method": token,
            "url": "https://api.example.test/a%0AFORGED%20line",
            "headers": [{"name": "Authorization", "value": f"Bearer {token}"}],
            "cookies": [],
        }
    }])
    found = extract_har_tokens(doc, "x.har")
    assert found
    source = found[0][1]
    assert token not in source
    assert "<token>" in source
    assert "\n" not in source
    assert "\r" not in source


# --- CLI robustness ---


def test_cli_surrogate_argument_is_malformed_not_traceback(capsys):
    assert main(["\udcff.\udcff.\udcff"]) == 1
    assert "MALFORMED_TOKEN" in capsys.readouterr().out


def test_cli_overflow_lifetime_json_stays_valid(capsys):
    token = make_token(raw_claims='{"exp":1e308,"iat":-1e308}')
    assert main(["--json", "--now", str(NOW), token]) == 1
    payload = json.loads(capsys.readouterr().out)
    codes = [f["code"] for f in payload["tokens"][0]["findings"]]
    assert "LONG_LIVED" in codes
    assert payload["summary"]["lifetimes_seconds"] == {"count": 0}


def test_cli_kid_newline_cannot_forge_report_lines(capsys):
    token = make_token(header=clean_header(kid="k1\nFAKE LINE admin=1"))
    assert main(["--now", str(NOW), token]) == 0
    out = capsys.readouterr().out
    assert "\nFAKE LINE admin=1\n" not in out
    assert "kid=k1?FAKE LINE admin=1" in out


def test_cli_detached_token_report_and_json(capsys):
    token = make_detached()
    assert main(["--now", str(NOW), token]) == 1
    out = capsys.readouterr().out
    assert "DETACHED_PAYLOAD" in out
    assert "claims: <detached (RFC 7797), not in token>" in out
    assert "MALFORMED_TOKEN" not in out

    assert main(["--json", "--now", str(NOW), token]) == 1
    payload = json.loads(capsys.readouterr().out)
    entry = payload["tokens"][0]
    assert entry["detached_payload"] is True
    assert entry["kind"] == "JWS"
    assert entry["claims"] is None
