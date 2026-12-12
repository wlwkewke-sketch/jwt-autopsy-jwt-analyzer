"""Parser tests: decoding, JWE shape, malformed input, text extraction."""

import pytest
from jwtfactory import NOW, b64url, clean_claims, make_jwe, make_token

from jwt_autopsy.parser import (
    decode_segment,
    extract_candidates,
    parse_token,
    strip_bearer,
)


def test_valid_token_roundtrip():
    token = make_token()
    record = parse_token(token, "test:1", 1)
    assert record.kind == "JWS"
    assert record.parse_errors == []
    assert record.header["alg"] == "HS256"
    assert record.claims["sub"] == "user-42"
    assert len(record.signature) == 32


def test_missing_padding_and_unicode_claims():
    token = make_token(claims=clean_claims(name="Jürgen ☃", note="café"))
    assert "=" not in token
    record = parse_token(token, "test:1", 1)
    assert record.parse_errors == []
    assert record.claims["name"] == "Jürgen ☃"


def test_jwe_parses_header_only():
    record = parse_token(make_jwe(), "test:1", 1)
    assert record.kind == "JWE"
    assert record.header["enc"] == "A256GCM"
    assert record.claims is None
    assert record.parse_errors == []


def test_wrong_segment_counts_are_malformed():
    for token in ("onlyone", "two.parts", "a.b.c.d", "a.b.c.d.e.f"):
        record = parse_token(token, "test:1", 1)
        assert record.kind == "malformed", token
        assert record.parse_errors, token


def test_bad_base64_and_bad_json_reported():
    record = parse_token("!!!not-base64!!!.e30.signature", "test:1", 1)
    assert record.header is None
    assert record.kind == "malformed"
    assert any("header" in error for error in record.parse_errors)

    not_json = b64url(b"this is not json") + "." + b64url(b"{}") + ".sig"
    record = parse_token(not_json, "test:1", 1)
    assert any("not valid JSON" in error for error in record.parse_errors)


def test_non_object_header_rejected():
    head = b64url(b'["HS256"]')
    body = b64url(b'{"sub": "x"}')
    record = parse_token(f"{head}.{body}.sig", "test:1", 1)
    assert record.header is None
    assert any("not a JSON object" in error for error in record.parse_errors)


def test_null_header_is_malformed_not_missing_alg():
    from jwt_autopsy.checks import analyze_token

    record = parse_token(make_token(raw_header="null"), "test:1", 1)
    assert record.kind == "malformed"
    assert record.header is None
    assert any("header is not a JSON object" in e for e in record.parse_errors)
    assert [f.code for f in analyze_token(record, now=NOW)] == ["MALFORMED_TOKEN"]


def test_null_payload_decodes_but_is_not_an_object():
    record = parse_token(make_token(raw_claims="null"), "test:1", 1)
    assert record.kind == "JWS"
    assert record.parse_errors == []
    assert record.claims is None
    assert record.claims_decoded is True
    assert record.detached_payload is False


def test_duplicate_keys_detected_in_payload_and_header():
    dup_claims = '{"sub": "first", "sub": "second", "exp": 9999999999}'
    record = parse_token(make_token(raw_claims=dup_claims), "test:1", 1)
    assert record.claims_dupes == ["sub"]
    assert record.claims["sub"] == "second"  # last wins, like most parsers

    dup_header = '{"alg": "HS256", "alg": "HS256", "typ": "JWT"}'
    record = parse_token(make_token(raw_header=dup_header), "test:1", 1)
    assert record.header_dupes == ["alg"]


def test_empty_signature_segment_decodes_to_empty():
    token = make_token(signature_segment="")
    assert token.endswith(".")
    record = parse_token(token, "test:1", 1)
    assert record.signature == b""
    assert record.parse_errors == []


def test_strip_bearer_prefix():
    assert strip_bearer("Bearer abc.def.ghi") == "abc.def.ghi"
    assert strip_bearer("bearer abc") == "abc"
    assert strip_bearer("abc") == "abc"
    assert strip_bearer("BearerX abc") == "BearerX abc"


def test_extract_candidates_from_log_lines():
    token = make_token()
    text = (
        f"2024-01-01 INFO Authorization: Bearer {token} done\n"
        "nothing here\n"
        f"{token}\n"
        "two.parts\n"
    )
    found = extract_candidates(text, "log.txt")
    values = [value for value, _source in found]
    assert values[0] == token
    assert token in values
    assert "two.parts" in values  # token-shaped line kept for malformed reporting
    assert found[0][1] == "log.txt:1"


def test_unicode_and_truncated_tokens_are_malformed_without_raising():
    from jwt_autopsy.checks import analyze_token

    for token in ("☃.☃.☃", "", "garbage.token.here", make_token()[:-10]):
        record = parse_token(token, "test:1", 1)
        assert record.kind == "malformed", token
        found = analyze_token(record, now=NOW)
        assert [f.code for f in found] == ["MALFORMED_TOKEN"]


def test_deeply_nested_claims_do_not_raise():
    from jwt_autopsy.checks import analyze_token

    raw = '{"x":' * 2000 + "1" + "}" * 2000
    record = parse_token(make_token(raw_claims=raw), "test:1", 1)
    found = analyze_token(record, now=NOW)  # must not raise
    assert isinstance(found, list)


def test_oversize_token_rejected_by_parser_limit():
    record = parse_token("a" * 1_000_001, "test:1", 1)
    assert record.kind == "malformed"
    assert any("parser limit" in error for error in record.parse_errors)


def test_extract_handles_crlf_and_percent_encoded_tokens():
    token = make_token()
    encoded = token.replace(".", "%2E")
    text = f"{token}\r\nnext ?t={encoded} end\r\n"
    values = [value for value, _source in extract_candidates(text, "x.log")]
    assert values.count(token) == 2


def test_fingerprint_stable_and_token_sensitive():
    first = parse_token(make_token(), "s", 1)
    same = parse_token(make_token(), "s", 2)
    other = parse_token(make_token(claims=clean_claims(sub="user-7")), "s", 3)
    assert first.fingerprint == same.fingerprint
    assert first.fingerprint != other.fingerprint
    assert len(first.fingerprint) == 16
    _ = NOW


def _padded(token):
    return ".".join(seg + "=" * (-len(seg) % 4) for seg in token.split("."))


def test_padded_segments_parse_and_are_extracted_from_text():
    padded = _padded(make_token())
    record = parse_token(padded, "test:1", 1)
    assert record.kind == "JWS"
    assert record.parse_errors == []
    assert record.signature == parse_token(make_token(), "test:1", 1).signature
    values = [value for value, _s in extract_candidates(f"x {padded} y", "f")]
    assert values == [padded]


def test_decode_segment_rejects_standard_base64_alphabet():
    assert decode_segment("YWI") == b"ab"
    assert decode_segment("YWI=") == b"ab"
    with pytest.raises(ValueError):
        decode_segment("ab+cd")
    with pytest.raises(ValueError):
        decode_segment("ab/cd")
    with pytest.raises(ValueError):
        decode_segment("abcde")  # length 5 == 1 mod 4 can never decode

    from jwt_autopsy.checks import analyze_token

    head, body, _sig = make_token().split(".")
    record = parse_token(f"{head}.{body}.ab+cd/ef", "test", 1)
    assert record.kind == "malformed"
    assert [f.code for f in analyze_token(record, now=NOW)] == ["MALFORMED_TOKEN"]


def test_huge_and_nonstandard_json_numbers_are_one_malformed_finding():
    from jwt_autopsy.checks import analyze_token

    for raw in (
        '{"exp":' + "1" * 5000 + "}",
        '{"exp": NaN}',
        '{"custom": Infinity}',
        '{"custom": -Infinity}',
    ):
        record = parse_token(make_token(raw_claims=raw), "test:1", 1)
        assert record.kind == "malformed", raw[:30]
        found = analyze_token(record, now=NOW)
        assert [f.code for f in found] == ["MALFORMED_TOKEN"], raw[:30]


def test_jwe_with_empty_segments_extracted_verbatim_not_truncated():
    parts = make_jwe().split(".")
    parts[1] = ""  # 'dir': empty encrypted-key segment
    dir_token = ".".join(parts)
    values = [v for v, _s in extract_candidates(f"x {dir_token} y", "f")]
    assert values == [dir_token]

    parts = make_jwe().split(".")
    parts[3] = ""  # empty ciphertext segment
    empty_ct = ".".join(parts)
    values = [v for v, _s in extract_candidates(f"x {empty_ct} y", "f")]
    assert values == [empty_ct]


def test_embedded_segment_count_mismatch_is_not_a_truncated_token():
    token = make_token()
    # Four segments in a log line: the leading JWS must not be harvested
    # as if the extra segment were not there.
    assert extract_candidates(f"x {token}.extra y", "f") == []
    assert extract_candidates(f"x {token}.a.b.c y", "f") == []
    # A lone oversegmented line is kept whole and reported malformed.
    six = f"{token}.a.b.c"
    values = [v for v, _s in extract_candidates(six, "f")]
    assert values == [six]
    assert parse_token(six, "f:1", 1).kind == "malformed"


def test_percent_escape_elsewhere_on_line_does_not_duplicate_token():
    token = make_token()
    values = [
        v for v, _s in extract_candidates(f"x ?t={token}&q=%20 y", "f")
    ]
    assert values == [token]
    # A plain occurrence plus a percent-encoded one are two occurrences.
    encoded = token.replace(".", "%2E")
    values = [
        v for v, _s in extract_candidates(f"?t={token}&u={encoded}", "f")
    ]
    assert values == [token, token]
