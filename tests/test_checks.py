"""Rule tests: every finding code, positive and negative cases."""

import time

import pytest
from jwtfactory import NOW, TEST_SECRET, b64url, clean_claims, clean_header, make_jwe, make_token

from jwt_autopsy.checks import (
    analyze_token,
    apply_collection_checks,
    check_weak_secret,
    to_epoch,
)
from jwt_autopsy.parser import parse_token


def findings_for(token, *, wordlist=None, now=NOW):
    record = parse_token(token, "test", 1)
    return {
        f.code: f
        for f in analyze_token(record, now=now, wordlist=wordlist)
    }


def codes_for(token, **kwargs):
    return set(findings_for(token, **kwargs))


def test_clean_token_has_no_findings():
    assert findings_for(make_token()) == {}


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE", "NoNe"])
def test_alg_none_variants_are_critical(alg):
    token = make_token(header=clean_header(alg=alg), signature_segment="")
    finding = findings_for(token)["ALG_NONE"]
    assert finding.severity == "critical"
    assert "Fix" not in finding.detail and finding.remediation


def test_alg_none_not_raised_for_signed_token():
    assert "ALG_NONE" not in codes_for(make_token())


def test_missing_and_blank_alg():
    for header in ({"typ": "JWT"}, clean_header(alg=""), clean_header(alg=123)):
        finding = findings_for(make_token(header=header))["ALG_MISSING"]
        assert finding.severity == "high"


@pytest.mark.parametrize(
    "alg,canonical", [("hs256", "HS256"), ("Rs256", "RS256"), ("eddsa", "EdDSA")]
)
def test_noncanonical_alg_casing(alg, canonical):
    token = make_token(header=clean_header(alg=alg))
    finding = findings_for(token)["ALG_NONSTANDARD_CASE"]
    assert finding.severity == "medium"
    assert canonical in finding.detail


def test_canonical_algs_do_not_trip_casing_rule():
    for alg in ("HS256", "HS512", "RS256", "PS384", "ES256", "EdDSA"):
        assert "ALG_NONSTANDARD_CASE" not in codes_for(
            make_token(header=clean_header(alg=alg))
        ), alg


def test_unknown_alg_flagged():
    finding = findings_for(make_token(header=clean_header(alg="HS999")))["UNEXPECTED_ALG"]
    assert finding.severity == "medium"
    assert "UNEXPECTED_ALG" not in codes_for(make_token())


def test_empty_signature_with_hmac_alg():
    token = make_token(signature_segment="")
    finding = findings_for(token)["EMPTY_SIGNATURE"]
    assert finding.severity == "high"
    assert "EMPTY_SIGNATURE" not in codes_for(make_token())


def test_missing_exp():
    claims = clean_claims()
    del claims["exp"]
    finding = findings_for(make_token(claims=claims))["MISSING_EXP"]
    assert finding.severity == "high"
    assert "MISSING_EXP" not in codes_for(make_token())


def test_long_lived_tiers():
    two_days = clean_claims(iat=NOW, exp=NOW + 2 * 86400)
    finding = findings_for(make_token(claims=two_days))["LONG_LIVED"]
    assert finding.severity == "medium"

    ninety_days = clean_claims(iat=NOW, exp=NOW + 90 * 86400)
    finding = findings_for(make_token(claims=ninety_days))["LONG_LIVED"]
    assert finding.severity == "high"

    short = clean_claims(iat=NOW, exp=NOW + 3600)
    assert "LONG_LIVED" not in codes_for(make_token(claims=short))


def test_far_future_exp_without_iat():
    claims = clean_claims(exp=NOW + 800 * 86400)
    del claims["iat"]
    assert "LONG_LIVED" in codes_for(make_token(claims=claims))


def test_exp_not_after_iat():
    claims = clean_claims(iat=NOW + 100, exp=NOW)
    assert codes_for(make_token(claims=claims)) >= {"INVALID_LIFETIME"}


def test_expired_and_not_yet_valid():
    expired = clean_claims(iat=NOW - 7200, nbf=NOW - 7200, exp=NOW - 3600)
    assert findings_for(make_token(claims=expired))["EXPIRED_TOKEN"].severity == "info"

    future = clean_claims(nbf=NOW + 3600)
    assert "NOT_YET_VALID" in codes_for(make_token(claims=future))
    assert "NOT_YET_VALID" not in codes_for(make_token())


def test_non_numeric_exp():
    claims = clean_claims(exp="next-tuesday")
    assert "INVALID_TIME_CLAIM" in codes_for(make_token(claims=claims))


def test_string_exp_is_not_a_numeric_date():
    # RFC 7519 NumericDate is a JSON number; a numeric string is invalid.
    claims = clean_claims(exp=str(NOW + 3600))
    codes = codes_for(make_token(claims=claims))
    assert "INVALID_TIME_CLAIM" in codes
    assert "MISSING_EXP" not in codes
    assert "EXPIRED_TOKEN" not in codes


@pytest.mark.parametrize(
    "kid",
    ["../../etc/passwd", "..\\windows\\keys", "/var/keys/a.pem", "a/b", "%2e%2e%2fetc%2fpasswd"],
)
def test_kid_path_traversal(kid):
    token = make_token(header=clean_header(kid=kid))
    assert "KID_PATH_TRAVERSAL" in codes_for(token)


@pytest.mark.parametrize("kid", ["key-2024-01", "2024.05.release", "abcDEF123_-"])
def test_kid_clean_values(kid):
    token = make_token(header=clean_header(kid=kid))
    codes = codes_for(token)
    assert "KID_PATH_TRAVERSAL" not in codes
    assert "KID_SQL_SHAPE" not in codes


@pytest.mark.parametrize(
    "kid",
    ["1' OR '1'='1", "x; DROP TABLE users", "a--b", "key /* comment */", 'say "hi"'],
)
def test_kid_sql_shape(kid):
    token = make_token(header=clean_header(kid=kid))
    assert "KID_SQL_SHAPE" in codes_for(token)


@pytest.mark.parametrize(
    "param,code",
    [("jku", "JKU_HEADER"), ("x5u", "X5U_HEADER"), ("jwk", "JWK_HEADER")],
)
def test_external_key_header_params(param, code):
    value = (
        {"kty": "RSA", "n": "abc", "e": "AQAB"}
        if param == "jwk"
        else "https://keys.example.test/jwks.json"
    )
    token = make_token(header=clean_header(**{param: value}))
    finding = findings_for(token)[code]
    assert finding.severity == "high"


def test_x5c_and_crit_are_info():
    # crit must name a non-standard header parameter that is present.
    token = make_token(header=clean_header(x5c=["MIIB"], crit=["exp"], exp=NOW))
    codes = codes_for(token)
    assert codes >= {"X5C_EMBEDDED", "CRIT_HEADER"}
    assert "CRIT_HEADER_INVALID" not in codes
    assert "X5C_EMBEDDED" not in codes_for(make_token())


@pytest.mark.parametrize(
    "crit",
    [[], "exp", ["alg"], ["missing-param"], ["exp", "exp"], [123]],
)
def test_invalid_crit_flagged(crit):
    token = make_token(header=clean_header(crit=crit, exp=NOW))
    finding = findings_for(token)["CRIT_HEADER_INVALID"]
    assert finding.severity == "medium"


def test_sensitive_claim_names():
    claims = clean_claims(password="hunter2-secret-value")
    finding = findings_for(make_token(claims=claims))["SENSITIVE_CLAIM"]
    assert finding.severity == "high"
    assert "password" in finding.detail
    assert "hunter2-secret-value" not in finding.detail


def test_sensitive_claim_nested_and_camelcase():
    claims = clean_claims(user={"dbPassword": "x", "api_key": "y", "passport": "p"})
    token = make_token(claims=claims)
    record = parse_token(token, "test", 1)
    found = analyze_token(record, now=NOW)
    sensitive = [f for f in found if f.code == "SENSITIVE_CLAIM"]
    assert len(sensitive) == 1  # merged: one finding lists every path
    assert "user.dbPassword" in sensitive[0].detail
    assert "user.api_key" in sensitive[0].detail
    assert "user.passport" not in sensitive[0].detail
    assert sensitive[0].severity == "high"


def test_sensitive_name_negatives():
    claims = clean_claims(passport="P123", token_version=2, secretary="general")
    token = make_token(claims=claims)
    assert "SENSITIVE_CLAIM" not in codes_for(token)


def test_duplicate_keys_finding():
    token = make_token(raw_claims='{"sub": "a", "sub": "b", "exp": 9999999999, '
                                   '"iat": 1, "iss": "https://issuer.example.test"}')
    finding = findings_for(token)["DUPLICATE_KEYS"]
    assert finding.severity == "medium"
    assert "sub" in finding.detail


def test_claims_not_object():
    token = make_token(raw_claims='["not", "an", "object"]')
    assert "CLAIMS_NOT_OBJECT" in codes_for(token)


def test_null_claims_payload_is_claims_not_object():
    finding = findings_for(make_token(raw_claims="null"))["CLAIMS_NOT_OBJECT"]
    assert finding.severity == "medium"
    assert "null" in finding.detail


def test_exp_equal_to_now_is_expired():
    # RFC 7519 section 4.1.4: the current time must be before exp.
    at_boundary = clean_claims(iat=NOW - 3600, nbf=NOW - 3600, exp=NOW)
    finding = findings_for(make_token(claims=at_boundary))["EXPIRED_TOKEN"]
    assert finding.severity == "info"
    just_after = clean_claims(iat=NOW - 3600, nbf=NOW - 3600, exp=NOW + 1)
    assert "EXPIRED_TOKEN" not in codes_for(make_token(claims=just_after))


def test_malformed_token_finding():
    assert "MALFORMED_TOKEN" in codes_for("not-a-jwt")


def test_garbage_token_is_single_root_finding_not_valid_jws():
    record = parse_token("garbage.token.here", "test", 1)
    assert record.kind == "malformed"
    found = analyze_token(record, now=NOW)
    assert [f.code for f in found] == ["MALFORMED_TOKEN"]
    assert "ALG_MISSING" not in {f.code for f in found}


def test_jwe_info_and_header_checks_still_apply():
    token = make_jwe({"jku": "https://keys.example.test/jwks.json"})
    codes = codes_for(token)
    assert codes >= {"JWE_ENCRYPTED_CLAIMS", "JKU_HEADER"}
    assert "JWE_ENCRYPTED_CLAIMS" not in codes_for(make_token())
    # RSA-OAEP-256 is a normal JWE alg; it must not trip the JWS alg rule.
    assert "UNEXPECTED_ALG" not in codes


def test_jwe_unknown_alg_flagged():
    token = make_jwe({"alg": "NOPE-1"})
    assert "UNEXPECTED_ALG" in codes_for(token)


def test_jwe_missing_alg_and_missing_or_unknown_enc():
    assert "ALG_MISSING" in codes_for(make_jwe({"alg": ""}))
    assert "UNEXPECTED_ENC" in codes_for(make_jwe({"enc": "A999GCM"}))
    assert "UNEXPECTED_ENC" not in codes_for(make_jwe())
    assert "JWE_ENC_MISSING" not in codes_for(make_jwe())

    import json as _json

    head = b64url(_json.dumps({"alg": "dir", "kid": "k"}).encode())
    no_enc = ".".join(
        [head, "", b64url(b"iv"), b64url(b"ct"), b64url(b"tag")]
    )
    assert "JWE_ENC_MISSING" in codes_for(no_enc)


def test_weak_secret_found_only_from_supplied_wordlist():
    weak = b"letmein-weak-1"
    token = make_token(secret=weak)
    wordlist = [b"password", weak, b"admin"]
    finding = findings_for(token, wordlist=wordlist)["WEAK_HMAC_SECRET"]
    assert finding.severity == "critical"  # anyone can forge tokens
    assert finding.matched_secret == "letmein-weak-1"
    assert "letmein-weak-1" not in finding.detail  # output layer decides disclosure

    assert "WEAK_HMAC_SECRET" not in codes_for(token, wordlist=[b"password", b"admin"])
    assert "WEAK_HMAC_SECRET" not in codes_for(token)  # no wordlist, no check


def test_weak_secret_hs384_and_non_hmac_negative():
    weak = b"weak-384-secret"
    token384 = make_token(header=clean_header(alg="HS384"), secret=weak)
    assert "WEAK_HMAC_SECRET" in codes_for(token384, wordlist=[weak])

    rs_token = make_token(header=clean_header(alg="RS256"), secret=weak)
    assert "WEAK_HMAC_SECRET" not in codes_for(rs_token, wordlist=[weak])


def test_check_weak_secret_helper_directly():
    record = parse_token(make_token(secret=b"s3cret"), "t", 1)
    assert check_weak_secret(record, [b"nope", b"s3cret"]) == b"s3cret"
    assert check_weak_secret(record, [TEST_SECRET]) is None


def _collection(tokens):
    records = [parse_token(t, "test", i + 1) for i, t in enumerate(tokens)]
    findings = {
        r.index: analyze_token(r, now=NOW) for r in records
    }
    apply_collection_checks(records, findings)
    return records, findings


def test_alg_confusion_mix_same_issuer_and_kid():
    rs = make_token(header=clean_header(alg="RS256"))
    hs = make_token(header=clean_header(alg="HS256"))
    records, findings = _collection([rs, hs])
    for record in records:
        mix = [f for f in findings[record.index] if f.code == "ALG_CONFUSION_MIX"]
        assert len(mix) == 1  # merged across iss and kid groups
        assert mix[0].severity == "high"
        assert "iss" in mix[0].detail
        assert "kid" in mix[0].detail


def test_alg_confusion_mix_negatives():
    hs_only = [make_token(), make_token(claims=clean_claims(sub="u2"))]
    _, findings = _collection(hs_only)
    assert all(
        "ALG_CONFUSION_MIX" not in {f.code for f in group}
        for group in findings.values()
    )

    different_identities = [
        make_token(header=clean_header(alg="RS256", kid="rs-key"),
                   claims=clean_claims(iss="https://a.example.test")),
        make_token(header=clean_header(alg="HS256", kid="hs-key"),
                   claims=clean_claims(iss="https://b.example.test")),
    ]
    _, findings = _collection(different_identities)
    assert all(
        "ALG_CONFUSION_MIX" not in {f.code for f in group}
        for group in findings.values()
    )


def _sig_token(alg, nbytes):
    return make_token(
        header=clean_header(alg=alg),
        signature_segment=b64url(b"x" * nbytes),
    )


@pytest.mark.parametrize(
    "alg,good,bad",
    [
        ("HS256", 32, 31),
        ("HS384", 48, 32),
        ("HS512", 64, 48),
        ("ES256", 64, 63),
        ("ES384", 96, 64),
        ("ES512", 132, 128),
        ("ES256K", 64, 32),
        ("EdDSA", 64, 63),
    ],
)
def test_signature_length_exact_algs(alg, good, bad):
    assert "SIGNATURE_LENGTH_MISMATCH" not in codes_for(_sig_token(alg, good))
    finding = findings_for(_sig_token(alg, bad))["SIGNATURE_LENGTH_MISMATCH"]
    assert finding.severity == "medium"
    assert str(good) in finding.detail


@pytest.mark.parametrize("alg", ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"])
def test_rsa_signature_length_is_modulus_size(alg):
    # 384 bytes is a 3072-bit modulus: fine for every RSA hash alg.
    assert "SIGNATURE_LENGTH_MISMATCH" not in codes_for(_sig_token(alg, 384))
    assert "SIGNATURE_LENGTH_MISMATCH" not in codes_for(_sig_token(alg, 256))
    finding = findings_for(_sig_token(alg, 255))["SIGNATURE_LENGTH_MISMATCH"]
    assert finding.severity == "high"
    assert "2048" in finding.detail


def test_three_byte_rs256_signature_flagged():
    finding = findings_for(_sig_token("RS256", 3))["SIGNATURE_LENGTH_MISMATCH"]
    assert finding.severity == "high"
    assert "3 bytes" in finding.detail


def test_eddsa_ed448_length_accepted():
    assert "SIGNATURE_LENGTH_MISMATCH" not in codes_for(_sig_token("EdDSA", 114))


def test_empty_signature_does_not_cascade_to_length_check():
    token = make_token(signature_segment="")
    codes = codes_for(token)
    assert "EMPTY_SIGNATURE" in codes
    assert "SIGNATURE_LENGTH_MISMATCH" not in codes


@pytest.mark.parametrize(
    "claim",
    ["role", "roles", "is_admin", "admin", "scope", "scp", "groups",
     "permissions", "tenant", "Role", "IS_ADMIN"],
)
def test_privilege_claims_are_info_tamper_targets(claim):
    token = make_token(claims=clean_claims(**{claim: "reader"}))
    finding = findings_for(token)["PRIVILEGE_CLAIM"]
    assert finding.severity == "info"
    assert "tamper" in finding.title.lower()
    assert claim in finding.detail or claim.lower() in finding.detail.lower()


def test_privilege_claims_merge_into_one_finding():
    claims = clean_claims(
        role="reader", scope="read", user={"permissions": ["read"], "name": "n"}
    )
    record = parse_token(make_token(claims=claims), "test", 1)
    found = [f for f in analyze_token(record, now=NOW) if f.code == "PRIVILEGE_CLAIM"]
    assert len(found) == 1
    for path in ("role", "scope", "user.permissions"):
        assert path in found[0].detail
    assert "reader" not in found[0].detail  # values stay out of findings


def test_privilege_claim_negatives_whole_segments_only():
    claims = clean_claims(
        rollover="x", administrator="root", scoped="x", groupset="x", tenantless="x"
    )
    assert "PRIVILEGE_CLAIM" not in codes_for(make_token(claims=claims))


@pytest.mark.parametrize(
    "claim", ["superuser", "superUser", "privileges", "privilege"]
)
def test_privilege_claim_superuser_and_privileges_names(claim):
    token = make_token(claims=clean_claims(**{claim: "x"}))
    assert findings_for(token)["PRIVILEGE_CLAIM"].severity == "info"


def test_privilege_claim_privileged_word_stays_clean():
    token = make_token(claims=clean_claims(privileged="x"))
    assert "PRIVILEGE_CLAIM" not in codes_for(token)


def test_every_finding_has_remediation():
    token = make_token(
        header=clean_header(alg="none", kid="../../x", jku="https://k.example.test/jwks"),
        claims=clean_claims(password="p", iat=NOW + 10, exp=NOW),
        signature_segment="",
    )
    record = parse_token(token, "test", 1)
    found = analyze_token(record, now=NOW)
    assert found
    for finding in found:
        assert finding.severity in {"critical", "high", "medium", "low", "info"}
        assert finding.title and finding.detail and finding.remediation


def test_whitespace_padded_none_alg_is_still_critical():
    for alg in (" none ", " NONE\t"):
        token = make_token(header=clean_header(alg=alg), signature_segment="")
        codes = codes_for(token)
        finding = findings_for(token)["ALG_NONE"]
        assert finding.severity == "critical", alg
        assert "EMPTY_SIGNATURE" not in codes, alg
        assert "UNEXPECTED_ALG" not in codes, alg


def test_whitespace_padded_hs256_is_noncanonical_not_unknown():
    token = make_token(
        header=clean_header(alg=" HS256 "),
        signature_segment=b64url(b"x" * 32),
    )
    codes = codes_for(token)
    assert "ALG_NONSTANDARD_CASE" in codes
    assert "UNEXPECTED_ALG" not in codes
    assert "SIGNATURE_LENGTH_MISMATCH" not in codes


def test_to_epoch_huge_bool_and_nonfinite_values():
    assert to_epoch(10**400) is None
    assert to_epoch(True) is None
    assert to_epoch(float("nan")) is None
    assert to_epoch(float("inf")) is None
    assert to_epoch(NOW) == float(NOW)


def test_huge_exp_is_invalid_time_claim_not_a_crash():
    token = make_token(claims=clean_claims(exp=10**400, iat=0))
    assert "INVALID_TIME_CLAIM" in codes_for(token)
    overflow = make_token(raw_claims='{"exp": 1e999, "iat": 0}')
    assert "INVALID_TIME_CLAIM" in codes_for(overflow)


def test_kid_dotdot_only_as_path_segment_and_sql_tautology_shape():
    token = make_token(header=clean_header(kid="key..v2"))
    assert "KID_PATH_TRAVERSAL" not in codes_for(token)

    token = make_token(header=clean_header(kid=".."))
    assert "KID_PATH_TRAVERSAL" in codes_for(token)

    for kid in ("1 OR 1=1", "x AND 1=1"):
        token = make_token(header=clean_header(kid=kid))
        assert "KID_SQL_SHAPE" in codes_for(token), kid

    for kid in ("key-or-v2", "android-1", "color-group"):
        token = make_token(header=clean_header(kid=kid))
        codes = codes_for(token)
        assert "KID_SQL_SHAPE" not in codes, kid
        assert "KID_PATH_TRAVERSAL" not in codes, kid


def test_key_source_headers_need_a_usable_value():
    cases = [
        ({"jku": None}, "JKU_HEADER"),
        ({"jku": ""}, "JKU_HEADER"),
        ({"jku": 123}, "JKU_HEADER"),
        ({"x5u": "  "}, "X5U_HEADER"),
        ({"jwk": {}}, "JWK_HEADER"),
        ({"jwk": "abc"}, "JWK_HEADER"),
        ({"x5c": []}, "X5C_EMBEDDED"),
    ]
    for extra, code in cases:
        header = clean_header()
        header.update(extra)
        assert code not in codes_for(make_token(header=header)), extra


def test_sensitive_names_match_adjacent_segments():
    token = make_token(claims=clean_claims(credit_card_number="x"))
    assert findings_for(token)["SENSITIVE_CLAIM"].severity == "medium"

    for name in ("privateKeyPem", "apiKeyRotation", "myCreditCard"):
        token = make_token(claims=clean_claims(**{name: "x"}))
        finding = findings_for(token)["SENSITIVE_CLAIM"]
        expected = "medium" if name == "myCreditCard" else "high"
        assert finding.severity == expected, name


@pytest.mark.parametrize(
    ("name", "severity"),
    [
        ("DB_PASSWORD", "high"),
        ("CLIENT_SECRET", "high"),
        ("X-API-SECRET", "high"),
        ("userPASSWORD", "high"),
        ("AWS_SECRET_ACCESS_KEY", "high"),
        ("PRIVATE_KEY_PEM", "high"),
        ("CUSTOMER_SSN", "medium"),
    ],
)
def test_sensitive_names_in_capitals_are_found(name, severity):
    # An all-capitals segment used to yield no token at all, so SCREAMING_SNAKE
    # names (the usual spelling of copied environment variables) were missed.
    finding = findings_for(make_token(claims=clean_claims(**{name: "x"})))["SENSITIVE_CLAIM"]
    assert finding.severity == severity, name


def test_capitals_do_not_create_false_positives():
    for name in ("PASSPORT_NO", "TOKEN_VERSION", "SECRETARY"):
        token = make_token(claims=clean_claims(**{name: "x"}))
        assert "SENSITIVE_CLAIM" not in codes_for(token), name


def test_long_capital_claim_name_is_checked_quickly():
    start = time.perf_counter()
    codes_for(make_token(claims=clean_claims(**{"A" * 50_000: "x"})))
    assert time.perf_counter() - start < 2.0


def test_jwe_segment_sizes_checked_against_enc():
    # Factory JWE (A256GCM, 12-byte IV, 16-byte tag) is well-formed.
    assert "JWE_SEGMENT_INVALID" not in codes_for(make_jwe())

    parts = make_jwe().split(".")
    parts[2] = ""
    parts[4] = ""
    codes = codes_for(".".join(parts))
    assert "JWE_SEGMENT_INVALID" in codes

    # RSA key management needs an encrypted key; 'dir' does not.
    parts = make_jwe().split(".")
    parts[1] = ""
    assert "JWE_SEGMENT_INVALID" in codes_for(".".join(parts))

    parts = make_jwe({"alg": "dir"}).split(".")
    parts[1] = ""
    assert "JWE_SEGMENT_INVALID" not in codes_for(".".join(parts))

    # CBC encs use 16-byte IVs; the GCM-sized factory IV must trip.
    assert "JWE_SEGMENT_INVALID" in codes_for(make_jwe({"enc": "A128CBC-HS256"}))
