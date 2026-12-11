"""HAR extraction tests with synthetic entries."""

import base64
import json

import pytest
from jwtfactory import clean_claims, make_token

from jwt_autopsy.har import extract_har_tokens


def har_document(entries):
    return json.dumps({"log": {"version": "1.2", "entries": entries}})


def entry(url, headers=None, cookies=None, post_text=None):
    request = {
        "method": "GET",
        "url": url,
        "headers": headers or [],
        "cookies": cookies or [],
    }
    if post_text is not None:
        request["postData"] = {"mimeType": "application/json", "text": post_text}
    return {"request": request}


def test_extracts_bearer_cookie_and_query_tokens():
    bearer = make_token()
    cookie_token = make_token(claims=clean_claims(sub="cookie-user"))
    query_token = make_token(claims=clean_claims(sub="query-user"))
    document = har_document([
        entry(
            "https://api.example.test/v1/me",
            headers=[{"name": "Authorization", "value": f"Bearer {bearer}"}],
        ),
        entry(
            "https://api.example.test/v1/orders",
            cookies=[{"name": "session", "value": cookie_token}],
        ),
        entry(f"https://api.example.test/callback?access_token={query_token}&state=x"),
    ])
    found = extract_har_tokens(document, "cap.har")
    values = [token for token, _source in found]
    assert values == [bearer, cookie_token, query_token]
    # Query string (which may hold other params) stays out of the source label.
    assert "access_token=" not in found[2][1]
    assert "api.example.test/callback" in found[2][1]


def test_dedupes_within_entry_but_keeps_across_entries():
    token = make_token()
    document = har_document([
        entry(
            "https://api.example.test/a",
            headers=[
                {"name": "Authorization", "value": f"Bearer {token}"},
                {"name": "Cookie", "value": f"session={token}"},
            ],
        ),
        entry(
            "https://api.example.test/b",
            headers=[{"name": "Authorization", "value": f"Bearer {token}"}],
        ),
    ])
    found = extract_har_tokens(document, "cap.har")
    assert [token for token, _ in found] == [token, token]


def test_post_data_body_scanned():
    token = make_token()
    document = har_document([
        entry(
            "https://api.example.test/login",
            post_text=json.dumps({"token": token}),
        )
    ])
    found = extract_har_tokens(document, "cap.har")
    assert [value for value, _ in found] == [token]


def test_percent_encoded_query_token_extracted():
    token = make_token()
    encoded = token.replace(".", "%2E")
    document = har_document([
        entry(f"https://api.example.test/cb?access_token={encoded}&state=x")
    ])
    assert [value for value, _ in extract_har_tokens(document, "cap.har")] == [token]


def test_response_body_and_base64_body_scanned():
    plain = make_token(claims=clean_claims(sub="resp-user"))
    encoded_token = make_token(claims=clean_claims(sub="b64-user"))
    b64_body = base64.b64encode(
        json.dumps({"tok": encoded_token}).encode()
    ).decode()
    doc = har_document([
        {
            "request": {
                "method": "POST",
                "url": "https://api.example.test/login",
                "headers": [],
                "cookies": [],
            },
            "response": {
                "headers": [],
                "content": {
                    "mimeType": "application/json",
                    "text": json.dumps({"token": plain}),
                },
            },
        },
        {
            "request": {
                "method": "POST",
                "url": "https://api.example.test/login2",
                "headers": [],
                "cookies": [],
            },
            "response": {
                "headers": [],
                "content": {
                    "mimeType": "application/json",
                    "encoding": "base64",
                    "text": b64_body,
                },
            },
        },
    ])
    values = [value for value, _ in extract_har_tokens(doc, "cap.har")]
    assert values == [plain, encoded_token]


def test_bad_har_shapes_raise():
    with pytest.raises(ValueError):
        extract_har_tokens("{broken", "cap.har")
    with pytest.raises(ValueError):
        extract_har_tokens(json.dumps({"entries": []}), "cap.har")
    with pytest.raises(ValueError):
        extract_har_tokens(json.dumps({"log": {}}), "cap.har")


def test_empty_entries_and_tolerant_junk_entries():
    document = har_document([
        {},
        {"request": "nope"},
        entry("https://api.example.test/plain"),
    ])
    assert extract_har_tokens(document, "cap.har") == []


def test_querystring_array_and_postdata_params_scanned():
    query_token = make_token(claims=clean_claims(sub="qs-user"))
    param_token = make_token(claims=clean_claims(sub="param-user"))
    document = json.dumps({"log": {"entries": [{
        "request": {
            "method": "POST",
            "url": "https://api.example.test/plain",
            "headers": [],
            "cookies": [],
            "queryString": [{"name": "access_token", "value": query_token}],
            "postData": {
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": "refresh_token", "value": param_token}],
            },
        },
    }]}})
    values = [token for token, _s in extract_har_tokens(document, "cap.har")]
    assert values == [query_token, param_token]


def test_source_label_hides_userinfo_and_token_in_path():
    token = make_token()
    document = har_document([
        entry(f"https://user:pass123@example.test/{token}?access_token=x")
    ])
    found = extract_har_tokens(document, "cap.har")
    assert [value for value, _s in found] == [token]
    source = found[0][1]
    assert "pass123" not in source
    assert "user:" not in source
    assert token not in source
    assert "<token>" in source
    assert "api.example.test" not in source  # host is example.test

    encoded = token.replace(".", "%2E")
    document = har_document([
        entry(f"https://api.example.test/reset/{encoded}")
    ])
    found = extract_har_tokens(document, "cap.har")
    assert [value for value, _s in found] == [token]
    assert encoded not in found[0][1]
    assert token not in found[0][1]


def test_response_only_entry_still_scanned():
    token = make_token()
    document = har_document([{
        "response": {
            "headers": [
                {"name": "Authorization", "value": f"Bearer {token}"}
            ],
            "cookies": [],
            "content": {"mimeType": "text/plain", "text": ""},
        },
    }])
    found = extract_har_tokens(document, "cap.har")
    assert [value for value, _s in found] == [token]
    assert "response" in found[0][1]
