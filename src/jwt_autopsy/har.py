"""Extract token candidates from a HAR file. Read-only, no network."""

from __future__ import annotations

import base64
import binascii
import json
from urllib.parse import unquote, urlsplit

from jwt_autopsy.parser import find_jwt_candidates, redact_tokens_in_text, strip_bearer

__all__ = ["extract_har_tokens"]


def _clean_label(text: str) -> str:
    # Tokens and control characters in a label would leak into the
    # (default-redacted) report or forge report lines; redact/reshape both.
    redacted = redact_tokens_in_text(text)
    return "".join(ch if " " <= ch != "\x7f" else "?" for ch in redacted)


def _safe_url_label(url: str) -> str:
    # Source labels end up in the report, so they must not carry secrets
    # the redacted report exists to hide: urlsplit's netloc includes any
    # userinfo password, and a token in the path is the token itself.
    # The query string is already excluded by rebuilding from the path.
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<url>"
    path = _clean_label(parts.path or "/")
    decoded = unquote(parts.path or "/")
    if decoded != (parts.path or "/"):
        path = _clean_label(decoded)
    host = _clean_label(parts.hostname or "")
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        port = None
    if port:
        host += f":{port}"
    scheme = _clean_label(parts.scheme)
    return f"{scheme}://{host}{path}" if host else path


def _header_values(headers: object) -> list[str]:
    values: list[str] = []
    if isinstance(headers, list):
        for header in headers:
            if isinstance(header, dict) and isinstance(header.get("value"), str):
                values.append(header["value"])
    return values


def _cookie_values(cookies: object) -> list[str]:
    values: list[str] = []
    if isinstance(cookies, list):
        for cookie in cookies:
            if isinstance(cookie, dict) and isinstance(cookie.get("value"), str):
                values.append(cookie["value"])
    return values


def _response_values(response: object) -> list[str]:
    values: list[str] = []
    if not isinstance(response, dict):
        return values
    values.extend(_header_values(response.get("headers")))
    values.extend(_cookie_values(response.get("cookies")))
    if isinstance(response.get("redirectURL"), str):
        values.append(response["redirectURL"])
    content = response.get("content")
    if isinstance(content, dict) and isinstance(content.get("text"), str):
        body = content["text"]
        if content.get("encoding") == "base64":
            try:
                body = base64.b64decode(body, validate=False).decode(
                    "utf-8", errors="replace"
                )
            except (binascii.Error, ValueError):
                pass
        values.append(body)
    return values


def extract_har_tokens(text: str, label: str) -> list[tuple[str, str]]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label}: not valid JSON ({exc})") from exc
    except RecursionError as exc:
        raise ValueError(f"{label}: JSON is nested too deeply") from exc
    except ValueError as exc:
        raise ValueError(f"{label}: not valid JSON ({exc})") from exc
    log = document.get("log") if isinstance(document, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"{label}: no log.entries list (not a HAR file?)")

    found: list[tuple[str, str]] = []
    for position, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            continue
        raw_request = entry.get("request")
        request = raw_request if isinstance(raw_request, dict) else {}
        if isinstance(raw_request, dict):
            raw_method = request.get("method")
            method = _clean_label(raw_method) if isinstance(raw_method, str) else "?"
            url = request.get("url") if isinstance(request.get("url"), str) else ""
            source = (
                f"{_clean_label(label)} entry {position} {method} "
                f"{_safe_url_label(url)}"
            ).strip()
        else:
            # A response-only entry still has headers/cookies/body worth
            # scanning; a missing request is not a reason to drop it.
            url = ""
            source = f"{_clean_label(label)} entry {position} response"
        candidates: list[str] = []
        haystacks: list[str] = []
        haystacks.extend(_header_values(request.get("headers")))
        haystacks.extend(_cookie_values(request.get("cookies")))
        haystacks.extend(_cookie_values(request.get("queryString")))
        if url:
            haystacks.append(url)
        post_data = request.get("postData")
        if isinstance(post_data, dict):
            if isinstance(post_data.get("text"), str):
                haystacks.append(post_data["text"])
            haystacks.extend(_cookie_values(post_data.get("params")))
        haystacks.extend(_response_values(entry.get("response")))
        for value in haystacks:
            candidates.extend(find_jwt_candidates(strip_bearer(value)))
            candidates.extend(find_jwt_candidates(value))
            decoded = unquote(value)
            if decoded != value:
                # Percent-encoded tokens in query strings and log-style
                # values (%2E dots, %2D hyphens, %5F underscores). The
                # per-entry dedup below absorbs plain/encoded repeats.
                candidates.extend(find_jwt_candidates(decoded))
        seen: set[str] = set()
        for token in candidates:
            if token not in seen:
                seen.add(token)
                found.append((token, source))
    return found
