"""Report building and rendering. Redaction happens here, once."""

from __future__ import annotations

import hashlib
import json
import math
import statistics

from jwt_autopsy.checks import SEVERITY_ORDER, Finding, to_epoch
from jwt_autopsy.parser import TokenRecord

__all__ = [
    "build_report",
    "format_duration",
    "format_human",
    "redact_claims",
    "redact_header",
]

_REDACTED_HEADER_KEYS = {"jwk", "x5c"}
_TRUNCATE_AT = 120


def _is_sensitive_name(name: str) -> bool:
    from jwt_autopsy.checks import _sensitive_level

    return _sensitive_level(name) is not None


def _redact_value(key: str | None, value: object, show: bool) -> object:
    if not show and key is not None and _is_sensitive_name(key):
        # Before recursing: a sensitive claim holding a list or object
        # must not leak its contents through the children.
        return "<redacted>"
    if not show and isinstance(value, str):
        from jwt_autopsy.checks import _nested_encoded

        if _nested_encoded(value) is not None:
            return "<redacted>"
    if isinstance(value, dict):
        return {
            str(k): _redact_value(str(k), v, show) for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(None, item, show) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        # '1e999' is valid JSON syntax that overflows to inf here; emitting
        # it would make --json output that strict JSON parsers reject.
        return repr(value)
    if show:
        return value
    if isinstance(value, str) and len(value) > _TRUNCATE_AT:
        return value[: _TRUNCATE_AT - 3] + "..."
    return value


def _safe_redact(fn, value, show: bool) -> object:
    try:
        return fn(value, show)
    except RecursionError:
        return "<redacted>"


def redact_header(header: dict | None, show: bool) -> dict | None:
    if header is None:
        return None
    redacted: dict = {}
    for key, value in header.items():
        if key in _REDACTED_HEADER_KEYS and not show:
            redacted[key] = "<redacted>"
        else:
            redacted[key] = _redact_value(str(key), value, show)
    return redacted


def redact_claims(claims: object, show: bool) -> object:
    return _redact_value(None, claims, show)


def format_duration(seconds: float) -> str:
    if not math.isfinite(seconds):
        return "inf" if seconds > 0 else "0s"
    total = int(round(seconds))
    sign = "-" if total < 0 else ""
    total = abs(total)
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes and len(parts) < 2:
        parts.append(f"{minutes}m")
    if secs and len(parts) < 2:
        parts.append(f"{secs}s")
    if not parts:
        parts.append("0s")
    return sign + " ".join(parts[:2])


def _clean_controls(text: str) -> str:
    # Header values and source labels land on report lines verbatim;
    # control characters would forge extra lines.
    return "".join(ch if " " <= ch != "\x7f" else "?" for ch in text)


def _head_value(value: object) -> str:
    text = value if isinstance(value, str) else repr(value)
    text = _clean_controls(text)
    return text if len(text) <= 120 else text[:117] + "..."


def _dumps(value: object, limit: int | None = None) -> str:
    try:
        text = json.dumps(value, ensure_ascii=False, allow_nan=False)
    except (RecursionError, TypeError, ValueError):
        return "<redacted>"
    return text[:limit] if limit is not None and len(text) > limit else text


def _finding_dict(finding: Finding, show: bool) -> dict:
    payload = {
        "code": finding.code,
        "severity": finding.severity,
        "title": finding.title,
        "detail": finding.detail,
        "remediation": finding.remediation,
    }
    if finding.matched_secret is not None:
        payload["matched_secret"] = (
            finding.matched_secret if show else "<redacted>"
        )
    return payload


def build_report(
    records: list[TokenRecord],
    findings_by_index: dict[int, list[Finding]],
    *,
    show_token: bool,
    now: float,
    candidates_tried: int = 0,
    jwks_reports: list[dict] | None = None,
) -> dict:
    tokens: list[dict] = []
    lifetimes: list[float] = []
    fingerprints: list[str] = []
    for record in records:
        fingerprints.append(record.fingerprint)
        findings = sorted(
            findings_by_index.get(record.index, []),
            key=lambda f: SEVERITY_ORDER.get(f.severity, 99),
        )
        signature_info: dict = {
            "length_bytes": len(record.signature),
            "sha256": hashlib.sha256(record.signature).hexdigest()[:16],
        }
        if record.kind == "JWE":
            signature_info = {
                "length_bytes": sum(len(p) for p in record.parts[1:]),
                "note": "JWE: encrypted key, IV, ciphertext and tag segments",
            }
        entry: dict = {
            "index": record.index,
            "source": record.source,
            "fingerprint": record.fingerprint,
            "kind": record.kind,
            "header": _safe_redact(redact_header, record.header, show_token),
            "claims": _safe_redact(redact_claims, record.claims, show_token),
            "signature": signature_info,
            "segment_count": len(record.parts),
            "detached_payload": bool(record.detached_payload),
            "parse_errors": list(record.parse_errors),
            "duplicate_keys": {
                "header": list(record.header_dupes),
                "payload": list(record.claims_dupes),
            },
            "findings": [_finding_dict(f, show_token) for f in findings],
        }
        if show_token:
            entry["token"] = record.token
            if record.kind == "JWS":
                signature_info["value"] = record.parts[2] if len(record.parts) > 2 else ""
        tokens.append(entry)

        if (
            not record.parse_errors
            and record.kind != "malformed"
            and isinstance(record.claims, dict)
        ):
            exp = to_epoch(record.claims.get("exp"))
            iat = to_epoch(record.claims.get("iat"))
            if exp is not None and iat is not None and exp > iat:
                diff = exp - iat
                # Extreme finite dates overflow to inf; int(inf) in the
                # summary would raise. The LONG_LIVED finding covers it.
                if math.isfinite(diff):
                    lifetimes.append(diff)

    by_alg: dict[str, int] = {}
    by_issuer: dict[str, int] = {}
    by_kid: dict[str, int] = {}
    severity_counts = {name: 0 for name in SEVERITY_ORDER}
    for record, entry in zip(records, tokens, strict=True):
        if record.parse_errors or record.kind == "malformed":
            # Malformed tokens are counted in total/malformed only, never
            # in the valid-token groupings.
            pass
        else:
            alg = record.alg
            alg_label = "<missing>"
            if isinstance(alg, str) and alg:
                alg_label = alg if len(alg) <= 120 else alg[:117] + "..."
            elif alg is not None:
                alg_label = "<invalid>"
            by_alg[alg_label] = by_alg.get(alg_label, 0) + 1
            if isinstance(record.claims, dict):
                issuer = record.claims.get("iss")
                if isinstance(issuer, str) and issuer:
                    by_issuer[issuer] = by_issuer.get(issuer, 0) + 1
            if isinstance(record.header, dict):
                kid = record.header.get("kid")
                if isinstance(kid, str) and kid:
                    by_kid[kid] = by_kid.get(kid, 0) + 1
        for finding in entry["findings"]:
            severity_counts[finding["severity"]] = (
                severity_counts.get(finding["severity"], 0) + 1
            )

    summary = {
        "total": len(records),
        "parsed": sum(1 for r in records if not r.parse_errors),
        "malformed": sum(1 for r in records if r.parse_errors),
        "by_kind": {
            kind: sum(1 for r in records if r.kind == kind)
            for kind in ("JWS", "JWE", "malformed")
        },
        "by_alg": by_alg,
        "by_issuer": by_issuer,
        "by_kid": by_kid,
        "findings_by_severity": severity_counts,
        "duplicate_fingerprints": len(fingerprints) - len(set(fingerprints)),
        "lifetimes_seconds": (
            {
                "count": len(lifetimes),
                "min": int(min(lifetimes)),
                "median": int(statistics.median(lifetimes)),
                "max": int(max(lifetimes)),
            }
            if lifetimes
            else {"count": 0}
        ),
        "wordlist_candidates_tried": candidates_tried,
    }

    jwks_serialised: list[dict] = []
    jwks_keys = 0
    jwks_severity = {name: 0 for name in SEVERITY_ORDER}
    for doc in jwks_reports or []:
        keys_out: list[dict] = []
        for entry in doc["keys"]:
            findings_out = []
            for finding in entry["findings"]:
                jwks_severity[finding.severity] = (
                    jwks_severity.get(finding.severity, 0) + 1
                )
                findings_out.append(_finding_dict(finding, show_token))
            keys_out.append(
                {
                    "index": entry["index"],
                    "kid": entry["kid"],
                    "kty": entry["kty"],
                    "findings": findings_out,
                }
            )
        jwks_keys += doc["key_count"]
        jwks_serialised.append(
            {
                "source": doc["source"],
                "key_count": doc["key_count"],
                "keys": keys_out,
            }
        )
    summary["jwks_keys"] = jwks_keys
    summary["jwks_findings_by_severity"] = jwks_severity
    return {
        "config": {
            "show_token": show_token,
            "reference_time_epoch": int(now),
        },
        "tokens": tokens,
        "jwks": jwks_serialised,
        "summary": summary,
    }


def _verdict_line(report: dict) -> str:
    summary = report["summary"]
    combined = {
        name: summary["findings_by_severity"].get(name, 0)
        + summary.get("jwks_findings_by_severity", {}).get(name, 0)
        for name in SEVERITY_ORDER
    }
    total = sum(combined.values())
    scope_bits = []
    if summary["total"]:
        scope_bits.append(
            f"{summary['total']} token{'s' if summary['total'] != 1 else ''}"
        )
    jwks_keys = summary.get("jwks_keys", 0)
    if jwks_keys:
        scope_bits.append(
            f"{jwks_keys} JWKS key{'s' if jwks_keys != 1 else ''}"
        )
    scope = ", ".join(scope_bits) if scope_bits else "nothing"
    if total == 0:
        return f"Verdict: clean - no findings need attention in {scope}."
    parts = ", ".join(
        f"{name}={combined[name]}" for name in SEVERITY_ORDER if combined[name]
    )
    noun = "finding" if total == 1 else "findings"
    verb = "needs" if total == 1 else "need"
    return f"Verdict: {total} {noun} {verb} your attention ({parts}) in {scope}."


def format_human(report: dict) -> str:
    lines: list[str] = []
    summary = report["summary"]
    lines.append(_verdict_line(report))
    lines.append(
        f"Tokens analyzed: {summary['total']} "
        f"(JWS {summary['by_kind']['JWS']}, JWE {summary['by_kind']['JWE']}, "
        f"malformed {summary['malformed']})"
    )
    if summary["wordlist_candidates_tried"]:
        lines.append(
            f"Wordlist check: {summary['wordlist_candidates_tried']} candidate "
            "secrets tried offline against HS* tokens."
        )
    lines.append("")

    for entry in report["tokens"]:
        # A deeply nested header redacts to the "<redacted>" string (see
        # _safe_redact), so entry["header"] is a dict, None, or that string.
        header = entry["header"] if isinstance(entry["header"], dict) else {}
        alg = (
            header.get("alg", "<none>")
            if isinstance(entry["header"], dict)
            else "<unparseable>"
            if entry["header"] is None
            else "<redacted>"
        )
        typ = header.get("typ")
        kid = header.get("kid")
        head_bits = [f"alg={_head_value(alg)}"]
        if typ:
            head_bits.append(f"typ={_head_value(typ)}")
        if kid:
            head_bits.append(f"kid={_head_value(kid)}")
        lines.append(
            f"[{entry['index']}] {entry['kind']} fp={entry['fingerprint']} "
            f"src={_clean_controls(entry['source'])}  " + " ".join(head_bits)
        )
        if isinstance(entry["header"], dict):
            lines.append("    header: " + _dumps(entry["header"]))
        elif entry["header"] is None:
            lines.append("    header: <unparseable>")
        else:
            lines.append("    header: " + _dumps(entry["header"]))
        if entry["kind"] == "JWE":
            lines.append("    claims: <encrypted (JWE), not visible offline>")
        elif entry.get("detached_payload"):
            lines.append("    claims: <detached (RFC 7797), not in token>")
        elif isinstance(entry["claims"], dict):
            lines.append("    claims:")
            for key, value in entry["claims"].items():
                lines.append(f"      {_clean_controls(str(key))}: {_dumps(value)}")
        elif entry["claims"] is None:
            lines.append("    claims: <unparseable>")
        else:
            lines.append("    claims: " + _dumps(entry["claims"], limit=200))
        if entry["parse_errors"]:
            lines.append("    parse errors: " + "; ".join(entry["parse_errors"]))
        sig = entry["signature"]
        if "note" in sig:
            lines.append(f"    signature: <{sig['note']}>")
        elif "value" in sig:
            lines.append(f"    signature: {sig['value']}")
        else:
            lines.append(
                f"    signature: <redacted, {sig['length_bytes']} bytes, "
                f"sha256:{sig['sha256']}>"
            )
        if "token" in entry:
            lines.append(f"    token: {entry['token']}")
        if entry["findings"]:
            lines.append(f"    findings ({len(entry['findings'])}):")
            for finding in entry["findings"]:
                lines.append(
                    f"      [{finding['severity'].upper()}] {finding['code']}: "
                    f"{finding['title']}"
                )
                lines.append(f"          {finding['detail']}")
                if "matched_secret" in finding and finding["matched_secret"] != "<redacted>":
                    lines.append(f"          Recovered secret: {finding['matched_secret']}")
                lines.append(f"          Next step: {finding['remediation']}")
        else:
            lines.append("    findings: none")
        lines.append("")

    for doc in report.get("jwks") or []:
        lines.append(
            f"JWKS {_clean_controls(str(doc['source']))}: "
            f"{doc['key_count']} key(s)"
        )
        for key_entry in doc["keys"]:
            bits = []
            if key_entry.get("kid"):
                bits.append(f"kid={_head_value(key_entry['kid'])}")
            if key_entry.get("kty"):
                bits.append(f"kty={_head_value(key_entry['kty'])}")
            suffix = ("  " + " ".join(bits)) if bits else ""
            lines.append(f"  [{key_entry['index']}]{suffix}")
            if key_entry["findings"]:
                lines.append(f"    findings ({len(key_entry['findings'])}):")
                for finding in key_entry["findings"]:
                    lines.append(
                        f"      [{finding['severity'].upper()}] {finding['code']}: "
                        f"{finding['title']}"
                    )
                    lines.append(f"          {finding['detail']}")
                    lines.append(
                        f"          Next step: {finding['remediation']}"
                    )
            else:
                lines.append("    findings: none")
        lines.append("")

    lines.append("Summary")
    lines.append(f"  by alg: {_counts(summary['by_alg'])}")
    lines.append(f"  by issuer: {_counts(summary['by_issuer'])}")
    lines.append(f"  by kid: {_counts(summary['by_kid'])}")
    counts = summary["findings_by_severity"]
    lines.append(
        "  findings: "
        + ", ".join(f"{name}={counts.get(name, 0)}" for name in SEVERITY_ORDER)
    )
    if summary.get("jwks_keys"):
        jcounts = summary.get("jwks_findings_by_severity", {})
        lines.append(
            f"  JWKS keys: {summary['jwks_keys']} (findings: "
            + ", ".join(f"{name}={jcounts.get(name, 0)}" for name in SEVERITY_ORDER)
            + ")"
        )
    life = summary["lifetimes_seconds"]
    if life.get("count"):
        lines.append(
            f"  lifetimes (n={life['count']}): "
            f"min {format_duration(life['min'])}, "
            f"median {format_duration(life['median'])}, "
            f"max {format_duration(life['max'])}"
        )
    if summary["duplicate_fingerprints"]:
        lines.append(
            f"  duplicate tokens: {summary['duplicate_fingerprints']} repeated occurrence(s)"
        )
    return "\n".join(lines)


def _counts(values: dict) -> str:
    if not values:
        return "<none>"

    def shown(key: object) -> str:
        text = _clean_controls(str(key))
        return text if len(text) <= 120 else text[:117] + "..."

    return ", ".join(f"{shown(key)}={values[key]}" for key in sorted(values))
