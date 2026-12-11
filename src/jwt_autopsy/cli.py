"""Command-line interface for jwt-autopsy: offline JWT/JWS/JWE analysis."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
import sys
import time
import zlib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from jwt_autopsy import __version__
from jwt_autopsy.checks import analyze_token, apply_collection_checks
from jwt_autopsy.har import extract_har_tokens
from jwt_autopsy.jwks import audit_jwks
from jwt_autopsy.output import build_report, format_human
from jwt_autopsy.parser import extract_candidates, parse_token, strip_bearer

_MAX_WORDLIST = 250_000


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _parse_now(value: str) -> float:
    try:
        epoch = float(value)
    except ValueError:
        epoch = None
    if epoch is not None:
        if not math.isfinite(epoch):
            raise ValueError(f"--now value {value!r} must be a finite time")
        return epoch
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(
            f"--now value {value!r} is neither epoch seconds nor ISO 8601"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    # Subtraction instead of .timestamp(): the answer does not depend on
    # the platform C library accepting pre-1970 (or far-future) dates.
    return (parsed - _EPOCH).total_seconds()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jwt-autopsy",
        description=(
            "Offline autopsy for JWT/JWS/JWE tokens you already hold: header "
            "and claims inventory, weakness findings with fixes, and batch "
            "grouping by alg, issuer, and kid. Nothing is sent anywhere, "
            "nothing is forged, and tokens are redacted unless you opt in."
        ),
        epilog=(
            "Input: TOKEN arguments (use '-' for stdin), --stdin, --file TEXT "
            "(one token per line, Bearer prefixes and log lines are handled), "
            "and --har FILE. --jwks-file FILE audits a JWKS document you "
            "supply (repeatable, '-' reads it from stdin); it is never "
            "fetched. --demo analyzes one synthetic token. Exit codes: "
            "0 = no findings, 1 = findings or a malformed token, 2 = usage "
            "error. --wordlist checks HS* secrets offline against your own "
            "wordlist only; it never tries the network."
        ),
    )
    parser.add_argument(
        "tokens",
        nargs="*",
        metavar="TOKEN",
        help="JWT/JWS/JWE token to analyze. Use '-' to read tokens from stdin.",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read tokens from stdin (one per line, or embedded in log lines)",
    )
    parser.add_argument(
        "--file",
        action="append",
        metavar="TEXTFILE",
        default=[],
        help="Text file with tokens (one per line or embedded in log lines). Repeatable.",
    )
    parser.add_argument(
        "--har",
        action="append",
        metavar="HARFILE",
        default=[],
        help="HAR file to extract bearer/cookie/query tokens from. Repeatable.",
    )
    parser.add_argument(
        "--jwks-file",
        action="append",
        metavar="JWKSFILE",
        default=[],
        help=(
            "JWKS JSON file to audit offline (repeatable; '-' reads stdin). "
            "Key values are never printed. May be used with or without tokens."
        ),
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Analyze one synthetic demo token and exit (no input needed).",
    )
    parser.add_argument(
        "--wordlist",
        metavar="FILE",
        default=None,
        help=(
            "Wordlist of candidate HMAC secrets. HS256/384/512 signatures are "
            "checked offline against this file only."
        ),
    )
    parser.add_argument(
        "--now",
        metavar="EPOCH_OR_ISO",
        default=None,
        help="Reference time for expiry checks (epoch seconds or ISO 8601). Default: now.",
    )
    parser.add_argument(
        "--max-lifetime-hours",
        type=float,
        default=24.0,
        metavar="HOURS",
        help="Lifetime over this many hours is flagged LONG_LIVED (default: 24).",
    )
    parser.add_argument(
        "--show-token",
        action="store_true",
        help=(
            "Show full tokens, signature values, sensitive claim values, and "
            "any recovered weak secret. Default is redacted."
        ),
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout instead of the human report",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _read_stdin_text() -> str:
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        return buffer.read().decode("utf-8", errors="replace")
    return sys.stdin.read()


def _read_stdin_candidates() -> list[tuple[str, str]]:
    return extract_candidates(_read_stdin_text(), "stdin")


def _demo_token(now: float) -> str:
    def enc(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    issued = int(now) - 600
    header = {"alg": "HS256", "typ": "JWT", "kid": "demo-key"}
    claims = {
        "sub": "user-42",
        "iss": "https://issuer.example.test",
        "aud": "api",
        "iat": issued,
        "nbf": issued,
        "exp": issued + 4200,
        "password": "demo-invented-value",
        "role": "reader",
        "blob": enc(zlib.compress(b"synthetic demo payload")),
    }
    signing_input = (
        f"{enc(json.dumps(header, separators=(',', ':')).encode())}."
        f"{enc(json.dumps(claims, separators=(',', ':')).encode())}"
    )
    signature = hmac.new(
        b"demo-only-signing-secret-0123456789",
        signing_input.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{signing_input}.{enc(signature)}"


def _load_wordlist(path_text: str) -> list[bytes]:
    raw = Path(path_text).read_bytes()
    candidates = [line for line in raw.splitlines() if line != b""]
    if len(candidates) > _MAX_WORDLIST:
        print(
            f"warning: wordlist has {len(candidates)} entries; using the "
            f"first {_MAX_WORDLIST}",
            file=sys.stderr,
        )
        candidates = candidates[:_MAX_WORDLIST]
    return candidates


def _utf8_stdout() -> None:
    # Claims may hold any unicode. On a legacy-codepage console or redirect
    # the default stdout encoding would raise mid-report; reports (and
    # --json) are UTF-8.
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if callable(reconfigure):
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _utf8_stdout()

    try:
        now = _parse_now(args.now) if args.now is not None else time.time()
    except (OverflowError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    hours = args.max_lifetime_hours
    if not math.isfinite(hours) or hours <= 0 or not math.isfinite(hours * 3600):
        print(
            "error: --max-lifetime-hours must be a finite positive number",
            file=sys.stderr,
        )
        return 2

    wordlist: list[bytes] | None = None
    if args.wordlist:
        try:
            wordlist = _load_wordlist(args.wordlist)
        except OSError as exc:
            print(f"error: cannot read wordlist: {exc}", file=sys.stderr)
            return 2

    jwks_stdin_wanted = "-" in args.jwks_file
    tokens_stdin_wanted = args.stdin or "-" in args.tokens
    if jwks_stdin_wanted and tokens_stdin_wanted:
        print(
            "error: stdin can supply either tokens or a JWKS file, not "
            "both; pass the other input as a file",
            file=sys.stderr,
        )
        return 2

    jwks_reports: list[dict] = []
    jwks_stdin_text: str | None = None
    for jwks_path in args.jwks_file:
        if jwks_path == "-":
            if jwks_stdin_text is None:
                jwks_stdin_text = _read_stdin_text()
            text = jwks_stdin_text
            source = "stdin"
        else:
            try:
                text = Path(jwks_path).read_text(
                    encoding="utf-8", errors="replace"
                )
            except OSError as exc:
                print(
                    f"error: cannot read JWKS file {jwks_path}: {exc}",
                    file=sys.stderr,
                )
                return 2
            source = jwks_path
        try:
            jwks_reports.append(audit_jwks(text, source))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    candidates: list[tuple[str, str]] = []
    if args.demo:
        candidates.append((_demo_token(now), "demo"))
    stdin_used = False

    def take_stdin() -> None:
        nonlocal stdin_used
        if not stdin_used:
            stdin_used = True
            candidates.extend(_read_stdin_candidates())

    for position, raw_token in enumerate(args.tokens, start=1):
        if raw_token == "-":
            before = len(candidates)
            take_stdin()
            # Stdin candidates already carry stdin line sources; keep order.
            _ = before
        else:
            token = strip_bearer(raw_token)
            if token:
                candidates.append((token, f"argument {position}"))
    if args.stdin:
        take_stdin()
    for file_path in args.file:
        try:
            text = Path(file_path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"error: cannot read file {file_path}: {exc}", file=sys.stderr)
            return 2
        candidates.extend(extract_candidates(text, file_path))
    for har_path in args.har:
        try:
            text = Path(har_path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"error: cannot read HAR file {har_path}: {exc}", file=sys.stderr)
            return 2
        try:
            candidates.extend(extract_har_tokens(text, har_path))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    if not candidates and not jwks_reports:
        print(
            "error: no tokens found: pass TOKEN arguments, --stdin, "
            "--file, --har, --jwks-file, or --demo",
            file=sys.stderr,
        )
        return 2

    max_lifetime_seconds = int(args.max_lifetime_hours * 3600)
    records = [
        parse_token(token, source, index)
        for index, (token, source) in enumerate(candidates, start=1)
    ]
    findings_by_index = {
        record.index: analyze_token(
            record,
            now=now,
            max_lifetime_seconds=max_lifetime_seconds,
            wordlist=wordlist,
        )
        for record in records
    }
    apply_collection_checks(records, findings_by_index)

    report = build_report(
        records,
        findings_by_index,
        show_token=args.show_token,
        now=now,
        candidates_tried=len(wordlist) if wordlist else 0,
        jwks_reports=jwks_reports,
    )
    if args.json_output:
        payload = {
            "tool": "jwt-autopsy",
            "version": __version__,
            "config": report["config"],
            "tokens": report["tokens"],
            "jwks": report["jwks"],
            "summary": report["summary"],
        }
        try:
            rendered = json.dumps(
                payload, indent=2, ensure_ascii=False, default=str,
                allow_nan=False,
            )
        except (RecursionError, TypeError, ValueError):
            # Pathologically nested claims: keep the report, drop the depth.
            for entry in payload["tokens"]:
                entry["claims"] = "<redacted>"
                entry["header"] = (
                    None if entry.get("header") is None else "<redacted>"
                )
            rendered = json.dumps(
                payload, indent=2, ensure_ascii=False, default=str,
                allow_nan=False,
            )
        print(rendered)
    else:
        print(format_human(report))

    has_findings = any(findings_by_index[r.index] for r in records)
    has_errors = any(r.parse_errors for r in records)
    has_jwks_findings = any(
        entry["findings"]
        for doc in jwks_reports
        for entry in doc["keys"]
    )
    return 1 if (has_findings or has_errors or has_jwks_findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
