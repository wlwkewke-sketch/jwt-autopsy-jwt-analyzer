# jwt-autopsy

[![CI](https://github.com/kayal-cyber/jwt-autopsy-jwt-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/jwt-autopsy-jwt-analyzer/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/jwt-autopsy-jwt-analyzer?style=social)](https://github.com/kayal-cyber/jwt-autopsy-jwt-analyzer)

> Offline autopsy for JWT/JWS/JWE tokens you already hold. Batch header and
> claims review with explained, redacted findings. Nothing leaves your machine.

`jwt-autopsy` takes tokens from arguments, stdin, text files, or HAR captures
and reports what each token is and what looks wrong with it: unsigned tokens,
missing or very long expiry, key-source headers (`jku`, `jwk`, `x5u`), suspicious
`kid` values, secret-looking claim names, privilege-bearing claims worth
tampering with when you test signature verification, duplicate JSON keys,
signatures whose length cannot match the stated `alg`, and malformed encodings.
Every finding has a severity, a plain-language explanation, and a fix.
Signatures, embedded key material, sensitive claim values, and any recovered weak
secret are redacted by default, so the report is safe to paste into notes or tickets.

## Why another tool?

jwt.io decodes one token at a time and asks you to paste a real client token into
a third-party website. Attack-focused JWT tools forge and brute-force, which is a
different job. jwt-autopsy does the batch question neither answers: it autopsies a
whole collection of captured tokens offline, groups them by alg, issuer, and kid,
computes lifetime statistics, flags the same identity issued under both HMAC and
asymmetric algorithms (the offline indicator for RS256-to-HS256 confusion), and
checks HS* secrets only against a wordlist you supply yourself. It also audits
a JWKS document you supply (never fetched) and flags claims that hide a
base64-encoded serialized or compressed payload.

## Features

- Parses JWS (3 segments) and JWE (5 segments) tokens, including missing base64url
  padding, unicode claims, and duplicate JSON keys. Malformed tokens are reported,
  not silently dropped. Short payload segments (`{}` encodes to `e30`) are found
  in surrounding text, and RFC 7797 detached payloads (`b64: false`, empty payload
  segment) are recognized: their claims live outside the token and are reported
  as not present, not as malformed.
- Findings with severity (critical to info), explanation, and remediation:
  `alg: none` in any casing, missing or non-canonical alg, empty signature,
  signature length that cannot match the alg (HS digest sizes, ES raw R||S
  sizes including 132 bytes for ES512, EdDSA sizes, and RSA signatures under
  256 bytes, which mean a sub-2048-bit key or a truncated signature),
  missing `exp`, long-lived and far-future tokens, expired tokens, `nbf` in the
  future, non-numeric time claims, wrong-typed registered claims (`iss`, `sub`,
  and `jti` must be strings; `aud` a string or list of strings), inconsistent
  time claims (`exp` not after `iat`, or `nbf` after `exp`), `jku`/`x5u`/`jwk`
  key-source headers, `x5c` chains, malformed `crit` headers, invalid RFC 7797
  `b64` headers, missing or unknown JWE `enc` or `zip`, JWE
  segments that are empty or the wrong size for their `enc` (IV and tag
  lengths are fixed per `enc` in RFC 7518; direct algos `dir` and `ECDH-ES`
  legitimately carry an empty encrypted-key segment), path-shaped
  or injection-shaped `kid` values, sensitive claim names (matched on whole
  name segments, so `passport` does not trip the `password` rule),
  privilege-bearing claims flagged as tamper targets, and duplicate keys.
- Collection view: counts by alg, issuer, and kid, lifetime min/median/max,
  duplicate token fingerprints, and the HS*/asymmetric mix check per issuer/kid.
- Nested encoded-claim scan: long string claims are base64-decoded and checked
  for recognizable payloads (Python pickle, Java serialization, PHP serialized
  strings, gzip and zlib streams). Only the claim path, kind, and decoded
  length are reported; the value stays redacted. Plain long base64 that
  decodes to unrecognizable bytes does not fire.
- Offline JWKS audit (`--jwks-file FILE`, repeatable, `-` for stdin): private
  parameters (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`), duplicate `kid`, missing
  `kid` on signing keys, `use`/`kty`/`alg` contradictions, RSA moduli under
  2048 bits or exponent 1, and EC points whose coordinates do not fit the
  named curve. Key values are never printed. The file is read, never fetched,
  and a JWKS file can be audited on its own with no tokens.
- Optional weak-secret check: `--wordlist FILE` verifies HS256/384/512 signatures
  offline against your file only. No network, no built-in wordlist.
- Input from token arguments, stdin, text/log files (tokens embedded in log lines
  are found; `Bearer ` prefixes and percent-encoded tokens are handled), and HAR
  files (request and response headers, cookies, query strings, request bodies,
  response redirect URLs, and response bodies, including base64-encoded bodies,
  are scanned).
- Human-readable report and `--json` output. Tokens and secrets are redacted by
  default; `--show-token` opts into full values for your own terminal.
- Standard library only at runtime. No network mode exists.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/jwt-autopsy-jwt-analyzer
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/jwt-autopsy-jwt-analyzer
cd jwt-autopsy-jwt-analyzer
pip install .
```

## Quick start

```bash
pip install .
jwt-autopsy --demo
```

`--demo` builds one synthetic token in memory (a `password` claim, a
privilege claim, and a zlib blob) and runs the full report on it. Exit code 1
means findings, which is the point of the demo. The first line is the verdict;
each finding then shows what it is, why it matters, and a `Next step:` fix.

## Usage

```bash
# Analyze tokens passed as arguments
jwt-autopsy "$TOKEN1" "$TOKEN2"

# Read from stdin (one token per line, or tokens inside log lines)
cat captured.log | jwt-autopsy --stdin

# Read a text file of tokens / a log with embedded tokens
jwt-autopsy --file tokens.txt --file proxy.log

# Extract tokens from a HAR capture (headers, cookies, query, bodies)
jwt-autopsy --har capture.har

# Audit a JWKS file you already have (offline; may be combined with tokens)
jwt-autopsy --jwks-file jwks.json
echo '{"keys":[...]}' | jwt-autopsy --jwks-file -

# See a full report with no input of your own
jwt-autopsy --demo

# Check HS* secrets offline against your own wordlist
jwt-autopsy --wordlist rockyou-small.txt --file tokens.txt

# Machine-readable output for scripts
jwt-autopsy --json --file tokens.txt

# Show full tokens and values (default is redacted)
jwt-autopsy --show-token "$TOKEN"

# Pin the reference time so expiry findings are reproducible
jwt-autopsy --now 2026-01-01T00:00:00Z --file tokens.txt

jwt-autopsy --help     # full option list
jwt-autopsy --version
```

Options:

- `--max-lifetime-hours HOURS` sets the threshold for the `LONG_LIVED` finding
  (default 24; over 30 days the severity rises to high).
- `--now EPOCH_OR_ISO` sets the reference time for expiry/`nbf` checks. Accepts
  epoch seconds or ISO 8601.
- `--show-token` reveals full tokens, signature values, sensitive claim values,
  and any recovered weak secret. Leave it off when saving output.

Exit codes: `0` when no token or JWKS key produced a finding, `1` when at
least one finding or malformed token was present, `2` on usage errors (no
tokens found, unreadable input file, bad `--now` value, malformed JWKS).

## Example output

Synthetic token (invented secret, fixed reference time), run as:

```bash
jwt-autopsy --now 1800000000 eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0yMDI0LTAxIn0.eyJzdWIiOiJ1c2VyLTQyIiwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIuZXhhbXBsZS50ZXN0IiwiYXVkIjoiYXBpIiwiaWF0IjoxNzk5OTk5NDAwLCJuYmYiOjE3OTk5OTk0MDAsImV4cCI6MTgwMDAwMzYwMCwicGFzc3dvcmQiOiJpbnZlbnRlZC1leGFtcGxlLXZhbHVlIiwicm9sZSI6InJlYWRlciJ9._DP4jczjLOUCLJ7g_FcM_tTKxBMNXayIrzne3aWKm98
```

```text
Verdict: 2 findings need your attention (high=1, info=1) in 1 token.
Tokens analyzed: 1 (JWS 1, JWE 0, malformed 0)

[1] JWS fp=5bedd52bc05e7c1c src=argument 1  alg=HS256 typ=JWT kid=key-2024-01
    header: {"alg": "HS256", "typ": "JWT", "kid": "key-2024-01"}
    claims:
      sub: "user-42"
      iss: "https://issuer.example.test"
      aud: "api"
      iat: 1799999400
      nbf: 1799999400
      exp: 1800003600
      password: "<redacted>"
      role: "reader"
    signature: <redacted, 32 bytes, sha256:a5a669b5886a7712>
    findings (2):
      [HIGH] SENSITIVE_CLAIM: Sensitive-looking claim name
          Claim(s) password have name(s) that suggest secret or sensitive data. JWT payloads are base64url, not encrypted: anyone holding the token can read the value. Values are redacted in this report.
          Next step: Remove secrets and sensitive data from token claims. Use opaque IDs in the token and look the real data up server-side.
      [INFO] PRIVILEGE_CLAIM: Privilege-bearing claim (tamper target)
          Claim(s) role decide what the caller may do (role, scope, admin flag, tenant, and similar). When testing signature verification, these are the values to try changing in a copy: if the service accepts a modified value, verification is not actually happening. Values are not printed here.
          Next step: Confirm the service derives privileges from the verified claims only, and re-checks them server-side after signature verification succeeds.

Summary
  by alg: HS256=1
  by issuer: https://issuer.example.test=1
  by kid: key-2024-01=1
  findings: critical=0, high=1, medium=0, low=0, info=1
  lifetimes (n=1): min 1h 10m, median 1h 10m, max 1h 10m
```

JWKS audit, run on the synthetic two-key `jwks-example.json` shipped in
this repo (a private `d` parameter, a 1024-bit RSA modulus, and a short
EC coordinate):

```bash
jwt-autopsy --jwks-file jwks-example.json
```

```text
Verdict: 3 findings need your attention (critical=1, high=1, medium=1) in 2 JWKS keys.
Tokens analyzed: 0 (JWS 0, JWE 0, malformed 0)

JWKS jwks-example.json: 2 key(s)
  [1]  kid=rsa-2024-01 kty=RSA
    findings (2):
      [CRITICAL] JWKS_PRIVATE_KEY: JWKS contains private key material
          Key 1 (kid 'rsa-2024-01') carries private parameter(s): d. A JWKS is meant to publish public keys only; anyone who can read this document can use the private half. Values are not printed here.
          Next step: Remove every private parameter from the published JWKS, rotate the affected key, and treat tokens signed with it as forgeable by anyone who saw the document.
      [HIGH] JWKS_RSA_TOO_SMALL: RSA modulus under 2048 bits
          Key 1 (kid 'rsa-2024-01') has a 1024-bit modulus. RSA keys under 2048 bits are within reach of factoring, so signatures from this key can be forged after the work is done.
          Next step: Reissue with an RSA key of at least 2048 bits (3072 is a common step up) and retire the small key.
  [2]  kid=ec-1 kty=EC
    findings (1):
      [MEDIUM] JWKS_EC_COORD_INVALID: EC point does not match its curve
          Key 2 (kid 'ec-1'): x is 2 bytes; P-256 coordinates are always 32 bytes. A point that does not fit the named curve cannot be the key the issuer intends, and lenient parsers may pad it into one.
          Next step: Publish x and y at the exact coordinate length for crv (32, 48, or 66 bytes) and reject points that do not fit.

Summary
  by alg: <none>
  by issuer: <none>
  by kid: <none>
  findings: critical=0, high=0, medium=0, low=0, info=0
  JWKS keys: 2 (findings: critical=1, high=1, medium=1, low=0, info=0)
```

With `--json`, each token gets an entry with `fingerprint`, `kind`, redacted
`header` and `claims`, `signature` length and hash, `parse_errors`,
`duplicate_keys`, and `findings` (each with `code`, `severity`, `title`,
`detail`, `remediation`). A `detached_payload` boolean marks RFC 7797 tokens
whose claims are external (`claims` is then null). A top-level `jwks` list
carries one entry per audited JWKS document (index, `kid`, `kty`, findings;
never key values). A `summary` object carries the same counts as the text
report (`by_alg`, `by_issuer`, `by_kid`, `findings_by_severity`,
`lifetimes_seconds`, `duplicate_fingerprints`, `jwks_keys`,
`jwks_findings_by_severity`).

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests build synthetic tokens in-test with throwaway secrets. No real tokens,
no network.

## Legal & ethical use

Use this tool only on systems you own or are explicitly authorized to test,
with written permission from the system owner. Unauthorized testing may be
illegal in your jurisdiction and can cause harm. The authors accept no
responsibility for misuse. When in doubt, ask the asset owner first and
document the authorization and scope before running anything. Tokens are
credentials: handle captures accordingly, and prefer redacted output when
sharing results.

## Disclaimer

This software is provided as is, without warranty of any kind. Use it only
for authorized security testing and education, on systems you own or have
permission to test. The author takes no responsibility for misuse or damage
caused by this tool. You are responsible for having the required permission
and for complying with the laws that apply where you use it.

## License

MIT — see [LICENSE](LICENSE).

---

If jwt-autopsy helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/jwt-autopsy-jwt-analyzer

Made by [KAYAL](https://github.com/kayal-cyber)
