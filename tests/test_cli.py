"""CLI tests: formats, redaction, input sources, exit codes."""

import io
import json

import pytest
from jwtfactory import NOW, clean_claims, clean_header, make_token

from jwt_autopsy import __version__
from jwt_autopsy.cli import main


def run_json(capsys, argv):
    code = main(["--json", "--now", str(NOW)] + argv)
    payload = json.loads(capsys.readouterr().out)
    return code, payload


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out

    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--stdin", "--file", "--har", "--wordlist", "--json",
                 "--show-token", "--now", "--max-lifetime-hours", "--version"):
        assert flag in out


def test_clean_token_exit_zero_and_banner(capsys):
    # Offline tool: no authorized-use banner (that notice is for tools
    # that touch the network).
    code = main(["--now", str(NOW), make_token()])
    captured = capsys.readouterr()
    assert code == 0
    assert "findings: none" in captured.out
    assert "Authorized use only" not in captured.err


def test_redaction_default_hides_signature_and_sensitive_values(capsys):
    secret_value = "do-not-print-this-password"
    token = make_token(claims=clean_claims(password=secret_value))
    signature_segment = token.split(".")[2]
    code = main(["--now", str(NOW), token])
    out = capsys.readouterr().out
    assert code == 1
    assert token not in out
    assert signature_segment not in out
    assert secret_value not in out
    assert "<redacted>" in out
    assert signature_segment[:12] not in out
    assert "user-42" in out  # ordinary claims stay visible


def test_show_token_reveals_everything(capsys):
    secret_value = "do-not-print-this-password"
    token = make_token(claims=clean_claims(password=secret_value))
    code = main(["--now", str(NOW), "--show-token", token])
    out = capsys.readouterr().out
    assert code == 1
    assert token in out
    assert secret_value in out


def test_json_output_shape_and_grouping(capsys):
    rs = make_token(header=clean_header(alg="RS256", kid="rs-key"))
    hs = make_token()
    code, payload = run_json(capsys, [rs, hs])
    assert payload["tool"] == "jwt-autopsy"
    assert payload["version"] == __version__
    assert payload["summary"]["total"] == 2
    assert payload["summary"]["by_alg"] == {"HS256": 1, "RS256": 1}
    assert payload["summary"]["by_issuer"] == {"https://issuer.example.test": 2}
    assert payload["summary"]["by_kid"] == {"key-2024-01": 1, "rs-key": 1}
    hs_entry = payload["tokens"][1]
    rs_entry = payload["tokens"][0]
    for entry in (rs_entry, hs_entry):
        mix = [f for f in entry["findings"] if f["code"] == "ALG_CONFUSION_MIX"]
        assert len(mix) == 1  # one merged finding per token, both algs
    assert "token" not in hs_entry
    assert hs_entry["signature"]["length_bytes"] == 32
    assert code == 1


def test_json_redacts_jwk_and_sensitive_claims(capsys):
    token = make_token(
        header=clean_header(jwk={"kty": "RSA", "n": "keymaterial"}),
        claims=clean_claims(password="pw-value-123"),
    )
    code, payload = run_json(capsys, [token])
    entry = payload["tokens"][0]
    assert entry["header"]["jwk"] == "<redacted>"
    assert entry["claims"]["password"] == "<redacted>"
    blob = json.dumps(payload)
    assert "keymaterial" not in blob
    assert "pw-value-123" not in blob
    assert code == 1


def test_stdin_flag_and_dash_argument(capsys, monkeypatch):
    token = make_token()
    monkeypatch.setattr("sys.stdin", io.StringIO(token + "\n"))
    assert main(["--now", str(NOW), "--stdin"]) == 0
    assert "Tokens analyzed: 1" in capsys.readouterr().out

    monkeypatch.setattr("sys.stdin", io.StringIO(f"Bearer {token}\n"))
    assert main(["--now", str(NOW), "-"]) == 0
    assert "Tokens analyzed: 1" in capsys.readouterr().out


def test_file_input_with_log_line_and_malformed(tmp_path, capsys):
    token = make_token()
    path = tmp_path / "tokens.log"
    path.write_text(
        f"INFO saw {token} in traffic\nnot-a-token-line\n", encoding="utf-8"
    )
    code = main(["--now", str(NOW), "--file", str(path)])
    out = capsys.readouterr().out
    assert "Tokens analyzed: 2" in out
    assert "malformed 1" in out
    assert code == 1


def test_no_tokens_and_missing_files_are_usage_errors(capsys, tmp_path):
    assert main([]) == 2
    assert main(["--file", str(tmp_path / "missing.txt")]) == 2
    assert main(["--har", str(tmp_path / "missing.har")]) == 2
    assert main(["--wordlist", str(tmp_path / "missing.txt"), make_token()]) == 2
    assert main(["--now", "not-a-time", make_token()]) == 2


def test_invalid_har_is_usage_error(tmp_path, capsys):
    path = tmp_path / "broken.har"
    path.write_text("{not json", encoding="utf-8")
    assert main(["--har", str(path)]) == 2
    assert "error" in capsys.readouterr().err


def test_wordlist_cli_redacts_matched_secret_by_default(tmp_path, capsys):
    weak = b"letmein-cli-weak"
    token = make_token(secret=weak)
    wordlist = tmp_path / "words.txt"
    wordlist.write_text("password\nletmein-cli-weak\nadmin\n", encoding="utf-8")

    code = main(["--now", str(NOW), "--wordlist", str(wordlist), token])
    out = capsys.readouterr().out
    assert code == 1
    assert "WEAK_HMAC_SECRET" in out
    assert "letmein-cli-weak" not in out

    code = main(["--now", str(NOW), "--wordlist", str(wordlist), "--show-token", token])
    out = capsys.readouterr().out
    assert code == 1
    assert "letmein-cli-weak" in out


def test_expired_token_uses_now_reference(capsys):
    claims = clean_claims(iat=NOW - 7200, nbf=NOW - 7200, exp=NOW - 3600)
    token = make_token(claims=claims)
    code = main(["--now", str(NOW), token])
    out = capsys.readouterr().out
    assert code == 1
    assert "EXPIRED_TOKEN" in out


def test_malformed_argument_exit_one(capsys):
    code = main(["garbage"])
    out = capsys.readouterr().out
    assert code == 1
    assert "MALFORMED_TOKEN" in out


def test_bearer_prefixed_argument(capsys):
    code = main(["--now", str(NOW), f"Bearer {make_token()}"])
    assert code == 0
    assert "Tokens analyzed: 1" in capsys.readouterr().out


def test_garbage_json_summary_counts_malformed_once(capsys):
    code, payload = run_json(capsys, ["garbage.token.here"])
    assert code == 1
    summary = payload["summary"]
    assert summary["by_kind"] == {"JWS": 0, "JWE": 0, "malformed": 1}
    assert summary["malformed"] == 1
    assert summary["by_alg"] == {}
    codes = [f["code"] for f in payload["tokens"][0]["findings"]]
    assert codes == ["MALFORMED_TOKEN"]


def test_unicode_argument_no_traceback(capsys):
    code = main(["☃.☃.☃"])
    out = capsys.readouterr().out
    assert code == 1
    assert "MALFORMED_TOKEN" in out


def test_empty_file_is_usage_error(tmp_path, capsys):
    path = tmp_path / "empty.txt"
    path.write_bytes(b"")
    assert main(["--file", str(path)]) == 2
    assert "no tokens found" in capsys.readouterr().err


def test_crlf_file_input(tmp_path, capsys):
    path = tmp_path / "crlf.txt"
    path.write_bytes((make_token() + "\r\n").encode())
    code = main(["--now", str(NOW), "--file", str(path)])
    assert code == 0
    assert "Tokens analyzed: 1" in capsys.readouterr().out


def test_nested_sensitive_values_redacted(capsys):
    claims = clean_claims(
        password=["list-secret-value"],
        user={"api_key": {"nested": "deep-secret-value"}},
    )
    code, payload = run_json(capsys, [make_token(claims=claims)])
    blob = json.dumps(payload)
    assert "list-secret-value" not in blob
    assert "deep-secret-value" not in blob
    assert payload["tokens"][0]["claims"]["password"] == "<redacted>"
    assert code == 1


def test_privilege_claim_shown_as_tamper_target(capsys):
    token = make_token(claims=clean_claims(role="reader"))
    code = main(["--now", str(NOW), token])
    out = capsys.readouterr().out
    assert code == 1
    assert "PRIVILEGE_CLAIM" in out
    assert "tamper target" in out


def test_nonfinite_now_and_max_lifetime_are_usage_errors(capsys):
    token = make_token()
    for argv in (
        ["--now", "inf", token],
        ["--now", "nan", token],
        ["--now", "1e400", token],
        ["--now", "", token],
        ["--max-lifetime-hours", "inf", token],
        ["--max-lifetime-hours", "nan", token],
        ["--max-lifetime-hours=0", token],
        ["--max-lifetime-hours=-1", token],
    ):
        argv = ["--now", str(NOW), *argv] if "--now" not in argv else argv
        assert main(argv) == 2, argv
        capsys.readouterr()


def test_huge_exp_json_exit_one_without_traceback(capsys):
    token = make_token(claims=clean_claims(exp=10**400, iat=0))
    code, payload = run_json(capsys, [token])
    assert code == 1
    codes = [f["code"] for f in payload["tokens"][0]["findings"]]
    assert "INVALID_TIME_CLAIM" in codes


def test_overflowed_float_claim_keeps_json_output_valid(capsys):
    token = make_token(raw_claims='{"exp": 1e999, "iat": 0, "custom": 1e999}')
    assert main(["--json", "--now", str(NOW), token]) == 1
    out = capsys.readouterr().out
    assert "Infinity" not in out
    assert "NaN" not in out
    payload = json.loads(out)
    assert payload["tokens"][0]["claims"]["custom"] == "inf"


def test_unicode_claim_survives_cp1252_stdout(monkeypatch):
    raw = io.BytesIO()
    wrapper = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
    monkeypatch.setattr("sys.stdout", wrapper)
    token = make_token(claims=clean_claims(name="Jürgen ☃"))
    assert main(["--now", str(NOW), token]) == 0
    wrapper.flush()
    assert "☃" in raw.getvalue().decode("utf-8")
