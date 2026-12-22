"""Secrets are hidden in a line; paths and names stay readable.

Every value here is synthetic and built at run time. These run the REAL
engine (pii-shield-wasi), nothing patched.
"""
import base64
import json
import random
import string
import sys
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.pii_shield import PIIShieldClient, PIIShieldError, _plain_words  # noqa: E402

_rng = random.Random(4840)
UP, LO, DG = string.ascii_uppercase, string.ascii_lowercase, string.digits
AN, HEX, B64 = UP + LO + DG, "0123456789abcdef", UP + LO + DG + "+/"


def _r(alphabet, n):
    return "".join(_rng.choice(alphabet) for _ in range(n))


def _luhn(prefix):
    digits = [int(d) for d in prefix] + [_rng.randint(0, 9) for _ in range(15 - len(prefix))]
    total = sum((d * 2 - 9 if d * 2 > 9 else d * 2) if i % 2 == 0 else d
                for i, d in enumerate(reversed(digits)))
    return "".join(map(str, digits)) + str((10 - total % 10) % 10)


MAKERS = {
    "aws key id": lambda: "AKIA" + _r(UP + "234567", 16),
    "aws secret": lambda: _r(B64, 40),
    "github token": lambda: "ghp_" + _r(AN, 36),
    "github pat": lambda: "github_pat_" + _r(AN, 22) + "_" + _r(AN, 59),
    "slack token": lambda: "xoxb-" + _r(DG, 12) + "-" + _r(DG, 13) + "-" + _r(AN, 24),
    "stripe key": lambda: "sk_" + "live_" + _r(AN, 24),
    "google key": lambda: "AIza" + _r(AN + "-_", 35),
    "jwt": lambda: ".".join([_r(AN + "-_", 36), _r(AN + "-_", 80), _r(AN + "-_", 43)]),
    "pem line": lambda: _r(B64, 64),
    "32-hex key": lambda: _r(HEX, 32),
    "40-hex token": lambda: _r(HEX, 40),
    "uuid key": lambda: str(uuid.UUID(int=_rng.getrandbits(128), version=4)),
    "card": lambda: _luhn(_rng.choice(["4", "51", "37"])),
    "spaced card": lambda: " ".join(_luhn("4")[i:i + 4] for i in range(0, 16, 4)),
    "email": lambda: _r(LO, 6) + "." + _r(LO, 5) + "@" + _r(LO, 7) + ".com",
    "url password": lambda: "https://" + _r(LO, 5) + ":" + _r(AN, 16) + "@db.internal/x",
}
PLANTED = [make() for make in MAKERS.values() for _ in range(10)]  # 160

FORMS = [
    "{s}", "{s}:3", "{s}=3", "{s}: yes", '"{s}":3', "-u {s}:", "https://{s}:x@h.com/",
    "app/{s}/b.py:3", "(`app/{s}.py:3`)", "/app/{s}/b.py", "./{s}", "https://h.com/{s}",
    "s3://b/{s}", 'value is {s}" ok', "it's {s}", "don't {s} won't", "x' {s}", '"{s}": "v"',
    "password: {s}", "api_key = {s}", '"token": "{s}",', "export SECRET={s}",
    "Authorization: Bearer {s}", "# don't commit {s}", "token: {s}:3", "secret {s}:3",
    "  /app/{s}/b.py", "x /app/{s}/b.py", "\t{s}:3",
]
WEAK = ["hunter2", "letmein", "Passw0rd!", "summer2024", "qwerty123", "dragon", "monkey99",
        "trustno1", "iloveyou", "admin123"]
WEAK_FORMS = ["password: {s}", "password={s}", '"password": "{s}"', "PASSWORD={s}",
              "db_password: '{s}'"]


@pytest.fixture(scope="module")
def client():
    return PIIShieldClient(enabled=True)


@pytest.fixture(scope="module")
def hidden_alone(client):
    """The planted values the engine hides when it is sent them alone."""
    return [s for s in PLANTED if client._engine_redact(s) != s]


def test_the_engine_hides_most_planted_values_alone(hidden_alone):
    # The control for the tests below.
    assert len(hidden_alone) >= 120


@pytest.mark.parametrize("form", FORMS)
def test_a_value_hidden_alone_is_hidden_in_every_form(client, hidden_alone, form):
    left = [s for s in hidden_alone if s in client._redact_line(form.replace("{s}", s))]
    assert not left, (form, len(left), left[:2])


def test_weak_passwords_named_on_their_line_stay_hidden(client):
    left = [(f, w) for f in WEAK_FORMS for w in WEAK
            if w in client._redact_line(f.replace("{s}", w))]
    assert not left


def test_every_stage_hides_a_value_before_a_colon(client, hidden_alone):
    s = hidden_alone[0]
    diff = (f"diff --git a/app/{s}:x/b.py b/app/{s}:x/b.py\n@@ -0,0 +1 @@\n"
            f"+curl -u {s}: https://x.example\n")
    assert s not in client.sanitize_diff(diff).sanitized_text
    assert s not in client.sanitize_text(f"Changed `app/{s}/b.py:3`").sanitized_text
    doc = {"summary": {"risk_drivers": [{
        "locations": [f"app/{s}/b.py:3"],
        "description": f"2 changes in crypto code (`app/{s}/b.py:1`)"}]}}
    out, _ = client.sanitize_json_document(doc, purpose="evidence_bundle")
    assert s not in str(out)


def test_a_hunk_line_is_covered_after_its_tag(client, hidden_alone):
    for s in hidden_alone[:20]:
        for body in (f"/app/{s}/b.py", f"    /app/{s}/b.py", f"{s}: yes"):
            out = client.sanitize_diff(f"@@ -0,0 +1 @@\n+{body}\n").sanitized_text
            assert s not in out, body


@pytest.mark.parametrize("line", [
    "ssn 123-45-6789 and [HIDDEN:370956]: done",
    "x[HIDDEN:370956]y and [HIDDEN:ssn]=1",
    "'[HIDDEN:abc123]' \"[HIDDEN:ssn]\":3 /[HIDDEN:def456]",
])
def test_tokens_already_in_the_line_come_through_whole(client, line):
    seen = []
    real = PIIShieldClient._engine_redact

    def spy(self, text):
        seen.append(text)
        return real(self, text)
    with patch.object(PIIShieldClient, "_engine_redact", spy):
        out = client._redact_line(line)
    for token in ("[HIDDEN:370956]", "[HIDDEN:ssn]", "[HIDDEN:abc123]", "[HIDDEN:def456]"):
        if token in line or (token == "[HIDDEN:ssn]" and "123-45-6789" in line):
            assert token in out, (token, out)
    # No piece sent alone holds part of a token.
    assert not [t for t in seen[1:] if "HIDDEN" in t or t.endswith("]")], seen


def _fails_on_a_piece(piece):
    def engine(self, text):
        if text == piece:
            raise RuntimeError("engine failed")
        return text
    return engine


@pytest.mark.parametrize("fail_closed", [True, False])
def test_a_piece_that_fails_follows_the_fail_setting(fail_closed):
    client = PIIShieldClient(enabled=True, fail_closed=fail_closed)
    line = "curl -u AKIAEXAMPLEPIECE0001: https://x.example"
    with patch.object(PIIShieldClient, "_engine_redact", _fails_on_a_piece("AKIAEXAMPLEPIECE0001")):
        if fail_closed:
            with pytest.raises(PIIShieldError):
                client.sanitize_text(line)
            with pytest.raises(PIIShieldError):
                client.sanitize_json_document({"k": line})
        else:
            result = client.sanitize_text(line)
            _, doc_result = client.sanitize_json_document({"k": line})
            assert result.sanitized_text == line
            for r in (result, doc_result):
                assert r.metadata["engine_error_type"] == "RuntimeError"


@pytest.mark.parametrize("kind", ["text", "diff", "json"])
def test_a_failed_piece_does_not_undo_the_whole_line_pass(kind, hidden_alone):
    from entrypoint import _init_sanitization_summary, _record_sanitization_stage
    client = PIIShieldClient(enabled=True, fail_closed=False)
    secret, bad = hidden_alone[0], "k7Qz_beta9x"
    line = f"key {secret} and {bad}: 1 and {hidden_alone[30]}:3"
    real = PIIShieldClient._engine_redact

    def engine(self, text):
        if text == bad:
            raise RuntimeError("engine failed")
        return real(self, text)
    with patch.object(PIIShieldClient, "_engine_redact", engine):
        if kind == "json":
            out, result = client.sanitize_json_document({"k": line})
            out = out["k"]
        else:
            result = client.sanitize_text(line) if kind == "text" else client.sanitize_diff(line)
            out = result.sanitized_text
    assert secret not in out and hidden_alone[30] not in out and "[HIDDEN:" in out
    summary = _record_sanitization_stage(_init_sanitization_summary(result, "s"), "ai_prompt", result)
    assert summary["status"] == "failed_open"
    # The next call starts clean.
    assert "engine_error_type" not in client.sanitize_text("plain words").metadata


def test_a_piece_is_asked_once_per_client(client):
    seen = []
    real = PIIShieldClient._engine_redact

    def spy(self, text):
        seen.append(text)
        return real(self, text)
    fresh = PIIShieldClient(enabled=True)
    with patch.object(PIIShieldClient, "_engine_redact", spy):
        fresh._redact_line("k7Qz_beta9x_gamma: 1")
        fresh._redact_line("k7Qz_beta9x_gamma: 2")
    assert seen.count("k7Qz_beta9x_gamma") == 1


@pytest.mark.parametrize("name", [
    "src/pii_shield.py", "tests/test_config_rubric_packs.py", ".github/workflows/codeguard.yml",
    "scripts/g_code_e2e_verify.py", "src/rubric_context.py", "real-cve/vulnerable/cve_2024_23829.patch",
    ".guardspine/risk-policy.yaml", "src/task-runner.py", "mask-values.py", "run_npm_install.sh",
    "fail_closed", "commit_sha", "pii_shield_enabled", "RiskClassifier", "expected_signals",
    "HTTP_PROXY", "src/http/client.py", "src/deserialization.py", "MAX_HTTP_RETRIES",
    "INPUT_PII_SHIELD_MODE", "use_l10n", "claude-sonnet-4-5", "HMAC-SHA256",
])
def test_paths_and_names_stay_readable(client, name):
    for form in ("{s}:3", "(`{s}:3`, `{s}:9`)", '"{s}": 1', "{s}=1", "+{s}: yes"):
        line = form.replace("{s}", name)
        assert name in client._redact_line(line), line


def _jwt():
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return ".".join([part({"alg": "HS256", "typ": "JWT"}), part({"sub": _r(LO, 8), "iat": 1700000000}), _r(AN, 43)])


def test_generated_values_are_not_taken_for_names():
    makers = {**MAKERS, "jwt, encoded": _jwt,
              "slack hook": lambda: f"hooks.slack.com/services/T{_r(UP + DG, 8)}/B{_r(UP + DG, 8)}/{_r(AN, 24)}",
              "dashed card": lambda: "card-" + "-".join(_r(DG, 4) for _ in range(4)),
              "dashed key": lambda: "-".join(_r(UP + DG, 5) for _ in range(5)),
              "20 letters": lambda: _r(LO, 20)}
    taken = {k: v for k, make in makers.items() for _ in range(500) for v in [make()]
             if any(_plain_words(f.replace("{s}", v)) for f in ("{s}", "app/{s}/b.py", "`{s}`,"))
             and k != "spaced card"}
    assert not taken


@pytest.mark.parametrize("value", [
    "sk_" + "live_BaveroNudelaFomeriTavek7", "ghp_" + "BeduroTalemiGomavePorelaDutenoCavem7",
    "AI" + "zaSyhKpvGwjXtrRbd_NmfHkzBlcQjpVtf5264", "hfxAPUTevRilsoBynKwd5738/" + "VypHnxFzgKwbJrm",
    "LCTEBRUNWIDK" + "5734", "github" + "_pat_BaveroNudelaFomeriTav7_BeduroTalemiGomavePorelaDutenoCavemoNorelaTelimaPodevaLavi8",
])
def test_word_like_keys_are_hidden(client, value):
    for form in ("{s}:3", "app/{s}/b.py:3", "x {s}: yes"):
        assert value not in client._redact_line(form.replace("{s}", value))


def test_text_that_only_looks_like_a_token_is_not_kept_whole(client, hidden_alone):
    for s in hidden_alone[::10]:
        for form in ("[HIDDEN: note {s}:3]", "[PII_SHIELD_DROP: {s}:3]", "[HIDDEN:[HIDDEN:{s}:3]"):
            assert s not in client._redact_line(form.replace("{s}", s)), form


def test_a_line_break_in_a_piece_answer_is_a_failure():
    def engine(self, text):
        return "a\nb" if text == "k7Qz_beta9x" else text.replace("\n", "")
    client = PIIShieldClient(enabled=True, fail_closed=True)
    with patch.object(PIIShieldClient, "_engine_redact", engine), pytest.raises(PIIShieldError):
        client.sanitize_text("x k7Qz_beta9x y")
    assert "k7Qz_beta9x" not in client._piece_answers


def test_the_whole_line_is_judged_as_written(client):
    seen = []
    with patch.object(PIIShieldClient, "_engine_redact", lambda self, text: seen.append(text) or text):
        PIIShieldClient(enabled=True)._redact_line("password: abc and k7Qz_beta9x")
    assert seen[0] == "password: abc and k7Qz_beta9x"
