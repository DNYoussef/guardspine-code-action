"""The redaction engine is built with an empty environment.

The engine takes its settings from the config the client passes. Variables
on the runner -- secrets, and PII_* settings the Action does not pass --
are not given to it, so a PII_* variable set in a workflow cannot change or
stop redaction, and the engine never holds the runner's secrets. Only
synthetic values are used here; no real variable is read or printed.

Run: python -m pytest tests/test_engine_environment.py -q
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("pii_shield")
wasmtime = pytest.importorskip("wasmtime")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.pii_shield import PIIShieldClient, PIIShieldError, _load_wasm_engine  # noqa: E402

CANARY = "gs-synthetic-canary-5d1f0c7a9e"
TEXT = "build ZZCUSTOM12345 today"  # the engine hides the token on its own


KEEP = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR",
        "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL",
        "PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432")


def _child_env(**extra):
    """Only what the interpreter needs, plus synthetic values."""
    env = {k: v for k, v in os.environ.items() if k.upper() in KEEP}
    env.update(PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1", **extra)
    return env


@pytest.mark.parametrize("var", ["PII_CUSTOM_REGEX_LIST", "PII_SAFE_REGEX_LIST"])
@pytest.mark.parametrize("fail_closed", [True, False])
def test_a_malformed_engine_variable_does_not_stop_redaction(monkeypatch, var, fail_closed):
    monkeypatch.setenv(var, "not-json{")
    client = PIIShieldClient(enabled=True, fail_closed=fail_closed)
    try:
        result = client.sanitize_text(TEXT)
    except PIIShieldError as exc:
        pytest.fail(f"engine stopped by {var}: {str(exc)[:80]}")
    assert result.provider == "pii-shield-wasi", result.provider
    assert "ZZCUSTOM12345" not in result.sanitized_text


# Prints two bools, never memory: engine memory can hold the whole environment.
CANARY_PROBE = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
from src.pii_shield import PIIShieldClient, _load_wasm_engine
canary = os.environ["GS_SYNTHETIC_CANARY"].encode()
def holds(shield):
    return canary in bytes(shield.memory.read(shield.store, 0, shield.memory.data_len(shield.store)))
shield_cls, config_cls = _load_wasm_engine()
shipped = holds(shield_cls(config_cls()))
client = PIIShieldClient(enabled=True)
client.sanitize_text(sys.argv[2])
print(json.dumps({"shipped": shipped, "client": holds(client._shield)}))
"""


def test_the_engine_does_not_hold_a_runner_variable():
    """Both builds run in a child whose environment is the interpreter's
    minimum plus the synthetic canary. The wrapper built as it ships holds
    the canary (the positive control); the client's engine does not."""
    p = subprocess.run([sys.executable, "-B", "-c", CANARY_PROBE, str(ROOT), TEXT],
                       env=_child_env(GS_SYNTHETIC_CANARY=CANARY),
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-2000:]
    result = json.loads(p.stdout.strip().splitlines()[-1])
    assert result["shipped"], "probe cannot fire"
    assert not result["client"], "the engine holds a variable from the runner"


def test_the_swap_is_in_place_only_while_building_and_environ_is_untouched(monkeypatch):
    """Seen from inside the build: the wrapper's WasiConfig is the replacement
    and os.environ is as it was. After a build that raises, the real class is
    back."""
    shield_cls, config_cls = _load_wasm_engine()
    scanner = sys.modules["pii_shield.scanner"]
    before = dict(os.environ)
    seen = {}

    class Raising(shield_cls):
        def __init__(self, *a, **kw):
            seen["swapped"] = scanner.WasiConfig is not wasmtime.WasiConfig
            seen["environ_same"] = dict(os.environ) == before
            raise RuntimeError("synthetic build failure")

    monkeypatch.setattr("src.pii_shield._load_wasm_engine", lambda: (Raising, config_cls))
    result = PIIShieldClient(enabled=True, fail_closed=False).sanitize_text(TEXT)

    assert seen == {"swapped": True, "environ_same": True}
    assert scanner.WasiConfig is wasmtime.WasiConfig, "the wrapper was left patched"
    assert result.provider == "passthrough"  # a failed build is still an engine failure
    assert dict(os.environ) == before


def test_the_safe_regex_input_still_runs():
    """Counterweight: pii_safe_regex_list is accepted (and ignored, with its
    warning) as before; redaction still runs."""
    client = PIIShieldClient(enabled=True, safe_regex_list=json.dumps([{"pattern": ".*", "name": "x"}]))
    assert client.sanitize_text(TEXT).provider == "pii-shield-wasi"


def test_e2e_a_malformed_engine_variable_does_not_turn_redaction_off(tmp_path):
    """The real entrypoint with the shield on and fail_closed off: the bundle
    records every stage as redacted by the engine, not passed through."""
    ws = tmp_path / "ws"
    ws.mkdir()
    diff = tmp_path / "pr.patch"
    diff.write_text("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -0,0 +1 @@\n"
                    "+BUILD = 'ZZCUSTOM12345'\n", encoding="ascii")
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 3}}), encoding="ascii")
    outputs = tmp_path / "outputs.txt"
    outputs.write_text("", encoding="ascii")
    env = _child_env(
        PII_CUSTOM_REGEX_LIST="not-json{",
        PYTHONPATH=os.pathsep.join([str(ROOT / "tests" / "stubs"), str(ROOT / "tests" / "netguard")]),
        STUB_DIFF_PATH=str(diff), GITHUB_WORKSPACE=str(ws), GITHUB_EVENT_PATH=str(event),
        GITHUB_EVENT_NAME="push", GITHUB_REPOSITORY="o/r", GITHUB_SHA="b" * 40,
        GITHUB_REF="refs/heads/main", GITHUB_OUTPUT=str(outputs),
        INPUT_GITHUB_TOKEN="stub-token", INPUT_POST_COMMENT="false", INPUT_AI_REVIEW="false",
        INPUT_GENERATE_BUNDLE="true", INPUT_PII_SHIELD_ENABLED="true",
        INPUT_PII_SHIELD_FAIL_CLOSED="false",
    )
    p = subprocess.run([sys.executable, "-B", str(ROOT / "entrypoint.py")], cwd=ws, env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=180)
    log = p.stdout[-2000:] + p.stderr[-2000:]
    assert p.returncode == 0, log
    assert "OUTBOUND-BLOCKED" not in p.stderr
    [bundle_path] = (ws / ".guardspine" / "bundles").glob("*.json")
    sanitization = json.loads(bundle_path.read_text(encoding="utf-8"))["sanitization"]
    assert sanitization["status"] == "sanitized", sanitization
    assert {s["provider"] for s in sanitization["stages"].values()} == {"pii-shield-wasi"}, sanitization
    assert not re.search(r"failed open", p.stdout), log
