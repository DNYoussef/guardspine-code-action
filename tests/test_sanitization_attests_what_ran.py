"""The bundle's sanitization block says what ran, per stage, for each mode.

These drive main() with the real PIIShieldClient built from the action
inputs. Only the engine call itself (_redact) is replaced, because the
pii-shield-wasi package is not a test dependency; everything between the
inputs and the saved bundle is the shipped code.
"""
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from entrypoint import main
from src.pii_shield import PIIShieldClient
from tests.test_entrypoint_pii_shield import _make_env, _make_stubs

TOKEN = "[HIDDEN:abc123]"


def _engine_hides(word):
    def redact(self, text):
        return text.replace(word, TOKEN)
    return redact


def _engine_fails(self, text):
    raise RuntimeError("engine down")


def _run(engine, **inputs):
    """Run main() once; return (exit code, saved bundle or None)."""
    StubAnalyzer, StubClassifier, packet, raw_diff = _make_stubs()
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        event_path = workspace / "event.json"
        event_path.write_text(json.dumps({"pull_request": {"number": 2}}), encoding="utf-8")
        gh = MagicMock()
        gh.get_repo.return_value.get_pull.return_value = MagicMock(
            number=2, title="PR", state="open", mergeable=True)
        env = _make_env(workspace, event_path, INPUT_GENERATE_BUNDLE="true",
                        INPUT_PII_SHIELD_SANITIZE_SARIF="false", **inputs)
        # No endpoint anywhere: the case the inputs documentation is about.
        env["INPUT_PII_SHIELD_ENDPOINT"] = ""
        with patch.dict(os.environ, env, clear=False), \
             patch.object(PIIShieldClient, "_redact", engine), \
             patch("entrypoint.Github", return_value=gh), \
             patch("entrypoint.fetch_pr_diff", return_value=raw_diff), \
             patch("entrypoint.DiffAnalyzer", StubAnalyzer), \
             patch("entrypoint.RiskClassifier", StubClassifier), \
             patch("entrypoint.DecisionEngine") as mock_engine, \
             patch("entrypoint.render_decision_card", return_value="card"), \
             patch("entrypoint.BundleGenerator") as mock_gen:
            mock_engine.return_value.decide.return_value = packet
            mock_gen.return_value.create_bundle.return_value = {
                "bundle_id": "b1", "analysis_snapshot": {}}
            with pytest.raises(SystemExit) as ctx:
                main()
        saved = list((workspace / ".guardspine" / "bundles").glob("*.json"))
        bundle = json.loads(saved[0].read_text(encoding="utf-8")) if saved else None
        return ctx.value.code, bundle


def test_auto_mode_without_an_endpoint_attests_the_engine_that_changed_the_text():
    code, bundle = _run(_engine_hides("x = 1"), INPUT_PII_SHIELD_MODE="auto")
    assert code == 0
    block = bundle["sanitization"]
    assert block["stages"]["ai_prompt"] == {
        "mode": "wasm-local", "provider": "pii-shield-wasi", "text_changed": True}
    assert block["method"] == "deterministic_hmac"
    assert block["status"] == "sanitized"


def test_the_bundle_stage_does_not_redact_the_attestation_itself():
    """The real engine has been seen hiding "pii-shield-wasi" inside the
    block when it sanitizes the bundle. The saved block must be the summary
    as recorded, and it must include the bundle stage."""
    def engine(self, text):
        return text.replace("x = 1", TOKEN).replace("pii-shield-wasi", TOKEN)
    code, bundle = _run(engine, INPUT_PII_SHIELD_MODE="auto",
                        INPUT_PII_SHIELD_SANITIZE_BUNDLE="true")
    assert code == 0
    for block in (bundle["sanitization"], bundle["analysis_snapshot"]["sanitization"]):
        assert block["stages"]["ai_prompt"]["provider"] == "pii-shield-wasi"
        assert block["stages"]["evidence_bundle"]["provider"] == "pii-shield-wasi"
        assert block["token_format"] == "[HIDDEN:<id>]"


def test_auto_mode_that_found_nothing_says_the_engine_ran_and_changed_nothing():
    code, bundle = _run(_engine_hides("not in the diff"), INPUT_PII_SHIELD_MODE="auto")
    assert code == 0
    block = bundle["sanitization"]
    assert block["stages"]["ai_prompt"] == {
        "mode": "wasm-local", "provider": "pii-shield-wasi", "text_changed": False}
    assert block["status"] == "none"


def test_auto_mode_engine_failure_fail_open_attests_that_nothing_ran():
    code, bundle = _run(_engine_fails, INPUT_PII_SHIELD_MODE="auto",
                        INPUT_PII_SHIELD_FAIL_CLOSED="false")
    assert code == 0
    block = bundle["sanitization"]
    assert block["stages"]["ai_prompt"]["provider"] == "passthrough"
    assert block["stages"]["ai_prompt"]["text_changed"] is False
    assert block["method"] == "none"
    assert block["status"] == "failed_open"


def test_auto_mode_engine_failure_fail_closed_stops_before_any_bundle():
    code, bundle = _run(_engine_fails, INPUT_PII_SHIELD_MODE="auto",
                        INPUT_PII_SHIELD_FAIL_CLOSED="true")
    assert code == 1
    assert bundle is None


@pytest.mark.parametrize("fail_closed", ["true", "false"])
def test_local_mode_with_the_shield_on_stops_before_any_bundle(fail_closed):
    """local performs no redaction, so it must never reach a bundle that
    carries a sanitization block -- whatever fail_closed says."""
    code, bundle = _run(_engine_hides("x = 1"), INPUT_PII_SHIELD_MODE="local",
                        INPUT_PII_SHIELD_FAIL_CLOSED=fail_closed)
    assert code == 1
    assert bundle is None
