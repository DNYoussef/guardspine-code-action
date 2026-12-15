"""A stage whose text went out unredacted (fail_closed off) is recorded as failed_open."""
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from entrypoint import _init_sanitization_summary, _record_sanitization_stage, main
from src.pii_shield import PIIShieldClient, PIIShieldResult
from tests.test_entrypoint_pii_shield import _make_env, _make_pii_client, _make_stubs


def _passthrough_result():
    client = PIIShieldClient(enabled=True, mode="auto", fail_closed=False)
    with patch.object(client, "_sanitize_remote", side_effect=RuntimeError("engine down")):
        return client.sanitize_diff('+token = "ghp_example"\n')


def test_engine_error_is_recorded_as_failed_open(capsys):
    result = _passthrough_result()
    assert result.provider == "passthrough"
    summary = _init_sanitization_summary(result, "sha256:00000000")
    summary = _record_sanitization_stage(summary, "ai_prompt", result)
    assert summary["method"] == "none"
    assert summary["status"] == "failed_open"
    out = capsys.readouterr().out
    assert "failed open for ai_prompt" in out
    assert "no redactable content detected" not in out


def test_failed_open_status_is_not_overwritten_by_a_later_stage():
    failed = _passthrough_result()
    summary = _init_sanitization_summary(failed, "sha256:00000000")
    summary = _record_sanitization_stage(summary, "ai_prompt", failed)
    redacted = PIIShieldResult(**{**failed.__dict__, "provider": "pii-shield-wasi",
                                  "changed": True, "redaction_count": 1})
    summary = _record_sanitization_stage(summary, "pr_comment", redacted)
    assert summary["method"] == "none"
    assert summary["status"] == "failed_open"


def test_json_fallback_reports_passthrough():
    client = PIIShieldClient(enabled=True, mode="auto", fail_closed=False)
    fake = PIIShieldResult(sanitized_text="{not json", changed=True, redaction_count=2,
                           redactions_by_type={"email": 2}, mode="wasm-local",
                           provider="pii-shield-wasi", input_hash="sha256:a",
                           output_hash="sha256:b")
    with patch.object(client, "sanitize_text", return_value=fake):
        doc, result = client.sanitize_json_document({"a": "b"}, purpose="sarif")
    assert doc == {"a": "b"}
    assert result.provider == "passthrough"
    assert result.changed is False
    assert result.redaction_count == 0


def _run_with_bundle_stage(bundle_side_effect):
    StubAnalyzer, StubClassifier, packet, raw_diff = _make_stubs()
    pii_client = _make_pii_client(raw_diff)
    pii_client.sanitize_diff.return_value = PIIShieldResult(
        sanitized_text=raw_diff + "x", changed=True, redaction_count=1,
        redactions_by_type={}, mode="wasm-local", provider="pii-shield-wasi",
        input_hash="sha256:in", output_hash="sha256:out")
    pii_client.sanitize_json_document.side_effect = bundle_side_effect
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        event_path = workspace / "event.json"
        event_path.write_text(json.dumps({"pull_request": {"number": 2}}), encoding="utf-8")
        gh = MagicMock()
        gh.get_repo.return_value.get_pull.return_value = MagicMock(
            number=2, title="PR", state="open", mergeable=True)
        env = _make_env(workspace, event_path, INPUT_GENERATE_BUNDLE="true",
                        INPUT_PII_SHIELD_SANITIZE_BUNDLE="true")
        with patch.dict(os.environ, env, clear=False), \
             patch("entrypoint.Github", return_value=gh), \
             patch("entrypoint.fetch_pr_diff", return_value=raw_diff), \
             patch("entrypoint.DiffAnalyzer", StubAnalyzer), \
             patch("entrypoint.RiskClassifier", StubClassifier), \
             patch("entrypoint.PIIShieldClient", return_value=pii_client), \
             patch("entrypoint.DecisionEngine") as mock_engine, \
             patch("entrypoint.render_decision_card", return_value="card"), \
             patch("entrypoint.BundleGenerator") as mock_gen:
            mock_engine.return_value.decide.return_value = packet
            mock_gen.return_value.create_bundle.return_value = {
                "bundle_id": "b1", "analysis_snapshot": {}}
            with pytest.raises(SystemExit) as ctx:
                main()
        assert ctx.value.code == 0
        saved = list((workspace / ".guardspine" / "bundles").glob("*.json"))
        assert len(saved) == 1
        return json.loads(saved[0].read_text(encoding="utf-8"))


def test_saved_bundle_records_a_bundle_stage_exception():
    bundle = _run_with_bundle_stage(RuntimeError("boom"))
    assert bundle["sanitization"]["status"] == "failed_open"
    assert bundle["sanitization"]["method"] == "none"
    assert bundle["analysis_snapshot"]["sanitization"]["status"] == "failed_open"


def test_saved_bundle_records_a_bundle_stage_passthrough():
    def passthrough(document, purpose="json_document"):
        return document, PIIShieldResult(
            sanitized_text=json.dumps(document), changed=False, redaction_count=0,
            redactions_by_type={}, mode="auto", provider="passthrough",
            input_hash="sha256:x", output_hash="sha256:x")
    bundle = _run_with_bundle_stage(passthrough)
    assert bundle["sanitization"]["status"] == "failed_open"
    assert bundle["sanitization"]["method"] == "none"
