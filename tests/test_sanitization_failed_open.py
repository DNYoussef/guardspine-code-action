"""When the engine fails and fail_closed is off, the bundle records that nothing ran."""
import os
import sys
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from entrypoint import _init_sanitization_summary, _record_sanitization_stage
from src.pii_shield import PIIShieldClient


def _passthrough_result():
    client = PIIShieldClient(enabled=True, mode="auto", fail_closed=False)
    with patch.object(client, "_sanitize_remote", side_effect=RuntimeError("engine down")):
        return client.sanitize_diff('+token = "ghp_example"\n')


def test_failed_open_summary_says_nothing_ran(capsys):
    result = _passthrough_result()
    assert result.provider == "passthrough"
    summary = _init_sanitization_summary(result, "sha256:00000000")
    summary = _record_sanitization_stage(summary, "ai_prompt", result)
    assert summary["method"] == "none"
    assert summary["status"] == "failed_open"
    assert "failed open" in capsys.readouterr().out


def test_failed_open_status_is_not_overwritten_by_a_later_stage():
    failed = _passthrough_result()
    summary = _init_sanitization_summary(failed, "sha256:00000000")
    summary = _record_sanitization_stage(summary, "ai_prompt", failed)
    changed = failed.__class__(**{**failed.__dict__, "provider": "pii-shield-wasi", "changed": True, "redaction_count": 1})
    summary = _record_sanitization_stage(summary, "bundle", changed)
    assert summary["method"] == "none"
    assert summary["status"] == "failed_open"
