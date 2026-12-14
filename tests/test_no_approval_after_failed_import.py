"""The approval record names a bundle. It is posted only when that bundle
reached the dashboard, so the dashboard never lists an approval for evidence
it does not hold. Runs main() end to end with the offline harness."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
# The offline GitHub stub: whichever module imports `github` first fixes it
# for the whole run, and nothing here needs the network.
sys.path.insert(0, str(ROOT / "tests" / "stubs"))

import entrypoint  # noqa: E402
from src.analyzer import AI_REVIEW_EMPTY_RUBRIC_SCORES, DiffAnalyzer  # noqa: E402


def _diff(pad_chars: int) -> str:
    return (
        "diff --git a/aaa.txt b/aaa.txt\nnew file mode 100644\n"
        "--- /dev/null\n+++ b/aaa.txt\n@@ -0,0 +1 @@\n"
        "+" + "x" * pad_chars + "\n"
        "diff --git a/svc/calc.py b/svc/calc.py\n"
        "--- a/svc/calc.py\n+++ b/svc/calc.py\n@@ -1,3 +1,2 @@\n"
        " def total(items):\n"
        "-    if not items: raise ValueError('empty')\n"
        "     return sum(items)\n"
    )


def _approve(self, provider, model, prompt):
    return json.dumps({"codeguard_review": {
        "schema_version": "codeguard.ai_review.v1",
        "summary": "ok", "intent": "feature", "concerns": [],
        "risk_assessment": "approve", "confidence": 0.95,
        "rubric_scores": AI_REVIEW_EMPTY_RUBRIC_SCORES,
    }}), {"model_id": model}


class _PR:
    number = 1
    title = "t"
    # What BundleGenerator and main() read from a pull request.
    created_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    user = SimpleNamespace(login="u")
    base = SimpleNamespace(ref="main", sha="1" * 40)
    head = SimpleNamespace(ref="f", sha="0" * 40)

    def get_issue_comments(self):
        return []

    def create_issue_comment(self, body):
        return None


class _GH:
    def __init__(self, *args, **kwargs):
        pass

    def get_repo(self, name):
        return SimpleNamespace(get_pull=lambda number: _PR())


def _run_main(tmp_path, monkeypatch, diff_text: str, env=None):
    """main() end to end, offline: stub GitHub, a stubbed model, auto-merge off the wire."""
    import os

    for key in list(os.environ):
        if key.startswith(("GITHUB_", "INPUT_", "OPENAI", "ANTHROPIC", "OPENROUTER", "CONCENTRATE",
                           "OLLAMA", "PII_SHIELD", "STUB_", "GUARDSPINE")):
            monkeypatch.delenv(key, raising=False)
    diff = tmp_path / "pr.diff"
    diff.write_text(diff_text, encoding="utf-8")
    out = tmp_path / "github_output"
    out.write_text("", encoding="utf-8")
    ws = tmp_path / "ws"
    ws.mkdir()
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 1, "base": {
        "sha": "1" * 40, "repo": {"full_name": "stub/repo"}}}}), encoding="utf-8")
    for key, value in {
        "GITHUB_WORKSPACE": str(ws), "GITHUB_EVENT_PATH": str(event),
        "GITHUB_REPOSITORY": "stub/repo", "GITHUB_SHA": "0" * 40,
        "GITHUB_OUTPUT": str(out), "STUB_DIFF_PATH": str(diff),
        "INPUT_GITHUB_TOKEN": "stub-token", "INPUT_OPENROUTER_API_KEY": "test-key",
        "INPUT_AUTO_MERGE": "true", "INPUT_POST_COMMENT": "false",
        "INPUT_GENERATE_BUNDLE": "false", "INPUT_FAIL_ON_DASHBOARD_SYNC_ERROR": "false",
        **(env or {}),
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(entrypoint, "Github", _GH)
    monkeypatch.setattr(entrypoint, "_auto_merge", lambda *a, **k: True)
    monkeypatch.setattr(DiffAnalyzer, "_call_provider", _approve)
    with pytest.raises(SystemExit):
        entrypoint.main()


ENV = {
    "INPUT_GENERATE_BUNDLE": "true",
    "INPUT_GUARDSPINE_API_URL": "https://dashboard.example.test",
    "INPUT_GUARDSPINE_API_KEY": "gsk_test",
}


def _posts(monkeypatch, import_reply):
    calls = []

    def fake_post(url, key, path, payload):
        calls.append(path)
        return import_reply if path == "/bundles/import" else {}

    monkeypatch.setattr(entrypoint, "_post_to_backend", fake_post)
    return calls


@pytest.mark.parametrize("reply", [None, {"verified": False}])
def test_no_approval_is_posted_when_the_import_failed(tmp_path, monkeypatch, reply):
    calls = _posts(monkeypatch, reply)
    _run_main(tmp_path, monkeypatch, _diff(100), env=ENV)

    assert calls == ["/bundles/import"], calls


def test_control_the_approval_is_posted_after_a_good_import(tmp_path, monkeypatch):
    calls = _posts(monkeypatch, {"verified": True})
    _run_main(tmp_path, monkeypatch, _diff(100), env=ENV)

    assert calls == ["/bundles/import", "/approvals"], calls
