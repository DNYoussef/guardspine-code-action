"""Shared fixture: put a test in pull-request mode the way GitHub does.

PR mode is the event payload carrying `pull_request`, and the governing base
is its `base.sha` (see entrypoint._pr_base). GITHUB_BASE_REF is removed on
purpose: pull_request_review events never set it.
"""

import json
import subprocess

import pytest


@pytest.fixture
def on_pr(monkeypatch, tmp_path):
    def activate(repo, sha=None):
        if sha is None:
            sha = subprocess.run(
                ["git", "-c", f"safe.directory={repo}", "rev-parse", "main"],
                cwd=str(repo), check=True, capture_output=True, text=True,
            ).stdout.strip()
        event = tmp_path / "pr-event.json"
        event.write_text(json.dumps({"pull_request": {
            "number": 1,
            "base": {"ref": "main", "sha": sha, "repo": {"full_name": "owner/repo"}},
        }}), encoding="utf-8")
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
        monkeypatch.delenv("GITHUB_BASE_REF", raising=False)
        monkeypatch.delenv("INPUT_GITHUB_TOKEN", raising=False)  # never the real API
        return sha
    return activate
