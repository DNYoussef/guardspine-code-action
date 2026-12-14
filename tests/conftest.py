"""Shared fixture: put a test in pull-request mode the way GitHub does.

PR mode is the event payload carrying `pull_request`, and the governing base
is its `base.sha` (see entrypoint._pr_base). GITHUB_BASE_REF is removed on
purpose: pull_request_review events never set it.
"""

import json
import os
import subprocess

import pytest


@pytest.fixture(autouse=True)
def _no_ambient_runner_env(monkeypatch):
    """Tests see only the GitHub environment they set themselves.

    A GitHub Actions runner sets GITHUB_EVENT_NAME, GITHUB_EVENT_PATH,
    GITHUB_SHA and the rest for the job that runs the suite; a test that
    forgets one would otherwise read the CI job's value and pass or fail
    depending on where it runs.
    """
    for name in list(os.environ):
        if name.startswith(("GITHUB_", "RUNNER_")) or name in ("CI", "ACTIONS_ID_TOKEN_REQUEST_URL",
                                                              "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
            monkeypatch.delenv(name, raising=False)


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
