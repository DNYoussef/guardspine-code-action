"""The event's base commit is the only authority for what governs a PR run.

pull_request.base.sha and base.repo.full_name (entrypoint._pr_base) name the
base; GITHUB_BASE_REF and base.ref take no part. The event is validated
before any policy or rubric is read. Each test below is one run whose
outcome differs from main before this consolidation (810b89d), which used
the base branch NAME (#58): see handoff ACTION-CONSOL-MAP section 7.
"""

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import entrypoint
from entrypoint import BaseFileAbsentError, RubricUnavailableError, main
from test_entrypoint_pii_shield import _make_env
from test_human_approvals import HEAD, REVIEW_RUN, _run_main

REPO = "stub/repo"


def _git(workspace: Path, *args) -> str:
    return subprocess.run(
        ["git", "-c", f"safe.directory={workspace}", "-c", "user.email=t@example.test",
         "-c", "user.name=t", *args],
        cwd=str(workspace), check=True, capture_output=True, text=True,
    ).stdout.strip()


def _repo_with_base(workspace: Path, files: dict) -> str:
    """Commit files as the base; return its SHA. No branch is named for it."""
    _git(workspace, "init", "-q")
    for rel, text in files.items():
        (workspace / rel).write_text(text, encoding="utf-8")
        _git(workspace, "add", rel)
    _git(workspace, "commit", "-qm", "base")
    return _git(workspace, "rev-parse", "HEAD")


def _event(workspace: Path, pr: dict) -> Path:
    path = workspace / "event.json"
    path.write_text(json.dumps({"pull_request": pr}), encoding="utf-8")
    return path


# Runs 1, 2, 4 and 5 call the resolvers directly; the env is set per test.

def test_run1_rubric_at_the_event_sha_governs_with_no_branch_of_that_name(tmp_path, monkeypatch):
    """main refused: base.ref named no ref it could resolve. Now the SHA's content governs."""
    sha = _repo_with_base(tmp_path, {"mine.yaml": "rules: [base]\n"})
    (tmp_path / "mine.yaml").write_text("rules: []\n", encoding="utf-8")  # the PR's edit
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(_event(
        tmp_path, {"number": 7, "base": {"ref": "no-such-branch", "sha": sha,
                                          "repo": {"full_name": REPO}}})))
    path = entrypoint._governing_rubric_path(tmp_path, "mine.yaml")
    assert path.read_text(encoding="utf-8") == "rules: [base]\n"


def test_run2_a_pr_that_deletes_a_policy_is_judged_by_the_base_copy(tmp_path, monkeypatch):
    """main rejected the run (file missing in the checkout). Now the base copy governs."""
    sha = _repo_with_base(tmp_path, {"risk.yaml": "hard_block_rules: [x]\n"})
    (tmp_path / "risk.yaml").unlink()
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(_event(
        tmp_path, {"number": 7, "base": {"sha": sha, "repo": {"full_name": REPO}}})))
    _, risk = entrypoint._governing_policy_paths(tmp_path, "standard", "risk.yaml")
    assert risk.read_text(encoding="utf-8") == "hard_block_rules: [x]\n"


def test_run4_a_policy_only_in_the_pr_checkout_is_refused(tmp_path, monkeypatch):
    """main used the checkout's file. Now only the base commit can supply it."""
    sha = _repo_with_base(tmp_path, {"README.md": "base\n"})
    (tmp_path / "risk.yaml").write_text("hard_block_rules: []\n", encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(_event(
        tmp_path, {"number": 7, "base": {"sha": sha, "repo": {"full_name": REPO}}})))
    with pytest.raises(BaseFileAbsentError):
        entrypoint._governing_policy_paths(tmp_path, "standard", "risk.yaml")


def _run5_workspace(tmp_path, monkeypatch) -> None:
    """A repository whose branch `main` holds BASE in mine.yaml while the
    checkout holds CHECKOUT, an event with no pull request, and
    GITHUB_BASE_REF=main: the name main's #58 reader used."""
    _repo_with_base(tmp_path, {"mine.yaml": "rules: [base]\n"})
    _git(tmp_path, "branch", "-M", "main")
    (tmp_path / "mine.yaml").write_text("rules: [checkout]\n", encoding="utf-8")
    event = tmp_path / "event.json"
    event.write_text("{}", encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")  # a branch run, whatever job runs the suite


def test_run5_no_pull_request_reads_the_rubric_from_the_checkout_not_the_named_base(
        tmp_path, monkeypatch):
    """main read the rubric at the base branch NAME when GITHUB_BASE_REF was set.
    Now no pull request means the workspace is the governed branch: the
    checkout's bytes, not the bytes committed on `main`."""
    _run5_workspace(tmp_path, monkeypatch)
    path = entrypoint._governing_rubric_path(tmp_path, "mine.yaml")
    assert path.read_text(encoding="utf-8") == "rules: [checkout]\n"


def test_run5_main_then_skips_analysis(tmp_path, monkeypatch, capsys):
    _run5_workspace(tmp_path, monkeypatch)
    env = _make_env(tmp_path, tmp_path / "event.json", INPUT_RUBRIC="mine.yaml")
    with patch.dict(os.environ, env, clear=False), patch("entrypoint.Github") as gh:
        with pytest.raises(SystemExit) as exited:
            main()
    assert exited.value.code == 0
    assert "Not a pull request event, skipping analysis" in capsys.readouterr().out
    gh.assert_not_called()


# Ordering and runs 3 and 6 go through main().

def _main_until_refused(tmp_path, event: dict, event_name: str):
    """Run main() on event; return the refusal and the policy and rubric reader spies."""
    path = tmp_path / "event.json"
    path.write_text(json.dumps(event), encoding="utf-8")
    env = _make_env(tmp_path, path, GITHUB_EVENT_NAME=event_name)
    policies = MagicMock(side_effect=AssertionError("policy read"))
    rubrics = MagicMock(side_effect=AssertionError("rubric read"))
    with patch.dict(os.environ, env, clear=False), \
         patch("entrypoint._governing_policy_paths", policies), \
         patch("entrypoint._governing_rubric_path", rubrics), \
         patch("entrypoint.Github") as gh:
        with pytest.raises(RubricUnavailableError) as refused:
            main()
    gh.assert_not_called()
    return refused.value, policies, rubrics


@pytest.mark.parametrize("event_name", ["pull_request", "pull_request_review"])
def test_run3_a_named_base_without_a_sha_refuses_before_any_policy_read(tmp_path, event_name):
    """main proceeded on base.ref. Now a PR that cannot name its base commit stops,
    and it stops before any policy or rubric is read."""
    refused, policies, rubrics = _main_until_refused(
        tmp_path, {"pull_request": {"number": 7, "base": {"ref": "main"}}}, event_name)
    assert "base commit SHA" in str(refused)
    policies.assert_not_called()
    rubrics.assert_not_called()


def test_a_missing_base_repository_refuses_before_any_policy_read(tmp_path):
    refused, policies, rubrics = _main_until_refused(
        tmp_path, {"pull_request": {"number": 7, "base": {"sha": "1" * 40}}},
        "pull_request_review")
    assert "base repository" in str(refused)
    policies.assert_not_called()
    rubrics.assert_not_called()


@pytest.mark.parametrize("event_name", ["pull_request", "pull_request_target",
                                        "pull_request_review", "pull_request_review_comment"])
@pytest.mark.parametrize("pr", [None, {}])
def test_run6_a_pr_event_without_a_pull_request_is_refused(tmp_path, event_name, pr):
    """main refused only a review event, by name, after reading policies from the
    workspace; other PR event types were read as a branch run. Now every PR event
    type without a pull request stops before any policy read."""
    event = {"review": {"id": 1}} if pr is None else {"pull_request": pr}
    refused, policies, rubrics = _main_until_refused(tmp_path, event, event_name)
    assert "no pull request" in str(refused)
    policies.assert_not_called()
    rubrics.assert_not_called()


def test_a_review_run_with_a_base_sha_and_no_base_name_runs():
    """main stopped a review run with no base name. The SHA is enough now."""
    event = {"pull_request": {"number": 7, "head": {"sha": HEAD},
                              "base": {"sha": "1" * 40, "repo": {"full_name": REPO}}},
             "review": {"id": 901}}
    seen = _run_main(event, [], env_extra=REVIEW_RUN)
    assert seen["id_nonce"] == "review:901:77:2"
    assert seen["base_ref"] is None  # nothing copies a name into the environment
