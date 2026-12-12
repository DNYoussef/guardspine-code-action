"""Workflows triggered by pull_request_target run with the base repository's
token and secrets while a stranger's pull request is open. In those, every
action is pinned by a full commit SHA (a tag can be moved under us, more so
on an archived upstream), and the token holds no contents: write.

sec14 mem-38a.118 (CLAWORKFLOW).
"""

import re
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
PINNED = re.compile(r"[^@\s]+@[0-9a-f]{40}")


def _triggers(workflow: dict) -> set:
    on = workflow.get("on", workflow.get(True))  # YAML 1.1 reads a bare on: as True
    if isinstance(on, str):
        return {on}
    return set(on or ())


def _violations(workflow: dict) -> list:
    """(kind, detail) for each breach; [] when the workflow is not triggered
    by pull_request_target."""
    if "pull_request_target" not in _triggers(workflow):
        return []
    found = []
    jobs = workflow.get("jobs") or {}
    scopes = [("workflow", workflow.get("permissions"))]
    scopes += [(f"job {name}", job.get("permissions")) for name, job in jobs.items()]
    for scope, perms in scopes:
        if perms == "write-all" or (isinstance(perms, dict) and perms.get("contents") == "write"):
            found.append(("contents", f"{scope} grants contents: write"))
    if workflow.get("permissions") is None:
        for name, job in jobs.items():
            if job.get("permissions") is None:
                found.append(("contents", f"job {name} takes the repository default token"))
    for name, job in jobs.items():
        for step in job.get("steps") or []:
            uses = step.get("uses")
            if uses and not uses.startswith("./") and not PINNED.fullmatch(uses):
                found.append(("unpinned", f"job {name} uses {uses}"))
    return found


def _repo_violations(kind: str) -> list:
    out = []
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        out += [f"{path.name}: {detail}" for k, detail in _violations(workflow) if k == kind]
    return out


def test_the_lint_sees_each_breach():
    sha = "a" * 40
    base = {"on": {"pull_request_target": None}, "permissions": {"contents": "read"},
            "jobs": {"j": {"steps": [{"uses": f"o/a@{sha}"}, {"uses": "./"}]}}}
    assert _violations(base) == []
    assert _violations({**base, True: base["on"], "on": None}) == []  # bare on: key
    tagged = {**base, "jobs": {"j": {"steps": [{"uses": "o/a@v2.6.1"}]}}}
    assert [k for k, _ in _violations(tagged)] == ["unpinned"]
    short = {**base, "jobs": {"j": {"steps": [{"uses": "o/a@ca4a40a"}]}}}
    assert [k for k, _ in _violations(short)] == ["unpinned"]
    for perms in ({"contents": "write"}, "write-all", None):
        assert [k for k, _ in _violations({**base, "permissions": perms})] == ["contents"], perms
    job_write = {**base, "jobs": {"j": {"permissions": {"contents": "write"}, "steps": []}}}
    assert [k for k, _ in _violations(job_write)] == ["contents"]
    assert _violations({**base, "on": {"pull_request": None}, "permissions": "write-all"}) == []


def test_pull_request_target_workflows_pin_every_action_by_sha():
    assert _repo_violations("unpinned") == []


@pytest.mark.xfail(strict=True, reason=(
    "mem-38a.138: cla.yml stores CLA signatures on the default branch of this "
    "repository, so contents: write remains until the owner decides storage. "
    "Remove this marker when the workflow is fixed."))
def test_pull_request_target_workflows_cannot_write_contents():
    assert _repo_violations("contents") == []
