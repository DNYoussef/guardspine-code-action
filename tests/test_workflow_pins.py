"""Workflows triggered by pull_request_target run with the base repository's
token and secrets while a stranger's pull request is open. In those, every
action and reusable workflow is pinned by a full commit SHA (a tag can be
moved under us, more so on an archived upstream), a local one is read and
held to the same rule, and the token holds no contents: write.

This repository has no pull_request_target workflow since the CLA workflow
was removed (mem-38a.138), so the repository tests pass on zero findings;
the synthetic controls below are what show the lint can fail.

sec14 mem-38a.118 (CLAWORKFLOW).
"""

import os
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
PINNED = re.compile(r"[^@\s]+@[0-9a-f]{40}")


class _StrictLoader(yaml.SafeLoader):
    """safe_load keeps the last of two equal keys, so a second `uses:` or
    `image:` would hide the first. This loader refuses such a file, and any
    merge key. The same loader is in test_critical_regressions.py."""

    def construct_mapping(self, node, deep=False):
        keys = []
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                # A merge source is flattened without this check, so its own
                # duplicates would pass; these files need no merge keys.
                raise yaml.constructor.ConstructorError(
                    None, None, "merge keys (<<) are not allowed in these files", key_node.start_mark)
            key = self.construct_object(key_node, deep=deep)
            if key in keys:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark)
            keys.append(key)
        return super().construct_mapping(node, deep=deep)


def _load(text: str):
    return yaml.load(text, Loader=_StrictLoader)


def _triggers(workflow: dict) -> set:
    if "on" in workflow and True in workflow:
        # A quoted 'on' and a bare on are two keys here and one to GitHub.
        raise ValueError("a workflow has both a quoted 'on' and a bare on: key")
    on = workflow.get("on", workflow.get(True))  # YAML 1.1 reads a bare on: as True
    if isinstance(on, str):
        return {on}
    return set(on or ())


def _violations(workflow: dict, root: Path) -> list:
    """(kind, detail) for each breach; [] when the workflow is not triggered
    by pull_request_target. Local references resolve under root."""
    if "pull_request_target" not in _triggers(workflow):
        return []
    found = []
    if workflow.get("permissions") is None:
        found += [("contents", f"job {name} takes the repository default token")
                  for name, job in (workflow.get("jobs") or {}).items()
                  if job.get("permissions") is None]
    return found + _jobs_violations(workflow, root, set())


def _jobs_violations(workflow: dict, root: Path, seen: set) -> list:
    """Contents grants and the pin rule for every job of a workflow: the
    trigger's own, or a reusable one it calls with its token."""
    found = []
    jobs = workflow.get("jobs") or {}
    scopes = [("workflow", workflow.get("permissions"))]
    scopes += [(f"job {name}", job.get("permissions")) for name, job in jobs.items()]
    for scope, perms in scopes:
        if perms == "write-all" or (isinstance(perms, dict) and perms.get("contents") == "write"):
            found.append(("contents", f"{scope} grants contents: write"))
    for name, job in jobs.items():
        refs = [(job.get("uses"), True)] + [(step.get("uses"), False) for step in job.get("steps") or []]
        for uses, is_workflow in refs:
            if uses:
                found += _ref_violations(uses, is_workflow, f"job {name}", root, seen)
    return found


DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")

def _ref_violations(uses: str, is_workflow: bool, where: str, root: Path, seen: set) -> list:
    """The pin rule for one uses: value. A remote action or reusable workflow
    is pinned by a full commit SHA. A local one (./path) is read from root and
    held to the same rule; one that cannot be read cannot be shown pinned, so
    it is a breach."""
    if not uses.startswith("./"):
        return [] if PINNED.fullmatch(uses) else [("unpinned", f"{where} uses {uses}")]
    target = root / uses
    candidates = [target] if is_workflow else [target / "action.yml", target / "action.yaml"]
    path = next((p for p in candidates if p.is_file()), None)
    if path is None:
        return [("unpinned", f"{where} uses {uses}, which is not in the repository")]
    if path.resolve() in seen:
        return []  # already inspected; its breaches are reported once
    seen.add(path.resolve())
    try:
        doc = _load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return [("unpinned", f"{where} uses {uses}, which cannot be read: {exc}")]
    if not isinstance(doc, dict):
        return [("unpinned", f"{where} uses {uses}, which is not a mapping")]
    where = f"{where} -> {uses}"
    if is_workflow:
        return [(kind, f"{where}: {detail}") for kind, detail in _jobs_violations(doc, root, seen)]
    runs = doc.get("runs") or {}
    steps = runs.get("steps") or []  # whatever `using` says: only a composite has steps
    found = []
    image = runs.get("image")
    # A Docker action's image: a registry image is pinned by digest, as an
    # action is by SHA; anything else is a Dockerfile path in the repository.
    if image is not None and not (isinstance(image, str) and (
            not image.startswith("docker://") or DIGEST.search(image))):
        found.append(("unpinned", f"{where}: image {image}"))
    for step in steps:
        if step.get("uses"):
            found += _ref_violations(step["uses"], False, where, root, seen)
    return found


def _repo_violations(folder: Path = WORKFLOWS, root: Path = ROOT) -> tuple:
    """(workflow files read, (kind, detail) breaches) for a workflow folder."""
    read, found = 0, []
    for path in sorted(folder.glob("*.y*ml")):
        workflow = _load(path.read_text(encoding="utf-8"))
        if isinstance(workflow, dict):
            read += 1
            found += [(kind, f"{path.name}: {detail}") for kind, detail in _violations(workflow, root)]
    return read, found


SHA = "a" * 40
BASE = {"on": {"pull_request_target": None}, "permissions": {"contents": "read"}}


def _kinds(workflow: dict, root: Path) -> list:
    return [kind for kind, _ in _violations(workflow, root)]


def _write(root: Path, rel: str, text: str) -> None:
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_text(text, encoding="utf-8")


def test_the_lint_sees_each_breach(tmp_path):
    _write(tmp_path, "action.yml", "runs:\n  using: docker\n  image: Dockerfile\n")
    clean = {**BASE, "jobs": {"j": {"steps": [{"uses": f"o/a@{SHA}"}, {"uses": "./"}]}}}
    assert _violations(clean, tmp_path) == []
    tagged = {**BASE, "jobs": {"j": {"steps": [{"uses": "o/a@v2.6.1"}]}}}
    assert _kinds(tagged, tmp_path) == ["unpinned"]
    short = {**BASE, "jobs": {"j": {"steps": [{"uses": "o/a@ca4a40a"}]}}}
    assert _kinds(short, tmp_path) == ["unpinned"]
    for perms in ({"contents": "write"}, "write-all", None):
        assert _kinds({**clean, "permissions": perms}, tmp_path) == ["contents"], perms
    job_write = {**BASE, "jobs": {"j": {"permissions": {"contents": "write"}, "steps": []}}}
    assert _kinds(job_write, tmp_path) == ["contents"]
    assert _violations({**tagged, "on": {"pull_request": None}, "permissions": "write-all"},
                       tmp_path) == []


def test_reusable_workflows_are_held_to_the_same_rules(tmp_path):
    def caller(uses):
        return {**BASE, "jobs": {"call": {"uses": uses}}}
    assert _kinds(caller("o/r/.github/workflows/w.yml@main"), tmp_path) == ["unpinned"]
    assert _violations(caller(f"o/r/.github/workflows/w.yml@{SHA}"), tmp_path) == []
    _write(tmp_path, ".github/workflows/called.yml",
           "on: workflow_call\njobs:\n  k:\n    steps:\n      - uses: o/a@main\n")
    assert _kinds(caller("./.github/workflows/called.yml"), tmp_path) == ["unpinned"]
    _write(tmp_path, ".github/workflows/writes.yml",
           f"on: workflow_call\npermissions: {{contents: write}}\njobs:\n  k:\n"
           f"    steps:\n      - uses: o/a@{SHA}\n")
    assert _kinds(caller("./.github/workflows/writes.yml"), tmp_path) == ["contents"]
    _write(tmp_path, ".github/workflows/fine.yml",
           f"on: workflow_call\njobs:\n  k:\n    steps:\n      - uses: o/a@{SHA}\n")
    assert _violations(caller("./.github/workflows/fine.yml"), tmp_path) == []
    assert _kinds(caller("./.github/workflows/missing.yml"), tmp_path) == ["unpinned"]


def test_local_actions_are_read_and_held_to_the_pin_rule(tmp_path):
    def step(uses):
        return {**BASE, "jobs": {"j": {"steps": [{"uses": uses}]}}}
    composite = "runs:\n  using: composite\n  steps:\n      - uses: {}\n"
    _write(tmp_path, "act/main/action.yml", composite.format("o/a@main"))
    assert _kinds(step("./act/main"), tmp_path) == ["unpinned"]
    _write(tmp_path, "act/sha/action.yaml", composite.format(f"o/a@{SHA}"))
    assert _violations(step("./act/sha"), tmp_path) == []
    _write(tmp_path, "act/outer/action.yml", composite.format("./act/main"))
    assert _kinds(step("./act/outer"), tmp_path) == ["unpinned"]  # nested
    _write(tmp_path, "act/loop/action.yml", composite.format("./act/loop"))
    assert _violations(step("./act/loop"), tmp_path) == []  # a cycle ends
    _write(tmp_path, "act/caps/action.yml",
           "runs:\n  using: Composite\n  steps:\n      - uses: someone/action@main\n")
    assert _kinds(step("./act/caps"), tmp_path) == ["unpinned"]  # any spelling of using
    _write(tmp_path, "act/node/action.yml", "runs:\n  using: node20\n  main: index.js\n")
    assert _violations(step("./act/node"), tmp_path) == []
    assert _kinds(step("./no/such/action"), tmp_path) == ["unpinned"]
    _write(tmp_path, "act/broken/action.yml", "runs: [unclosed\n")
    assert _kinds(step("./act/broken"), tmp_path) == ["unpinned"]


def test_a_local_docker_action_image_is_held_to_the_pin_rule(tmp_path):
    def step(uses):
        return {**BASE, "jobs": {"j": {"steps": [{"uses": uses}]}}}
    docker = "runs:\n  using: docker\n  image: {}\n"
    _write(tmp_path, "act/tag/action.yml", docker.format("docker://alpine:latest"))
    assert _kinds(step("./act/tag"), tmp_path) == ["unpinned"]
    _write(tmp_path, "act/bare/action.yml", docker.format("docker://alpine"))
    assert _kinds(step("./act/bare"), tmp_path) == ["unpinned"]
    _write(tmp_path, "act/digest/action.yml",
           docker.format("docker://alpine@sha256:" + "0" * 64))
    assert _violations(step("./act/digest"), tmp_path) == []
    _write(tmp_path, "act/file/action.yml", docker.format("Dockerfile"))
    assert _violations(step("./act/file"), tmp_path) == []
    _write(tmp_path, "act/odd/action.yml", docker.format("[docker://alpine]"))
    assert _kinds(step("./act/odd"), tmp_path) == ["unpinned"]  # not a string


@pytest.mark.parametrize("on", [
    "on: pull_request_target",
    "on: [push, pull_request_target]",
    "on:\n  pull_request_target:\n    types: [opened]",
], ids=["string", "list", "map"])
def test_a_bare_on_key_is_read_as_the_loader_reads_it(on, tmp_path):
    body = "\npermissions: {contents: read}\njobs:\n  j:\n    steps:\n      - uses: o/a@main\n"
    workflow = _load(on + body)
    assert True in workflow and "on" not in workflow  # YAML 1.1: the bare key is a boolean
    assert _kinds(workflow, tmp_path) == ["unpinned"]
    assert _violations(_load(on.replace("pull_request_target", "pull_request") + body),
                       tmp_path) == []


@pytest.mark.parametrize("first, second", [("o/a@main", f"o/a@{SHA}"), (f"o/a@{SHA}", "o/a@main")],
                         ids=["mutable-first", "mutable-last"])
def test_a_duplicate_key_is_refused(first, second):
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key"):
        _load(f"jobs:\n  j:\n    steps:\n      - uses: {first}\n        uses: {second}\n")


def test_a_merge_key_is_refused_and_a_plain_alias_still_loads():
    with pytest.raises(yaml.constructor.ConstructorError, match="merge keys"):
        _load(f"jobs:\n  j:\n    steps:\n      - <<: {{uses: o/a@main, uses: o/a@{SHA}}}\n")
    aliased = _load(f"x: &u o/a@{SHA}\njobs:\n  j:\n    steps:\n      - uses: *u\n")
    assert aliased["jobs"]["j"]["steps"][0]["uses"] == f"o/a@{SHA}"


def test_a_quoted_and_a_bare_on_key_together_are_refused(tmp_path):
    workflow = _load("'on': push\non: pull_request_target\npermissions: {contents: write}\n"
                     "jobs:\n  j:\n    steps:\n      - uses: someone/action@main\n")
    with pytest.raises(ValueError, match="quoted 'on' and a bare on"):
        _violations(workflow, tmp_path)


def test_the_repository_scan_reports_a_planted_workflow(tmp_path):
    _write(tmp_path, ".github/workflows/planted.yml",
           "on: pull_request_target\npermissions: {contents: write}\n"
           "jobs:\n  j:\n    steps:\n      - uses: o/a@main\n")
    read, found = _repo_violations(tmp_path / ".github" / "workflows", tmp_path)
    assert read == 1
    assert sorted(kind for kind, _ in found) == ["contents", "unpinned"]


def test_every_workflow_file_is_read():
    on_disk = [name for name in os.listdir(WORKFLOWS) if name.endswith((".yml", ".yaml"))]
    read, _ = _repo_violations()
    assert on_disk and read == len(on_disk)


def test_pull_request_target_workflows_pin_every_action_by_sha():
    assert [detail for kind, detail in _repo_violations()[1] if kind == "unpinned"] == []


def test_pull_request_target_workflows_cannot_write_contents():
    assert [detail for kind, detail in _repo_violations()[1] if kind == "contents"] == []
