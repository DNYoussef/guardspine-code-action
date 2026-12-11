"""sec14 round 2, root cause A: what "the base" is.

Round 1 read governing files (rubric, .guardspine/config.yml, risk and
decision policy) from `origin/<GITHUB_BASE_REF>` or a same-named local branch,
resolved paths through the PR checkout's filesystem, and decided PR mode from
an environment variable. Each of those is something other than the base the
pull request is judged against:

- a default shallow checkout has no origin/<base>, and a configured policy
  was silently replaced by the built-in one (which can be weaker);
- pull_request_review events carry a pull request but no GITHUB_BASE_REF, so
  the PR's own copy governed;
- a checkout whose origin is the fork has an origin/main the contributor wrote;
- path.resolve() followed a symlink the PR put at the policy path.

The base is (base commit SHA, repository-relative path), both from the event
GitHub wrote, read without consulting the checkout's working tree. Three
outcomes stay distinct: read, absent at a readable base, base unreadable
(the run stops).
"""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
# The offline GitHub stub, as test_all_fixes uses: whichever module imports
# `github` first fixes it for the whole run, and nothing here needs the network.
sys.path.insert(0, str(ROOT / "tests" / "stubs"))

import entrypoint  # noqa: E402
from src.decision_engine import DecisionEngine, Finding, load_policy  # noqa: E402

DEC = ".guardspine/decision.yaml"
CONFIG = ".guardspine/config.yml"
STRICT = {"name": "base-strict",
          "hard_block_rules": [{"severity": "high", "provable_only": False}],
          "condition_rules": [], "max_conditions": 2}
WEAK = {"name": "weak", "hard_block_rules": [], "condition_rules": [], "max_conditions": 0}
HIGH = Finding(severity="high", category="security", location="a.py:1",
               description="d", recommendation="r", provable=False)


def _git(cwd: Path, *args) -> str:
    return subprocess.run(["git", "-c", f"safe.directory={cwd}", *args], cwd=str(cwd),
                          check=True, capture_output=True, text=True).stdout.strip()


def _write(repo: Path, files: dict):
    for rel, data in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        text = data if isinstance(data, str) else yaml.dump(data)
        (repo / rel).write_text(text, encoding="utf-8")


def _upstream(tmp_path: Path, base: dict, pr: dict) -> tuple[Path, str]:
    """An upstream repo: main (the base commit) and a pr branch on top."""
    up = tmp_path / "up"
    up.mkdir()
    _git(up, "init", "-q", "-b", "main")
    _git(up, "config", "user.email", "t@example.test")
    _git(up, "config", "user.name", "t")
    _write(up, {"README": "x", **base})
    _git(up, "add", "-A")
    _git(up, "commit", "-qm", "base")
    base_sha = _git(up, "rev-parse", "HEAD")
    _git(up, "checkout", "-qb", "pr")
    _write(up, pr)
    _git(up, "add", "-A")
    _git(up, "commit", "-q", "--allow-empty", "-m", "pr")
    return up, base_sha


def _shallow_pr_checkout(tmp_path: Path, up: Path) -> Path:
    """What actions/checkout leaves by default: depth 1, the PR ref only."""
    ws = tmp_path / "ws"
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--single-branch", "-b", "pr",
                    up.resolve().as_uri(), str(ws)], check=True, capture_output=True)
    return ws


def _full_pr_checkout(tmp_path: Path, up: Path) -> Path:
    ws = tmp_path / "ws"
    subprocess.run(["git", "clone", "-q", "-b", "pr", str(up), str(ws)],
                   check=True, capture_output=True)
    return ws


def _pr_event(tmp_path: Path, monkeypatch, base_sha: str, *, base_ref_env=True):
    """The event GitHub writes. base_ref_env mirrors GITHUB_BASE_REF, which
    GitHub sets only for pull_request and pull_request_target."""
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {
        "number": 1,
        "base": {"ref": "main", "sha": base_sha, "repo": {"full_name": "owner/base"}},
    }}), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.delenv("INPUT_GITHUB_TOKEN", raising=False)  # never the real API
    if base_ref_env:
        monkeypatch.setenv("GITHUB_BASE_REF", "main")
    else:
        monkeypatch.delenv("GITHUB_BASE_REF", raising=False)


def _policy_name(decision_policy: str) -> str:
    return DecisionEngine(decision_policy).decide([HIGH]).policy_name


# ---------------------------------------------------------------------------
# B1: the README's default shallow checkout
# ---------------------------------------------------------------------------

def test_a_shallow_checkout_reads_the_base_commit(tmp_path, monkeypatch):
    up, base_sha = _upstream(tmp_path, {DEC: STRICT}, {DEC: WEAK})
    ws = _shallow_pr_checkout(tmp_path, up)
    _pr_event(tmp_path, monkeypatch, base_sha)

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert _policy_name(decision_policy) == "base-strict", (
        "the configured policy was replaced because the clone is shallow")
    assert DecisionEngine(decision_policy).decide([HIGH]).decision == "block"


def test_a_shallow_checkout_keeps_the_rubric_packs_from_config(tmp_path, monkeypatch):
    """README workflow (depth 1) plus .guardspine/config.yml: the packs govern."""
    up, base_sha = _upstream(tmp_path, {CONFIG: "rubric_packs:\n  - security\n"},
                             {CONFIG: "rubric_packs: []\n"})
    ws = _shallow_pr_checkout(tmp_path, up)
    _pr_event(tmp_path, monkeypatch, base_sha)

    assert entrypoint._base_ref_config_packs(ws) == ["security"]


def test_an_unreadable_base_stops_the_run(tmp_path, monkeypatch):
    up, base_sha = _upstream(tmp_path, {DEC: STRICT}, {DEC: WEAK})
    ws = _shallow_pr_checkout(tmp_path, up)
    _git(ws, "remote", "remove", "origin")  # nothing to fetch the base from
    _pr_event(tmp_path, monkeypatch, base_sha)

    with pytest.raises(entrypoint.RubricUnavailableError) as exc:
        entrypoint._governing_policy_paths(ws, DEC, None)
    msg = str(exc.value)
    assert base_sha in msg, "the error does not name the base commit"
    assert "fetch-depth" in msg, "the error does not say how to fix it"


def test_an_unreadable_base_stops_config_reads_too(tmp_path, monkeypatch):
    """Ignoring rubric_packs because a fetch failed is the same fail-open."""
    up, base_sha = _upstream(tmp_path, {CONFIG: "rubric_packs:\n  - security\n"}, {})
    ws = _shallow_pr_checkout(tmp_path, up)
    _git(ws, "remote", "remove", "origin")
    _pr_event(tmp_path, monkeypatch, base_sha)

    with pytest.raises(entrypoint.RubricUnavailableError):
        entrypoint._base_ref_config_packs(ws)


def test_a_policy_absent_at_a_readable_base_warns_as_a_policy(tmp_path, monkeypatch, capsys):
    up, base_sha = _upstream(tmp_path, {}, {DEC: WEAK})
    ws = _full_pr_checkout(tmp_path, up)
    _pr_event(tmp_path, monkeypatch, base_sha)

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert decision_policy == "standard"
    out = capsys.readouterr().out
    assert "::warning::" in out and DEC in out and base_sha in out, out
    assert "Rubric" not in out, "a policy warning should not describe a rubric"


# ---------------------------------------------------------------------------
# M1: PR mode comes from the event, not GITHUB_BASE_REF
# ---------------------------------------------------------------------------

def test_a_pull_request_review_event_reads_the_base(tmp_path, monkeypatch):
    up, base_sha = _upstream(tmp_path, {DEC: STRICT}, {DEC: WEAK})
    ws = _full_pr_checkout(tmp_path, up)
    _pr_event(tmp_path, monkeypatch, base_sha, base_ref_env=False)

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert _policy_name(decision_policy) == "base-strict", (
        "a pull_request_review run was judged by the PR's own policy")


def test_a_push_event_still_trusts_the_workspace(tmp_path, monkeypatch):
    up, _ = _upstream(tmp_path, {DEC: STRICT}, {DEC: WEAK})
    ws = _full_pr_checkout(tmp_path, up)
    event = tmp_path / "push.json"
    event.write_text(json.dumps({"ref": "refs/heads/pr"}), encoding="utf-8")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
    monkeypatch.delenv("GITHUB_BASE_REF", raising=False)

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert _policy_name(decision_policy) == "weak"


# ---------------------------------------------------------------------------
# Sol 2: a branch name is not the base; the event's commit is
# ---------------------------------------------------------------------------

def test_a_checkout_whose_origin_is_the_fork_reads_the_base_commit(tmp_path, monkeypatch):
    up, base_sha = _upstream(tmp_path, {DEC: STRICT}, {})
    fork = tmp_path / "fork"
    subprocess.run(["git", "clone", "-q", "-b", "main", str(up), str(fork)],
                   check=True, capture_output=True)
    _git(fork, "config", "user.email", "c@example.test")
    _git(fork, "config", "user.name", "c")
    _write(fork, {DEC: WEAK})  # the contributor's main
    _git(fork, "commit", "-qam", "fork main")
    ws = tmp_path / "ws"
    subprocess.run(["git", "clone", "-q", str(fork), str(ws)], check=True, capture_output=True)
    _pr_event(tmp_path, monkeypatch, base_sha)

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert _policy_name(decision_policy) == "base-strict", (
        "origin/main of the fork governed instead of the event's base commit")


# ---------------------------------------------------------------------------
# Sol 1: symlinks
# ---------------------------------------------------------------------------

def _symlinks_work(tmp_path: Path) -> bool:
    try:
        os.symlink("x", tmp_path / "probe-link")
        return True
    except (OSError, NotImplementedError):
        return False


def test_a_symlink_in_the_checkout_is_not_followed_simulated(tmp_path, monkeypatch):
    """Runs everywhere. The defect was resolution through the checkout: make
    every resolution of the policy path land on the weaker file, as a symlink
    would, and require the base copy of the configured path anyway."""
    up, base_sha = _upstream(tmp_path, {DEC: STRICT, ".guardspine/weak.yaml": WEAK}, {})
    ws = _full_pr_checkout(tmp_path, up)
    _pr_event(tmp_path, monkeypatch, base_sha)

    link = os.path.normcase(str(ws / DEC))
    target = ws / ".guardspine" / "weak.yaml"
    real_resolve, real_realpath = Path.resolve, os.path.realpath

    def resolve(self, *a, **k):
        if os.path.normcase(os.path.abspath(str(self))) == link:
            return target
        return real_resolve(self, *a, **k)

    def realpath(p, *a, **k):
        if os.path.normcase(os.path.abspath(str(p))) == link:
            return str(target)
        return real_realpath(p, *a, **k)

    monkeypatch.setattr(Path, "resolve", resolve)
    monkeypatch.setattr(os.path, "realpath", realpath)

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert _policy_name(decision_policy) == "base-strict", "a checkout symlink chose the policy"


def test_a_symlink_in_the_checkout_is_not_followed(tmp_path, monkeypatch):
    if not _symlinks_work(tmp_path):
        pytest.skip("this OS account cannot create symlinks; the simulated test covers it")
    up, base_sha = _upstream(tmp_path, {DEC: STRICT, ".guardspine/weak.yaml": WEAK}, {})
    ws = _full_pr_checkout(tmp_path, up)
    (ws / DEC).unlink()
    os.symlink("weak.yaml", ws / DEC)
    _pr_event(tmp_path, monkeypatch, base_sha)

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert _policy_name(decision_policy) == "base-strict"


def test_a_symlink_entry_in_the_base_tree_is_refused(tmp_path, monkeypatch):
    """A symlink stored in the base commit is a path, not a policy. It is not
    followed; the run stops rather than guess."""
    up, _ = _upstream(tmp_path, {".guardspine/weak.yaml": WEAK}, {})
    _git(up, "checkout", "-q", "main")
    blob = subprocess.run(["git", "-c", f"safe.directory={up}", "hash-object", "-w", "--stdin"],
                          cwd=str(up), input="weak.yaml", capture_output=True, text=True,
                          check=True).stdout.strip()
    _git(up, "update-index", "--add", "--cacheinfo", f"120000,{blob},{DEC}")
    _git(up, "commit", "-qm", "policy is a symlink")
    base_sha = _git(up, "rev-parse", "HEAD")
    ws = tmp_path / "ws"
    subprocess.run(["git", "clone", "-q", "--no-checkout", str(up), str(ws)],
                   check=True, capture_output=True)
    _pr_event(tmp_path, monkeypatch, base_sha)

    with pytest.raises(entrypoint.RubricUnavailableError) as exc:
        entrypoint._governing_policy_paths(ws, DEC, None)
    assert "symlink" in str(exc.value)


def test_a_path_that_leaves_the_repository_is_refused(tmp_path, monkeypatch):
    up, base_sha = _upstream(tmp_path, {DEC: STRICT}, {})
    ws = _full_pr_checkout(tmp_path, up)
    _write(tmp_path, {"outside.yaml": WEAK})
    _pr_event(tmp_path, monkeypatch, base_sha)

    for raw in ("../outside.yaml", str(tmp_path / "outside.yaml")):
        with pytest.raises(entrypoint.RubricUnavailableError) as exc:
            entrypoint._governing_policy_paths(ws, raw, None)
        assert "outside the repository" in str(exc.value), "the stop names the wrong cause"


# ---------------------------------------------------------------------------
# Sol 5: only the exact shipped names are reserved
# ---------------------------------------------------------------------------

def test_dot_slash_strict_is_the_supplied_file(tmp_path, monkeypatch):
    _write(tmp_path, {"strict": {**WEAK, "name": "my-strict-file"}})
    monkeypatch.chdir(tmp_path)

    assert load_policy("./strict")["name"] == "my-strict-file"
    assert load_policy("strict")["name"] == "strict", "the shipped name must still win"


# ---------------------------------------------------------------------------
# Round 2b: the GitHub API as the second source, inside the same reader
#
# A PR run with no git repository at the workspace root (no actions/checkout,
# checkout with path:) or with a refused fetch (private repo,
# persist-credentials: false) must keep working for repos that set nothing.
# ---------------------------------------------------------------------------

class _Status(Exception):
    def __init__(self, status):
        super().__init__(f"{status} from the GitHub API")
        self.status = status


class _FakeApi:
    """Stands in for Github(...): one repository, read at one commit."""

    def __init__(self, files=None, symlinks=(), served=None, commit_ok=True, error=None):
        self.files = files or {}
        self.symlinks = set(symlinks)
        self.served = served or {}  # path -> the path the API answers for
        self.commit_ok = commit_ok
        self.error = error
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append("client")
        return self

    def get_repo(self, full_name):
        self.calls.append(("repo", full_name))
        return self

    def get_contents(self, path, ref):
        self.calls.append(("contents", path, ref))
        if self.error:
            raise self.error
        if path in self.symlinks:
            return SimpleNamespace(type="symlink", path=path)
        if path in self.served:
            target = self.served[path]
            return SimpleNamespace(type="file", path=target,
                                   decoded_content=self.files[target].encode())
        if path not in self.files:
            raise _Status(404)
        return SimpleNamespace(type="file", path=path, decoded_content=self.files[path].encode())

    def get_commit(self, sha):
        self.calls.append(("commit", sha))
        if not self.commit_ok:
            raise _Status(404)


def _clear_api_cache():
    cache = getattr(entrypoint, "_base_repo_api", None)
    if cache is not None:
        cache.cache_clear()


@pytest.fixture
def api(monkeypatch, tmp_path):
    def install(**kwargs):
        fake = _FakeApi(**kwargs)
        monkeypatch.setattr(entrypoint, "Github", fake)
        monkeypatch.setenv("INPUT_GITHUB_TOKEN", "stub-token")
        return fake

    _clear_api_cache()
    # A bare directory must stay "no repository", whatever is above tmp_path.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    yield install
    _clear_api_cache()


SHA = "b" * 40


def _no_repository(tmp_path, monkeypatch) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir()
    _write(ws, {DEC: WEAK, CONFIG: "rubric_packs: []\n"})  # the PR's copies, never read
    _pr_event(tmp_path, monkeypatch, SHA)
    return ws


def test_without_a_repository_the_api_supplies_the_base_files(tmp_path, monkeypatch, api):
    ws = _no_repository(tmp_path, monkeypatch)
    fake = api(files={DEC: yaml.dump(STRICT), CONFIG: "rubric_packs:\n  - security\n"})

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert _policy_name(decision_policy) == "base-strict"
    assert entrypoint._base_ref_config_packs(ws) == ["security"]
    assert ("contents", DEC, SHA) in fake.calls and ("repo", "owner/base") in fake.calls
    assert fake.calls.count("client") == 1, "the client is made once"


def test_an_api_404_at_a_readable_commit_is_absent(tmp_path, monkeypatch, api, capsys):
    ws = _no_repository(tmp_path, monkeypatch)
    api(files={})

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert decision_policy == "standard"
    assert "::warning::" in capsys.readouterr().out
    assert entrypoint._base_ref_config_packs(ws) == []


def test_an_api_symlink_is_refused(tmp_path, monkeypatch, api):
    """Both shapes: type "symlink", and an answer for the symlink's target
    (the contents API serves the target file for a symlink to a file)."""
    ws = _no_repository(tmp_path, monkeypatch)
    for kwargs in ({"symlinks": {DEC}},
                   {"files": {".guardspine/weak.yaml": yaml.dump(WEAK)},
                    "served": {DEC: ".guardspine/weak.yaml"}}):
        api(**kwargs)
        _clear_api_cache()
        with pytest.raises(entrypoint.RubricUnavailableError) as exc:
            entrypoint._governing_policy_paths(ws, DEC, None)
        assert "symlink" in str(exc.value), kwargs


def test_both_sources_failing_stops_naming_both(tmp_path, monkeypatch, api):
    ws = _no_repository(tmp_path, monkeypatch)
    for kwargs, api_cause in (({"error": _Status(403)}, "403"),
                              ({"files": {}, "commit_ok": False}, "404")):
        api(**kwargs)
        _clear_api_cache()
        with pytest.raises(entrypoint.RubricUnavailableError) as exc:
            entrypoint._governing_policy_paths(ws, DEC, None)
        msg = str(exc.value)
        assert "not a git repository" in msg, "the git cause is missing"
        assert api_cause in msg, "the API cause is missing"
        assert SHA in msg


def test_the_api_is_never_asked_when_git_succeeds(tmp_path, monkeypatch, api):
    up, base_sha = _upstream(tmp_path, {DEC: STRICT, CONFIG: "rubric_packs:\n  - security\n"}, {})
    ws = _shallow_pr_checkout(tmp_path, up)
    _pr_event(tmp_path, monkeypatch, base_sha)
    fake = api(files={DEC: yaml.dump(WEAK)})

    decision_policy, _ = entrypoint._governing_policy_paths(ws, DEC, None)

    assert _policy_name(decision_policy) == "base-strict"
    assert entrypoint._base_ref_config_packs(ws) == ["security"]
    assert fake.calls == [], fake.calls
