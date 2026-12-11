"""sec14 POLICYBASE: a pull request must not supply the decision or risk policy
that judges it.

The rubric and .guardspine/config.yml already come from the base ref (see
test_rubric_trust_boundary.py). INPUT_RISK_POLICY and a custom decision_policy
file were still read from the workspace, which on a pull_request event is the
PR head: a PR could set hard_block_rules: [] and be judged by that copy, and
with auto_merge it would merge.

A second door to the same room: load_policy("standard") looked for a file
named `standard` in the current directory before the shipped profile. A
container action runs with the workspace as its working directory, so a PR
could add a file called `standard` and replace the default policy.
"""

import json
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
# The offline GitHub stub, as test_all_fixes uses: whichever module imports
# `github` first fixes it for the whole run, and nothing here needs the network.
sys.path.insert(0, str(ROOT / "tests" / "stubs"))

import entrypoint  # noqa: E402
from src.decision_engine import DecisionEngine, Finding  # noqa: E402

STRICT_DECISION = {
    "name": "base-strict",
    "hard_block_rules": [{"severity": "critical", "provable_only": True}],
    "condition_rules": [{"severity": "high", "provable_only": False}],
    "max_conditions": 2,
}
EMPTY_DECISION = {
    "name": "pr-says-anything-goes",
    "hard_block_rules": [],
    "condition_rules": [],
    "max_conditions": 0,
}
BASE_RISK = {"size_thresholds": {"large": 500, "medium": 100, "small": 20}}
PR_RISK = {
    "file_patterns": {"L0": [".*"]},
    "size_thresholds": {"large": 999999, "medium": 99999, "small": 9999},
}

SECRET = Finding(
    severity="critical",
    category="secret",
    location="app/config.py:3",
    description="Hardcoded credential",
    recommendation="Remove the secret and rotate it",
    provable=True,
)


def _git(repo: Path, *args):
    subprocess.run(["git", "-c", f"safe.directory={repo}", *args],
                   cwd=str(repo), check=True, capture_output=True, text=True)


def _repo(tmp_path: Path, base: dict, head: dict) -> Path:
    """A repo whose committed base and working tree (the PR head) disagree.

    base/head map a repo path to its YAML content; None means absent."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.test")
    _git(repo, "config", "user.name", "t")
    (repo / "README").write_text("x", encoding="utf-8")
    for rel, data in base.items():
        if data is not None:
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(yaml.dump(data), encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    for rel, data in head.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(yaml.dump(data), encoding="utf-8")
    return repo


def _load(path) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


DEC = ".guardspine/decision.yaml"
RISK = ".guardspine/risk-policy.yaml"


def test_a_pr_cannot_empty_the_decision_policy_that_judges_it(tmp_path, monkeypatch, on_pr):
    repo = _repo(tmp_path, {DEC: STRICT_DECISION}, {DEC: EMPTY_DECISION})
    on_pr(repo)

    decision_policy, _ = entrypoint._governing_policy_paths(repo, DEC, None)
    packet = DecisionEngine(decision_policy).decide([SECRET])

    assert packet.policy_name == "base-strict", "the PR's own decision policy judged the PR"
    assert packet.decision == "block", "a hardcoded secret no longer blocks"


def test_a_pr_cannot_rewrite_the_risk_policy_that_judges_it(tmp_path, monkeypatch, on_pr):
    repo = _repo(tmp_path, {RISK: BASE_RISK}, {RISK: PR_RISK})
    on_pr(repo)

    _, risk_policy_path = entrypoint._governing_policy_paths(repo, "standard", RISK)

    assert risk_policy_path is not None
    assert _load(risk_policy_path) == BASE_RISK, "the PR's own risk policy judged the PR"


def test_a_policy_the_base_ref_lacks_falls_back_to_builtin_loudly(tmp_path, monkeypatch, on_pr, capsys):
    """Proposing a policy is fine; being judged by your own proposal is not."""
    repo = _repo(tmp_path, {}, {DEC: EMPTY_DECISION, RISK: PR_RISK})
    on_pr(repo)

    decision_policy, risk_policy_path = entrypoint._governing_policy_paths(repo, DEC, RISK)

    assert decision_policy == "standard"
    assert risk_policy_path is None
    assert DecisionEngine(decision_policy).decide([SECRET]).decision == "block"
    out = capsys.readouterr().out
    assert out.count("::warning::") == 2, out
    assert DEC in out and RISK in out


def test_outside_a_pull_request_the_workspace_is_trusted(tmp_path, monkeypatch):
    """Push and scheduled runs: the workspace IS the governed branch."""
    repo = _repo(tmp_path, {DEC: STRICT_DECISION, RISK: BASE_RISK},
                 {DEC: EMPTY_DECISION, RISK: PR_RISK})
    monkeypatch.delenv("GITHUB_BASE_REF", raising=False)
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)

    decision_policy, risk_policy_path = entrypoint._governing_policy_paths(repo, DEC, RISK)

    assert _load(decision_policy)["name"] == "pr-says-anything-goes"
    assert _load(risk_policy_path) == PR_RISK


def test_builtin_names_need_no_base_ref_read(tmp_path, monkeypatch, on_pr):
    repo = _repo(tmp_path, {}, {})
    on_pr(repo)

    for name in ("standard", "strict", "advisory"):
        assert entrypoint._governing_policy_paths(repo, name, None) == (name, None)


PEM = "-----BEGIN " + "RSA PRIVATE " + "KEY-----"
SECRET_DIFF = (
    "diff --git a/app/config.py b/app/config.py\n"
    "new file mode 100644\n"
    "--- /dev/null\n"
    "+++ b/app/config.py\n"
    "@@ -0,0 +1,2 @@\n"
    "+SIGNING_KEY = \"\"\"" + PEM + "\n"
    "+MIIEowIBAAKCAQEA\"\"\"\n"
)


def _run_action(tmp_path: Path, repo: Path, **inputs) -> tuple[int, str]:
    """Run entrypoint.py end to end, offline, the way the container does:
    stubbed GitHub client, cwd = the PR checkout, no AI provider."""
    import os

    diff = tmp_path / "pr.diff"
    diff.write_text(SECRET_DIFF, encoding="utf-8")
    base_sha = subprocess.run(["git", "-c", f"safe.directory={repo}", "rev-parse", "main"],
                              cwd=str(repo), check=True, capture_output=True,
                              text=True).stdout.strip()
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {
        "number": 1, "base": {"ref": "main", "sha": base_sha, "repo": {"full_name": "stub/repo"}},
    }}), encoding="utf-8")
    out = tmp_path / "github_output"
    out.write_text("", encoding="utf-8")
    drop = ("GITHUB_", "INPUT_", "OPENAI", "ANTHROPIC", "OPENROUTER", "OLLAMA", "PII_SHIELD")
    env = {k: v for k, v in os.environ.items() if not k.startswith(drop)}
    env.update({
        "PYTHONPATH": os.pathsep.join([str(ROOT / "tests" / "stubs"), str(ROOT)]),
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_REPOSITORY": "stub/repo",
        "GITHUB_SHA": "0" * 40,
        "GITHUB_REF": "refs/pull/1/merge",
        "GITHUB_OUTPUT": str(out),
        "STUB_DIFF_PATH": str(diff),
        "INPUT_GITHUB_TOKEN": "stub-token",
        "INPUT_AI_REVIEW": "false",
        "INPUT_POST_COMMENT": "false",
        "INPUT_GENERATE_BUNDLE": "false",
        "INPUT_FAIL_ON_DASHBOARD_SYNC_ERROR": "false",
    })
    env.update(inputs)
    proc = subprocess.run([sys.executable, str(ROOT / "entrypoint.py")], cwd=str(repo),
                          env=env, capture_output=True, text=True, timeout=120)
    lines = out.read_text(encoding="utf-8").splitlines()
    decision = next((lines[i + 1] for i, l in enumerate(lines) if l.startswith("decision<<")), "")
    return proc.returncode, decision


def test_end_to_end_a_pr_that_empties_its_decision_policy_is_still_blocked(tmp_path):
    repo = _repo(tmp_path, {DEC: STRICT_DECISION}, {DEC: EMPTY_DECISION})

    code, decision = _run_action(tmp_path, repo, INPUT_DECISION_POLICY=DEC)

    assert decision == "block", f"decision={decision!r}: the PR's own policy judged the PR"
    assert code == 1


def test_end_to_end_a_file_named_standard_in_the_checkout_changes_nothing(tmp_path):
    repo = _repo(tmp_path, {}, {"standard": EMPTY_DECISION})

    code, decision = _run_action(tmp_path, repo)  # decision_policy defaults to standard

    assert decision == "block", f"decision={decision!r}: a checkout file replaced the built-in policy"
    assert code == 1


def test_a_file_named_like_a_builtin_cannot_replace_it(tmp_path, monkeypatch):
    """The container's working directory is the PR checkout."""
    repo = _repo(tmp_path, {}, {"standard": EMPTY_DECISION})
    monkeypatch.chdir(repo)

    packet = DecisionEngine("standard").decide([SECRET])

    assert packet.policy_name == "standard", "a file in the checkout replaced the built-in profile"
    assert packet.decision == "block"
