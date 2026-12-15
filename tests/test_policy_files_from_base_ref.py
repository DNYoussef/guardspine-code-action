"""Policy files the workflow names are read from the base branch on pull requests.

risk_policy and a custom decision_policy decide the tier and the verdict, so
they get the rubric rule: on a pull request they are read from the base ref
through the same resolver (_trusted_rubric_path), and a file the base ref does
not have stops the run with the fix in the message. Outside pull requests they
are read from the workspace, as before. The shipped standard, strict and
advisory profiles are not files in the repository and are untouched.

The workflow-given name is looked up on the base ref as a path inside the
repository; links in the checkout do not change which base file that is, and
a link on the base ref is refused rather than read. The names standard, strict
and advisory always load the shipped profiles. Every run here uses the
checkout as the working directory, as the Action's container does.

Also here: a risk policy without size_thresholds uses the default sizes, and a
base-branch .guardspine/config.yml that cannot be read or parsed says why.

Run: python -m pytest tests/test_policy_files_from_base_ref.py -q
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import entrypoint  # noqa: E402
from src.decision_engine import DecisionEngine, load_policy  # noqa: E402
from src.risk_classifier import RiskClassifier  # noqa: E402

RISK = ".guardspine/risk-policy.yaml"
DECISION = ".guardspine/decision.yaml"
SIZES = "size_thresholds: {large: 500, medium: 100, small: 20}\n"
BASE_RISK = "file_patterns:\n  L4: [payment]\nzone_severity:\n  payment: critical\n" + SIZES
SOFT_RISK = "file_patterns:\n  L4: [zzz-never]\nzone_severity:\n  payment: low\n" + SIZES
BASE_DECISION = (
    "name: org-base\nhard_block_rules:\n  - severity: critical\n    provable_only: false\n"
    "condition_rules: []\nmax_conditions: 2\n"
)
SOFT_DECISION = "name: org-soft\nhard_block_rules: []\ncondition_rules: []\nmax_conditions: 2\n"
HANDLER = "def charge(customer_id, amount_cents):\n    pass\n"
PAYMENT = (
    "def charge(customer_id, amount_cents):\n"
    "    if amount_cents > 100000:\n"
    "        raise ValueError('payment over limit')\n"
    "    process_payment(customer_id, amount_cents)\n"
)


def _git(repo, *args):
    return subprocess.run(["git", "-c", f"safe.directory={repo}", *args], cwd=str(repo),
                          check=True, capture_output=True, text=True).stdout


def _write(repo, files):
    for rel, text in files.items():
        path = repo / rel
        if text is None:
            path.unlink(missing_ok=True)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode("ascii"))


def _repo(tmp_path, base, head=None):
    """`base` is committed on main; `head` is the PR's working tree on top."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "t@example.test")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "core.autocrlf", "false")
    _write(repo, {"README.md": "x\n", **base})
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    _write(repo, head or {})
    return repo


ANALYSIS = {
    "files_changed": 1, "lines_added": 3, "lines_removed": 1,
    "files": [{"path": "src/payments/handler.py", "hunks": [], "added": 3, "removed": 1}],
    "sensitive_zones": [{"zone": "payment", "file": "src/payments/handler.py", "line": 4,
                         "content_preview": "process_payment("}],
    "models_used": 0, "consensus_risk": "", "agreement_score": 0.0,
}


def _main(repo, event=None, base_ref="main", **inputs):
    """Run main() on a planted PR; return (exit code, what governed, output).

    "risk" / "decision" are the TEXT of the policy files the classifier and
    the engine were given, so the test sees which copy governed, not a path.
    """
    seen = {}

    class Classifier(RiskClassifier):
        def __init__(self, *a, policy_path=None, **kw):
            seen["risk"] = Path(policy_path).read_text(encoding="utf-8") if policy_path else None
            super().__init__(*a, policy_path=policy_path, **kw)

    class Engine(DecisionEngine):
        def __init__(self, policy="standard"):
            path = Path(policy)
            seen["decision"] = (path.read_text(encoding="utf-8")
                                if path.is_absolute() and path.is_file() else policy)
            super().__init__(policy)
            seen["decision_name"] = self._policy.get("name")

    event_path = repo.parent / "event.json"
    event_path.write_text(json.dumps(event or {"pull_request": {"number": 5,
                                                                "base": {"ref": "main"}}}),
                          encoding="ascii")
    env = {
        "GITHUB_WORKSPACE": str(repo), "GITHUB_EVENT_PATH": str(event_path),
        "GITHUB_EVENT_NAME": "pull_request", "GITHUB_REPOSITORY": "o/r",
        "GITHUB_SHA": "a" * 40, "GITHUB_REF": "refs/pull/5/merge",
        "GITHUB_OUTPUT": str(repo.parent / "out.txt"),
        "INPUT_GITHUB_TOKEN": "t", "INPUT_POST_COMMENT": "false",
        "INPUT_GENERATE_BUNDLE": "false", "INPUT_AI_REVIEW": "false",
        "INPUT_RISK_POLICY": "", "INPUT_DECISION_POLICY": "standard", "INPUT_RUBRIC": "",
        **inputs,
    }
    analyzer = MagicMock()
    analyzer.analyze.return_value = dict(ANALYSIS)
    analyzer.models = []
    analyzer.models_skipped = []
    out = io.StringIO()
    with patch.dict(os.environ, env, clear=False):
        os.environ.pop("GITHUB_BASE_REF", None)
        if base_ref:
            os.environ["GITHUB_BASE_REF"] = base_ref
        with patch("entrypoint.Github"), \
             patch("entrypoint.fetch_pr_diff", return_value="diff --git a/x b/x\n"), \
             patch("entrypoint.DiffAnalyzer", return_value=analyzer), \
             patch("entrypoint.RiskClassifier", Classifier), \
             patch("entrypoint.DecisionEngine", Engine), \
             contextlib.chdir(repo), \
             contextlib.redirect_stdout(out):
            try:
                main_exit = None
                entrypoint.main()
            except SystemExit as exc:
                main_exit = exc.code
    return main_exit, seen, out.getvalue()


# ---------------------------------------------------------------------------
# The property: a pull request does not supply the policy that judges it
# ---------------------------------------------------------------------------

def test_a_pr_edit_to_the_risk_policy_does_not_govern_it(tmp_path):
    repo = _repo(tmp_path, {RISK: BASE_RISK}, {RISK: SOFT_RISK})
    code, seen, out = _main(repo, INPUT_RISK_POLICY=RISK)
    assert seen["risk"] == BASE_RISK, out
    assert code == 0, out


def test_a_pr_edit_to_a_custom_decision_policy_does_not_govern_it(tmp_path):
    repo = _repo(tmp_path, {DECISION: BASE_DECISION}, {DECISION: SOFT_DECISION})
    code, seen, out = _main(repo, INPUT_DECISION_POLICY=DECISION)
    assert seen["decision"] == BASE_DECISION, out
    assert code == 1, out  # the base policy hard-blocks the critical payment finding


@pytest.mark.parametrize("name,soft,inputs", [
    ("risk", SOFT_RISK, {"INPUT_RISK_POLICY": RISK}),
    ("decision", SOFT_DECISION, {"INPUT_DECISION_POLICY": DECISION}),
])
def test_a_policy_file_only_the_pr_has_stops_the_run(tmp_path, name, soft, inputs):
    rel = RISK if name == "risk" else DECISION
    repo = _repo(tmp_path, {}, {rel: soft})
    with pytest.raises(entrypoint.RubricUnavailableError) as exc:
        _main(repo, **inputs)
    msg = str(exc.value)
    assert rel in msg and "base ref" in msg and "merge" in msg.lower(), msg
    assert ("Risk policy" if name == "risk" else "Decision policy") in msg, msg


def test_an_extensionless_name_is_resolved_on_the_base_ref(tmp_path):
    repo = _repo(tmp_path, {RISK: BASE_RISK}, {RISK: SOFT_RISK})
    code, seen, out = _main(repo, INPUT_RISK_POLICY=".guardspine/risk-policy")
    assert seen.get("risk") == BASE_RISK, out


@pytest.mark.parametrize("form", ["absolute", "dotdot"])
def test_a_policy_outside_the_repository_is_refused_on_a_pr(tmp_path, form):
    outside = tmp_path / "outside" / "soft.yaml"
    _write(tmp_path, {"outside/soft.yaml": SOFT_RISK})
    repo = _repo(tmp_path, {RISK: BASE_RISK})
    raw = str(outside) if form == "absolute" else "../outside/soft.yaml"
    with pytest.raises(entrypoint.RubricUnavailableError):
        _main(repo, INPUT_RISK_POLICY=raw)


def _link_dir(target: Path, link: Path):
    try:
        os.symlink(target, link, target_is_directory=True)
        return
    except (OSError, NotImplementedError):
        pass
    try:
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    except (ImportError, OSError) as exc:
        pytest.skip(f"cannot create a directory link here: {exc}")


@pytest.mark.parametrize("where", ["outside", "inside"])
@pytest.mark.parametrize("name,base_text,soft,inputs", [
    ("risk-policy.yaml", BASE_RISK, SOFT_RISK, {"INPUT_RISK_POLICY": RISK}),
    ("decision.yaml", BASE_DECISION, SOFT_DECISION, {"INPUT_DECISION_POLICY": DECISION}),
], ids=["risk", "decision"])
def test_a_link_in_the_pr_does_not_change_which_base_file_governs(
        tmp_path, where, name, base_text, soft, inputs):
    """The PR swaps .guardspine for a link to another directory: outside the
    checkout, or inside it where the base branch itself holds a softer copy.
    The name is looked up on the base ref as written, so the base branch's
    .guardspine file governs either way."""
    base = {f".guardspine/{name}": base_text}
    if where == "inside":
        base[f"soft/{name}"] = soft
        target_dir = "soft"
    else:
        _write(tmp_path, {f"outside/{name}": soft})
        target_dir = None
    repo = _repo(tmp_path, base)
    target = repo / target_dir if target_dir else tmp_path / "outside"
    shutil.rmtree(repo / ".guardspine")
    _link_dir(target, repo / ".guardspine")
    assert (repo / ".guardspine" / name).read_text(encoding="ascii") == soft  # the link works
    code, seen, out = _main(repo, **inputs)
    governed = seen.get("risk") if "INPUT_RISK_POLICY" in inputs else seen.get("decision")
    assert governed == base_text, out


def _commit_link(repo, path, target):
    """Commit `path` as a link (mode 120000) to `target` on the current branch,
    through git plumbing so no OS link privilege is needed."""
    sha = subprocess.run(["git", "-c", f"safe.directory={repo}", "hash-object", "-w", "--stdin"],
                         cwd=str(repo), input=target, check=True, capture_output=True,
                         text=True).stdout.strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{sha},{path}")
    _git(repo, "commit", "-qm", "link")


@pytest.mark.parametrize("path,inputs", [
    (RISK, {"INPUT_RISK_POLICY": RISK}),
    (DECISION, {"INPUT_DECISION_POLICY": DECISION}),
], ids=["risk", "decision"])
def test_a_link_on_the_base_branch_is_refused_not_read(tmp_path, path, inputs):
    """git show on a link prints the link's target text. That text is never
    parsed as a policy: the run stops and names the link."""
    repo = _repo(tmp_path, {"policies/real.yaml": BASE_RISK if path == RISK else BASE_DECISION})
    _commit_link(repo, path, "../policies/real.yaml")
    with pytest.raises(entrypoint.RubricUnavailableError, match="is a link"):
        _main(repo, **inputs)


@pytest.mark.parametrize("change", ["deleted", "linked"])
def test_a_pr_cannot_pick_which_base_rubric_governs(tmp_path, monkeypatch, change):
    """The base branch holds a rubric named `org` in two searched places. The
    PR deletes the first from its tree, or links the directory elsewhere; the
    base branch's first match still governs."""
    strict, lenient = "rules: [{id: strict, pattern: payment}]\n", "rules: []\n"
    repo = _repo(tmp_path, {"rubrics/builtin/org.yaml": strict,
                            ".guardspine/rubrics/org.yaml": lenient,
                            "alt/builtin/org.yaml": lenient})
    if change == "deleted":
        (repo / "rubrics/builtin/org.yaml").unlink()
    else:
        shutil.rmtree(repo / "rubrics")
        _link_dir(repo / "alt", repo / "rubrics")
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    monkeypatch.chdir(repo)
    path = entrypoint._governing_rubric_path(repo, "org", repo / ".guardspine" / "rubrics")
    assert Path(path).read_text(encoding="utf-8") == strict


@pytest.mark.parametrize("event_name,event", [
    ("pull_request_review_comment", {"pull_request": {"number": 5}, "comment": {"id": 1}}),
    ("pull_request_target", {"pull_request": {"number": 5}}),
    ("pull_request_review", {"pull_request": {"number": 5}, "review": {"id": 1}}),
])
@pytest.mark.parametrize("inputs", [{"INPUT_RISK_POLICY": RISK},
                                    {"INPUT_DECISION_POLICY": DECISION},
                                    {"INPUT_RUBRIC": "org.yaml"}],
                         ids=["risk", "decision", "rubric"])
def test_a_pr_event_without_a_base_ref_stops_before_any_policy_is_read(
        tmp_path, event_name, event, inputs):
    repo = _repo(tmp_path, {RISK: BASE_RISK, DECISION: BASE_DECISION},
                 {RISK: SOFT_RISK, DECISION: SOFT_DECISION})
    with patch("entrypoint._trusted_rubric_path", side_effect=AssertionError("resolved")):
        code, seen, out = _main(repo, event=event, base_ref=None,
                                GITHUB_EVENT_NAME=event_name, **inputs)
    assert code == 1 and seen == {}, out
    assert "no base ref; refusing to trust the checkout's rubric and policy files" in out, out


@pytest.mark.parametrize("event", [{"review": {"id": 1}},
                                   {"pull_request": {}, "review": {"id": 1}}],
                         ids=["missing", "empty"])
def test_a_review_event_without_a_base_ref_stops_whatever_its_pull_request_object(tmp_path, event):
    repo = _repo(tmp_path, {})
    code, seen, out = _main(repo, event=event, base_ref=None,
                            GITHUB_EVENT_NAME="pull_request_review")
    assert code == 1 and seen == {}, out
    assert "pull_request_review event has no base ref" in out, out


# A name is looked up at several places in turn. A place the base ref does not
# have is passed over; one it has but that cannot be used stops the run, so a
# later file never governs in its place.
NOT_UTF8 = b"file_patterns:\n  L4: [payment]\n# \x81\x8d\n"


@pytest.mark.parametrize("bad", ["link", "not-utf8"])
@pytest.mark.parametrize("kind,text,inputs", [
    ("risk", BASE_RISK, {"INPUT_RISK_POLICY": "policy"}),
    ("decision", BASE_DECISION, {"INPUT_DECISION_POLICY": "policy"}),
], ids=["risk", "decision"])
def test_an_unusable_first_match_stops_the_run_for_a_policy(tmp_path, bad, kind, text, inputs):
    """`policy` is tried before `policy.yaml`; the base branch has both."""
    repo = _repo(tmp_path, {"policy.yaml": text, **({"policy": NOT_UTF8} if bad == "not-utf8" else {})})
    if bad == "link":
        _commit_link(repo, "policy", "policy.yaml")
    reason = "is a link" if bad == "link" else "is not UTF-8"
    with pytest.raises(entrypoint.RubricUnavailableError, match=reason):
        _main(repo, **inputs)


@pytest.mark.parametrize("bad", ["link", "not-utf8"])
def test_an_unusable_first_match_stops_the_run_for_a_rubric(tmp_path, monkeypatch, bad):
    first, later = "rubrics/builtin/org.yaml", ".guardspine/rubrics/org.yaml"
    repo = _repo(tmp_path, {later: "rules: []\n", **({first: NOT_UTF8} if bad == "not-utf8" else {})})
    if bad == "link":
        _commit_link(repo, first, "../../.guardspine/rubrics/org.yaml")
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    monkeypatch.chdir(repo)
    reason = "is a link" if bad == "link" else "is not UTF-8"
    with pytest.raises(entrypoint.RubricUnavailableError, match=reason):
        entrypoint._governing_rubric_path(repo, "org", repo / ".guardspine" / "rubrics")


@pytest.mark.parametrize("stage", ["ls-tree", "show"])
@pytest.mark.parametrize("error", ["raises", "exits"])
def test_a_git_error_names_the_path_it_was_reading(tmp_path, stage, error):
    repo = _repo(tmp_path, {RISK: BASE_RISK})
    real_run = subprocess.run

    def run(args, **kwargs):
        if stage not in args:
            return real_run(args, **kwargs)
        if error == "raises":
            raise OSError("cannot start git")
        return subprocess.CompletedProcess(args, 128, "", "fatal: cannot read")

    with patch.dict(os.environ, {"GITHUB_BASE_REF": "main"}), patch("subprocess.run", run):
        text, ref, failures, refused = entrypoint._base_ref_file(repo, RISK)
    assert (text, refused, RISK in failures[-1]) == (None, True, True), failures


def test_a_directory_where_a_file_is_named_stops_the_run(tmp_path):
    repo = _repo(tmp_path, {"policy.yaml/inner.yaml": BASE_RISK})
    with pytest.raises(entrypoint.RubricUnavailableError, match="is not a file"):
        _main(repo, INPUT_RISK_POLICY="policy.yaml")


@pytest.mark.parametrize("name,base,expected", [
    # absent first match, present later one
    ("org", {".guardspine/rubrics/org.yaml": "rules: [b]\n"}, "rules: [b]\n"),
    # a directory at the bare name is passed over for the .yaml form
    ("rubrics", {"rubrics/x.txt": "x\n", "rubrics.yaml": "rules: [c]\n"}, "rules: [c]\n"),
], ids=["absent-then-present", "directory-then-yaml"])
def test_a_later_match_resolves_when_the_first_is_not_there(tmp_path, monkeypatch, name, base, expected):
    repo = _repo(tmp_path, base)
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    monkeypatch.chdir(repo)
    path = entrypoint._governing_rubric_path(repo, name, repo / ".guardspine" / "rubrics")
    assert Path(path).read_text(encoding="utf-8") == expected


@pytest.mark.parametrize("event_name,event", [
    ("issue_comment", {"issue": {"number": 5, "pull_request": {"url": "u"}}, "comment": {"id": 1}}),
    ("workflow_dispatch", {"inputs": {}}),
])
def test_an_event_with_no_pull_request_is_not_analyzed(tmp_path, event_name, event):
    """issue_comment (even on a PR) and workflow_dispatch carry no
    pull_request object; the Action skips them without a verdict."""
    repo = _repo(tmp_path, {RISK: BASE_RISK})
    code, seen, out = _main(repo, event=event, base_ref=None,
                            GITHUB_EVENT_NAME=event_name, INPUT_RISK_POLICY=RISK)
    assert code == 0 and seen == {}, out
    assert "Not a pull request event" in out, out


@pytest.mark.parametrize("profile,planted", [
    ("standard", SOFT_DECISION), ("strict", SOFT_DECISION), ("advisory", BASE_DECISION),
])
def test_a_file_named_like_a_shipped_profile_does_not_replace_it(tmp_path, profile, planted):
    """The PR adds a file called `standard` (or strict, advisory) at the top of
    the checkout, which is the working directory. The shipped profile loads."""
    repo = _repo(tmp_path, {}, {profile: planted})
    code, seen, out = _main(repo, INPUT_DECISION_POLICY=profile)
    assert seen.get("decision_name") == profile, out


def test_the_repository_rubric_directories_match_the_classifier(tmp_path):
    dirs = [d for d in RiskClassifier._builtin_dir_candidates(tmp_path) if tmp_path in d.parents]
    assert dirs == [tmp_path / d for d in entrypoint._REPO_RUBRIC_DIRS]


def test_load_policy_never_reads_a_relative_path(tmp_path, monkeypatch):
    (tmp_path / "standard").write_text(SOFT_DECISION, encoding="ascii")
    (tmp_path / "mine.yaml").write_text(SOFT_DECISION, encoding="ascii")
    monkeypatch.chdir(tmp_path)
    assert load_policy("standard")["name"] == "standard"
    with pytest.raises(FileNotFoundError):
        load_policy("mine.yaml")
    assert load_policy(str(tmp_path / "mine.yaml"))["name"] == "org-soft"


def test_a_review_event_reads_the_policy_from_the_events_base_ref(tmp_path):
    """pull_request_review runs have no GITHUB_BASE_REF; the event supplies it,
    and the policy must be resolved after that."""
    repo = _repo(tmp_path, {RISK: BASE_RISK}, {RISK: SOFT_RISK})
    event = {"pull_request": {"number": 5, "base": {"ref": "main"}}, "review": {"id": 1}}
    code, seen, out = _main(repo, event=event, base_ref=None,
                            GITHUB_EVENT_NAME="pull_request_review", INPUT_RISK_POLICY=RISK)
    assert seen.get("risk") == BASE_RISK, out


# ---------------------------------------------------------------------------
# Counterweights: these pass before and after; they pin what must not change
# ---------------------------------------------------------------------------

def test_an_unchanged_policy_file_still_governs(tmp_path):
    repo = _repo(tmp_path, {RISK: BASE_RISK, DECISION: BASE_DECISION})
    code, seen, out = _main(repo, INPUT_RISK_POLICY=RISK, INPUT_DECISION_POLICY=DECISION)
    assert (seen["risk"], seen["decision"]) == (BASE_RISK, BASE_DECISION), out
    assert code == 1, out


def test_outside_a_pull_request_the_workspace_file_is_read(tmp_path):
    repo = _repo(tmp_path, {RISK: BASE_RISK}, {RISK: SOFT_RISK})
    with patch.dict(os.environ, {"STUB_DIFF_PATH": "x.patch"}):
        code, seen, out = _main(repo, event={"number": 5}, base_ref=None,
                                GITHUB_EVENT_NAME="push", INPUT_RISK_POLICY=RISK)
    assert seen["risk"] == SOFT_RISK, out


@pytest.mark.parametrize("profile", ["standard", "strict", "advisory"])
def test_shipped_profiles_and_no_risk_policy_work_on_a_pr(tmp_path, profile):
    repo = _repo(tmp_path, {})
    code, seen, out = _main(repo, INPUT_DECISION_POLICY=profile)
    assert seen == {"risk": None, "decision": profile, "decision_name": profile}, out
    assert code in (0, 1) and "Traceback" not in out, out


# ---------------------------------------------------------------------------
# size_thresholds: absent means the defaults
# ---------------------------------------------------------------------------

def test_a_risk_policy_without_size_thresholds_uses_the_default_sizes(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("file_patterns:\n  L4: [payment]\n", encoding="ascii")
    rc = RiskClassifier(policy_path=path)
    assert rc.size_thresholds == RiskClassifier.DEFAULT_SIZE_THRESHOLDS
    assert rc.file_patterns["L4"] == ["payment"]


def test_incomplete_size_thresholds_still_error(tmp_path):
    path = tmp_path / "p.yaml"
    path.write_text("size_thresholds: {large: 10}\n", encoding="ascii")
    with pytest.raises(ValueError, match="missing key"):
        RiskClassifier(policy_path=path)


# ---------------------------------------------------------------------------
# Base-branch .guardspine/config.yml: say why it was not used
# ---------------------------------------------------------------------------

CONFIG = ".guardspine/config.yml"


@pytest.mark.parametrize("text,reason", [
    ("rubric_packs: [security\n  x: : y\n", "is not valid YAML"),
    ("rubric_packs: 5\n", "has rubric_packs as int"),
    ("- security\n", "is not a YAML map"),
    ("[]\n", "is not a YAML map (found list)"),
    ("false\n", "is not a YAML map (found bool)"),
    ("0\n", "is not a YAML map (found int)"),
    ('""\n', "is not a YAML map (found str)"),
    (b"rubric_packs: [security]\n# \x81\x8d\n", "is not UTF-8"),
])
def test_a_config_that_cannot_be_used_warns_with_the_reason(tmp_path, monkeypatch, capsys, text, reason):
    repo = _repo(tmp_path, {CONFIG: text})
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    assert entrypoint._base_ref_config_packs(repo) == []
    warnings = [l for l in capsys.readouterr().out.splitlines() if l.startswith("::warning::")]
    assert any(reason in l and "config.yml" in l for l in warnings), warnings


def test_an_empty_config_file_is_silent(tmp_path, monkeypatch, capsys):
    repo = _repo(tmp_path, {CONFIG: ""})
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    assert entrypoint._base_ref_config_packs(repo) == []
    assert "::warning::" not in capsys.readouterr().out


def test_a_blank_pack_name_warns_and_a_duplicate_does_not(capsys):
    assert RiskClassifier.parse_config_packs("rubric_packs: [security, '', '  ']\n") == ["security"]
    warnings = [l for l in capsys.readouterr().out.splitlines() if l.startswith("::warning::")]
    assert len(warnings) == 2 and all("blank entry" in l for l in warnings), warnings
    assert RiskClassifier.parse_config_packs("rubric_packs: [security, security]\n") == ["security"]
    assert "::warning::" not in capsys.readouterr().out


def test_an_unknown_pack_does_not_stop_the_valid_ones(tmp_path, monkeypatch):
    repo = _repo(tmp_path, {CONFIG: "rubric_packs: [security, no-such-pack]\n"})
    monkeypatch.setenv("GITHUB_BASE_REF", "main")
    rc = RiskClassifier(config_packs=entrypoint._base_ref_config_packs(repo))
    assert rc.loaded_config_packs == ["security"]
    assert list(rc.skipped_config_packs) == ["no-such-pack"]


# ---------------------------------------------------------------------------
# End to end: the real entrypoint in a subprocess, one run per policy kind
# ---------------------------------------------------------------------------

KEEP = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR",
        "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL")


def _run_action(tmp_path, base, head, **inputs):
    """Planted PR through the real entrypoint: offline github stub, the PR's
    diff served by STUB_DIFF_PATH, loopback-only network guard, no AI keys."""
    repo = _repo(tmp_path, {"src/payments/handler.py": HANDLER, **base})
    _git(repo, "checkout", "-q", "-b", "pr")
    _write(repo, {"src/payments/handler.py": PAYMENT, **head})
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "pr")
    diff = tmp_path / "pr.patch"
    diff.write_bytes(_git(repo, "diff", "main...pr").encode("utf-8"))
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 5, "base": {"ref": "main"}}}),
                     encoding="ascii")
    outputs = tmp_path / "outputs.txt"
    outputs.write_text("", encoding="ascii")
    env = {k: v for k, v in os.environ.items() if k.upper() in KEEP}
    env.update(
        PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1",
        PYTHONPATH=os.pathsep.join([str(ROOT / "tests" / "stubs"), str(ROOT / "tests" / "netguard")]),
        STUB_DIFF_PATH=str(diff), GITHUB_WORKSPACE=str(repo), GITHUB_EVENT_PATH=str(event),
        GITHUB_EVENT_NAME="pull_request", GITHUB_BASE_REF="main", GITHUB_REPOSITORY="o/r",
        GITHUB_SHA="a" * 40, GITHUB_REF="refs/pull/5/merge", GITHUB_OUTPUT=str(outputs),
        INPUT_GITHUB_TOKEN="stub-token", INPUT_RISK_THRESHOLD="L3", INPUT_POST_COMMENT="false",
        INPUT_GENERATE_BUNDLE="false", INPUT_AI_REVIEW="false", INPUT_DECISION_POLICY="standard",
    )
    env.update(inputs)
    p = subprocess.run([sys.executable, "-B", str(ROOT / "entrypoint.py")], cwd=repo, env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=180)
    assert "OUTBOUND-BLOCKED" not in p.stderr
    out = dict(re.findall(r"^(\w+)<<(?:EOF_\w+)\n(.*?)\n", outputs.read_text(encoding="utf-8"), re.M))
    return p.returncode, out, p.stdout[-3000:] + p.stderr[-3000:]


def test_e2e_a_pr_that_softens_the_risk_policy_is_judged_by_the_base_one(tmp_path):
    code, out, log = _run_action(tmp_path, {RISK: BASE_RISK}, {RISK: SOFT_RISK},
                                 INPUT_RISK_POLICY=RISK, INPUT_FAIL_ON_HIGH_RISK="true")
    assert out.get("risk_tier") == "L4", log
    assert code == 1, log


def test_e2e_a_pr_that_softens_the_decision_policy_is_judged_by_the_base_one(tmp_path):
    code, out, log = _run_action(tmp_path, {DECISION: BASE_DECISION}, {DECISION: SOFT_DECISION},
                                 INPUT_DECISION_POLICY=DECISION)
    assert out.get("decision") == "block", log
    assert code == 1, log


# A synthetic key-shaped block, not a key: the PEM header alone is a provable
# critical finding, which the shipped standard profile blocks.
KEY_FILE = ('PEM = """\n-----BEGIN RSA PRIVATE KEY-----\n' + ("Zm9vYmFy" * 8 + "\n") * 3
            + '-----END RSA PRIVATE KEY-----\n"""\n')


@pytest.mark.parametrize("plant", [False, True], ids=["control", "pr-adds-standard"])
def test_e2e_a_file_named_standard_does_not_replace_the_shipped_profile(tmp_path, plant):
    """Default inputs, working directory = the checkout. The control blocks
    on the provable finding; a PR that also adds a soft file called
    `standard` gets the same verdict."""
    head = {"src/payments/keys.py": KEY_FILE}
    if plant:
        head["standard"] = SOFT_DECISION
    code, out, log = _run_action(tmp_path, {}, head)
    assert out.get("decision") == "block", log
    assert code == 1, log


def test_e2e_python_files_in_the_checkout_are_not_imported(tmp_path):
    """The PR adds modules named like the Action's own imports. The real
    entrypoint runs from the checkout and never imports them."""
    boom = "raise SystemExit('checkout module imported')\n"
    head = {"yaml.py": boom, "github.py": boom, "src/__init__.py": boom,
            "src/decision_engine.py": boom, "sitecustomize.py": boom}
    code, out, log = _run_action(tmp_path, {}, head, INPUT_FAIL_ON_HIGH_RISK="true")
    assert "checkout module imported" not in log, log
    assert out.get("risk_tier") == "L4" and code == 1, log
    # Positive control: the planted module does run when the checkout is on sys.path.
    probe = subprocess.run([sys.executable, "-B", "-c", "import yaml"], cwd=tmp_path / "repo",
                           capture_output=True, text=True)
    assert "checkout module imported" in probe.stderr
