"""The Action's own strings reach the bundle and SARIF as written.

Zone names, rule ids of the shipped rubrics and the Action's name are
public, so a value equal to one of them, wherever it appears, skips the
engine (which hides many of them for looking random); so does the SARIF end
time, which comes from the clock. Everything else still goes to the engine:
a repository's own rubric, file paths, messages, SARIF fingerprints. Every secret here is synthetic and built at run time.
These run the REAL engine.
"""
import ast
import json
import os
import random
import string
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from entrypoint import _OTHER_SECRET_KINDS, own_strings  # noqa: E402
from src import secret_detector  # noqa: E402
from src.pii_shield import PIIShieldClient  # noqa: E402
from src.sarif_exporter import SARIFExporter  # noqa: E402

KEEP = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR",
        "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL",
        "PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432")
_rng = random.Random(4490)
UP, LO, DG = string.ascii_uppercase, string.ascii_lowercase, string.digits
AN, HEX, B64 = UP + LO + DG, "0123456789abcdef", UP + LO + DG + "+/"


def _r(alphabet, n):
    return "".join(_rng.choice(alphabet) for _ in range(n))


def _luhn(prefix):
    digits = [int(d) for d in prefix] + [_rng.randint(0, 9) for _ in range(15 - len(prefix))]
    total = sum((d * 2 - 9 if d * 2 > 9 else d * 2) if i % 2 == 0 else d
                for i, d in enumerate(reversed(digits)))
    return "".join(map(str, digits)) + str((10 - total % 10) % 10)


MAKERS = {
    "aws key id": lambda: "AKIA" + _r(UP + "234567", 16),
    "aws secret": lambda: _r(B64, 40),
    "github token": lambda: "ghp_" + _r(AN, 36),
    "github pat": lambda: "github_pat_" + _r(AN, 22) + "_" + _r(AN, 59),
    "slack token": lambda: "xoxb-" + _r(DG, 12) + "-" + _r(DG, 13) + "-" + _r(AN, 24),
    "stripe key": lambda: "sk_" + "live_" + _r(AN, 24),
    "google key": lambda: "AIza" + _r(AN + "-_", 35),
    "jwt": lambda: ".".join([_r(AN + "-_", 36), _r(AN + "-_", 80), _r(AN + "-_", 43)]),
    "pem line": lambda: _r(B64, 64),
    "32-hex key": lambda: _r(HEX, 32),
    "40-hex token": lambda: _r(HEX, 40),
    "uuid key": lambda: str(uuid.UUID(int=_rng.getrandbits(128), version=4)),
    "card": lambda: _luhn(_rng.choice(["4", "51", "37"])),
    "spaced card": lambda: " ".join(_luhn("4")[i:i + 4] for i in range(0, 16, 4)),
    "email": lambda: _r(LO, 6) + "." + _r(LO, 5) + "@" + _r(LO, 7) + ".com",
    "url password": lambda: "https://" + _r(LO, 5) + ":" + _r(AN, 16) + "@db.internal/x",
}
PLANTED = [make() for make in MAKERS.values() for _ in range(50)]  # 800
FORMS = ["{s}", 'value = "{s}"', "config/{s}.json"]


@pytest.fixture(scope="module")
def client():
    return PIIShieldClient(enabled=True)


def test_no_planted_secret_is_one_of_the_actions_own_strings():
    assert len(PLANTED) == 800
    own = own_strings()
    assert {"ZONE-CRYPTO", "guardspine-codeguard"} <= own and len(own) > 100
    assert not set(PLANTED) & own


def test_the_own_strings_change_nothing_for_planted_secrets(client):
    """Same output with and without the own strings, for all 800 in three
    forms. Control: a planted value added to the set does pass unchanged."""
    keep = own_strings()
    doc = {"values": [form.format(s=s) for s in PLANTED for form in FORMS]}
    with_keep, _ = client.sanitize_json_document(doc, keep=keep)
    without, _ = client.sanitize_json_document(doc)
    assert with_keep == without
    control = doc["values"][3]  # "{s}" form of an AWS-shaped key id
    assert without["values"][3] != control
    leaked, _ = client.sanitize_json_document(doc, keep=keep | {control})
    assert leaked["values"][3] == control


def test_the_sarif_urls_are_kept_only_as_exact_values(client):
    """The constant SARIF addresses skip the engine by whole value. The same
    address with a secret in its path or query, or a secret beside it, does
    not."""
    urls = [SARIFExporter.SCHEMA_URI, SARIFExporter.TOOL_URI, f"{SARIFExporter.TOOL_URI}#rules"]
    assert set(urls) <= own_strings()
    kept, _ = client.sanitize_json_document({"v": urls}, keep=own_strings())
    assert kept["v"] == urls
    for name in ("github token", "aws key id", "stripe key"):
        secret = MAKERS[name]()
        near = [form.format(u=u, s=secret) for u in urls
                for form in ("{u}/{s}", "{u}?token={s}", "{u} {s}", "{s} {u}")]
        out, _ = client.sanitize_json_document({"v": near}, keep=own_strings())
        assert not [v for v in out["v"] if secret in v], name


def test_the_engine_would_hide_some_of_the_own_strings(client):
    """Without the set, these come back as tokens: the reason it exists."""
    words = ["guardspine-codeguard", SARIFExporter.TOOL_NAME, "ZONE-CRYPTO", "sensitive-crypto"]
    assert all(w in own_strings() for w in words)
    assert all(client._redact_line(w) != w for w in words)


def _kinds_in(source):
    """(kinds, unknown): the kind strings the detector source can report,
    and every place a kind is produced in a form this reader does not know.
    Known forms: _Candidate("literal", ...); _Candidate(kind, ...) inside
    `for kind, ... in _STRUCTURAL_BLOCK`; SecretHit(kind=kind); and
    `kind, ... = "literal", ...` or `kind, ... = cand.kind, ...`."""
    tree = ast.parse(source)
    in_block = set()
    kinds, unknown = set(), []
    for node in ast.walk(tree):
        if isinstance(node, ast.For) and any(
                isinstance(t, ast.Name) and t.id == "kind" for t in ast.walk(node.target)):
            if getattr(node.iter, "id", None) == "_STRUCTURAL_BLOCK":
                in_block.update(id(n) for n in ast.walk(node))
            else:
                unknown.append(ast.unparse(node.target) + " in " + ast.unparse(node.iter))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) in ("_Candidate", "SecretHit"):
            arg = next((k.value for k in node.keywords if k.arg == "kind"),
                       node.args[0] if node.args else None)
            if isinstance(arg, ast.Constant):
                kinds.add(arg.value)
            elif not (isinstance(arg, ast.Name) and arg.id == "kind"
                      and (node.func.id == "SecretHit" or id(node) in in_block)):
                unknown.append(ast.unparse(node))
        if isinstance(node, ast.Assign):
            for target in node.targets:
                names = target.elts if isinstance(target, ast.Tuple) else [target]
                for i, name in enumerate(names):
                    if not (isinstance(name, ast.Name) and name.id == "kind"):
                        continue
                    values = node.value.elts if isinstance(node.value, ast.Tuple) else [node.value]
                    value = values[i] if i < len(values) else None
                    if isinstance(value, ast.Constant):
                        kinds.add(value.value)
                    elif not (isinstance(value, ast.Attribute) and value.attr == "kind"):
                        unknown.append(ast.unparse(node))
    return kinds, unknown


def test_every_secret_kind_the_detector_reports_is_listed():
    """The kinds besides the structural patterns are listed by hand; this
    reads the kinds the detector can report from its source and compares.
    A kind produced in a form the reader does not know fails, to be looked at."""
    kinds, unknown = _kinds_in(Path(secret_detector.__file__).read_text(encoding="utf-8"))
    assert not unknown, unknown
    reported = kinds | {kind for kind, *_ in secret_detector._STRUCTURAL_BLOCK}
    listed = {kind for kind, *_ in secret_detector._STRUCTURAL_BLOCK} | set(_OTHER_SECRET_KINDS)
    assert "aws_credential_pair" in reported and "high_entropy" in reported
    assert reported == listed


def test_a_kind_passed_through_a_variable_is_not_read_as_known():
    """The control: a candidate whose kind comes through a variable."""
    source = Path(secret_detector.__file__).read_text(encoding="utf-8") + (
        "\n\ndef _extra(out):\n    k = new_kind()\n"
        "    out.append(_Candidate(k, 'high', False, 'x'))\n")
    _, unknown = _kinds_in(source)
    assert any("_Candidate(k," in u for u in unknown), unknown


def test_a_repository_rubric_is_not_one_of_the_actions_own_strings(tmp_path, monkeypatch):
    before = own_strings()
    rule = json.dumps({"rules": [{"id": "org-only-rule", "pattern": "x", "message": "org-only-rule"}]})
    for folder in ("rubrics", "rubrics/builtin", ".guardspine/rubrics/builtin"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "org.yaml").write_text(rule, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("INPUT_RUBRIC", "rubrics/org.yaml")
    assert own_strings() == before and "ZONE-CRYPTO" in before
    assert "RUBRIC-org-only-rule" not in own_strings()
    assert "org-only-rule" not in own_strings()


def test_a_shipped_rubric_that_does_not_parse_only_shrinks_the_set(monkeypatch):
    from src.risk_classifier import RiskClassifier

    def broken(path, source_pack=None):
        raise ValueError("bad yaml")

    full = own_strings()
    monkeypatch.setattr(RiskClassifier, "_parse_rubric_file", staticmethod(broken))
    rest = own_strings()
    assert "ZONE-CRYPTO" in rest and rest < full


def _run(tmp_path, planted):
    """The real entrypoint, a push run with a stubbed diff, the shield on."""
    ws = tmp_path / "ws"
    ws.mkdir()
    # A repository rubric whose id, message and name carry planted secrets.
    (ws / "custom.yaml").write_text(json.dumps({"rules": [{
        "id": planted["rule id"], "pattern": "charge_card", "severity": "high",
        "message": "charge path touched " + planted["message"], "name": planted["name"],
    }]}), encoding="ascii")
    path = f"app/{planted['path']}/billing.py"
    diff = (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -0,0 +1,3 @@\n"
            "+import hashlib\n+digest = hashlib.md5(password).hexdigest()\n"
            f"+TOKEN = '{planted['token']}'; charge_card()\n")
    (tmp_path / "pr.patch").write_text(diff, encoding="ascii")
    (tmp_path / "event.json").write_text(json.dumps({"number": 3}), encoding="ascii")
    env = {k: v for k, v in os.environ.items() if k.upper() in KEEP}
    env.update(
        PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1",
        PYTHONPATH=os.pathsep.join([str(ROOT / "tests" / "stubs"), str(ROOT / "tests" / "netguard")]),
        STUB_DIFF_PATH=str(tmp_path / "pr.patch"), GITHUB_WORKSPACE=str(ws),
        GITHUB_EVENT_PATH=str(tmp_path / "event.json"), GITHUB_EVENT_NAME="push",
        GITHUB_REPOSITORY="o/r", GITHUB_SHA="c" * 40, GITHUB_REF="refs/heads/main",
        GITHUB_OUTPUT=str(tmp_path / "out.txt"), INPUT_GITHUB_TOKEN="stub-token",
        INPUT_POST_COMMENT="false", INPUT_AI_REVIEW="false", INPUT_GENERATE_BUNDLE="true",
        INPUT_UPLOAD_SARIF="true", INPUT_RUBRIC="custom.yaml", INPUT_PII_SHIELD_ENABLED="true",
    )
    p = subprocess.run([sys.executable, "-B", str(ROOT / "entrypoint.py")], cwd=ws, env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
    log = p.stdout[-3000:] + p.stderr[-3000:]
    bundles = list((ws / ".guardspine" / "bundles").glob("*.json"))
    assert bundles and (ws / "guardspine-results.sarif").exists(), log
    return (json.loads(bundles[0].read_text(encoding="utf-8")),
            json.loads((ws / "guardspine-results.sarif").read_text(encoding="utf-8")), log)


def _leaves(node):
    if isinstance(node, dict):
        for value in node.values():
            yield from _leaves(value)
    elif isinstance(node, list):
        for value in node:
            yield from _leaves(value)
    elif isinstance(node, str):
        yield node


def test_a_run_keeps_its_own_strings_and_no_planted_secret_skips_the_engine(tmp_path):
    """Secrets planted in a repository rubric's id, message and name, in the
    file path and in the changed code. Two runs on the same input: SARIF
    fingerprints go to the engine and come back as the same tokens."""
    planted = {"rule id": MAKERS["github token"](), "message": MAKERS["aws key id"](),
               "name": MAKERS["email"](), "path": MAKERS["stripe key"](),
               "token": MAKERS["github token"]()}
    (tmp_path / "1").mkdir()
    (tmp_path / "2").mkdir()
    bundle, sarif, log = _run(tmp_path / "1", planted)
    _, sarif_again, _ = _run(tmp_path / "2", planted)
    run = sarif["runs"][0]
    prints = [v for r in run["results"] for v in r["fingerprints"].values()]
    assert prints and all(v.startswith("[HIDDEN:") for v in prints), prints
    assert prints == [v for r in sarif_again["runs"][0]["results"] for v in r["fingerprints"].values()]
    end = run["invocations"][0]["endTimeUtc"]
    assert "[HIDDEN" not in end and end[:4].isdigit(), end
    kept = own_strings() | {end}
    for value in [*_leaves(bundle), *_leaves(sarif)]:
        if any(secret in value for secret in planted.values()):
            assert value not in kept, value
    text = json.dumps(bundle) + json.dumps(sarif)
    for where in ("rule id", "message", "name", "token"):
        assert planted[where] not in text, (where, log)
    assert planted["path"] not in json.dumps(sarif)
    findings = bundle["summary"]["findings"]
    own = [f for f in findings if f["id"].startswith(("ZONE-", "SECRET-"))]
    assert own, log
    for f in own:
        assert "[HIDDEN" not in f["id"] + f["rule_id"] + str(f.get("zone")), f
    actors = {e["actor"] for e in bundle["events"]}
    assert "guardspine-codeguard" in actors, actors
    assert run["tool"]["driver"]["name"] == SARIFExporter.TOOL_NAME
    assert sarif["$schema"] == SARIFExporter.SCHEMA_URI
    assert run["tool"]["driver"]["informationUri"] == SARIFExporter.TOOL_URI
    assert run["versionControlProvenance"][0]["repositoryUri"] == "https://github.com/o/r"
    # The repository rubric's finding still went to the engine.
    rubric = [f for f in findings if f not in own]
    assert rubric and all("[HIDDEN" in f["rule_id"] for f in rubric), rubric
