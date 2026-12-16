"""Files the Action writes into the workspace are written there, or not at all.

The evidence bundle and the SARIF file are written inside the workspace,
which holds the pull request's checkout. If a part of the output path inside
the workspace is a link, the run stops with an error naming the path, and
nothing is written through the link. Paths outside the workspace are the
workflow's choice and are written as given.

Directory links are made as junctions on Windows (no privilege needed); the
file-link test needs symlink privilege and is skipped without it.

Run: python -m pytest tests/test_output_paths.py -q
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

KEEP = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR",
        "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL",
        "PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432")

# A synthetic key-shaped block, not a key: a finding, so a SARIF file is written.
DIFF = ("diff --git a/app/keys.py b/app/keys.py\n--- a/app/keys.py\n+++ b/app/keys.py\n"
        "@@ -0,0 +1,5 @@\n+PEM = '''\n+-----BEGIN RSA PRIVATE KEY-----\n"
        "+" + "Zm9vYmFy" * 8 + "\n+-----END RSA PRIVATE KEY-----\n+'''\n")
# A plain change: the run is green.
PLAIN = "diff --git a/notes.txt b/notes.txt\n--- a/notes.txt\n+++ b/notes.txt\n@@ -0,0 +1 @@\n+hello\n"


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


def _run(tmp_path, ws, diff_text=PLAIN, **inputs):
    """The real entrypoint on a push run with a stubbed diff, offline."""
    diff = tmp_path / "pr.patch"
    diff.write_text(diff_text, encoding="ascii")
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"number": 3}), encoding="ascii")
    outputs = tmp_path / "outputs.txt"
    outputs.write_text("", encoding="ascii")
    env = {k: v for k, v in os.environ.items() if k.upper() in KEEP}
    env.update(
        PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1",
        PYTHONPATH=os.pathsep.join([str(ROOT / "tests" / "stubs"), str(ROOT / "tests" / "netguard")]),
        STUB_DIFF_PATH=str(diff), GITHUB_WORKSPACE=str(ws), GITHUB_EVENT_PATH=str(event),
        GITHUB_EVENT_NAME="push", GITHUB_REPOSITORY="o/r", GITHUB_SHA="c" * 40,
        GITHUB_REF="refs/heads/main", GITHUB_OUTPUT=str(outputs),
        INPUT_GITHUB_TOKEN="stub-token", INPUT_POST_COMMENT="false", INPUT_AI_REVIEW="false",
        INPUT_GENERATE_BUNDLE="true", INPUT_UPLOAD_SARIF="true",
    )
    env.update(inputs)
    p = subprocess.run([sys.executable, "-B", str(ROOT / "entrypoint.py")], cwd=ws, env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=180)
    assert "OUTBOUND-BLOCKED" not in p.stderr
    return p.returncode, p.stdout[-3000:] + p.stderr[-3000:]


def _files(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.rglob("*") if p.is_file())


@pytest.mark.parametrize("linked", [".guardspine", ".guardspine/bundles"])
def test_a_linked_bundle_directory_stops_the_run_and_writes_nothing_through_it(tmp_path, linked):
    ws, elsewhere = tmp_path / "ws", tmp_path / "elsewhere"
    ws.mkdir()
    elsewhere.mkdir()
    (ws / linked).parent.mkdir(parents=True, exist_ok=True)
    _link_dir(elsewhere, ws / linked)
    code, log = _run(tmp_path, ws)
    assert _files(elsewhere) == [], log
    assert code == 1, log
    assert "is a link" in log and ".guardspine" in log, log


def test_a_linked_sarif_file_stops_the_run_and_the_target_is_untouched(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    target = tmp_path / "keep.txt"
    target.write_text("original\n", encoding="ascii")
    try:
        os.symlink(target, ws / "guardspine-results.sarif")
    except OSError as exc:
        pytest.skip(f"cannot create a file link here: {exc}")
    code, log = _run(tmp_path, ws, DIFF)
    assert target.read_text(encoding="ascii") == "original\n", log
    assert code == 1 and "is a link" in log, log


def test_a_link_at_the_sarif_name_stops_the_run(tmp_path):
    """The last part of the path counts too (a junction here, as this machine
    cannot make file links without privilege)."""
    ws, elsewhere = tmp_path / "ws", tmp_path / "elsewhere"
    ws.mkdir()
    elsewhere.mkdir()
    _link_dir(elsewhere, ws / "guardspine-results.sarif")
    code, log = _run(tmp_path, ws, DIFF)
    assert _files(elsewhere) == [], log
    assert code == 1 and "is a link" in log, log


def test_without_links_the_bundle_and_sarif_are_written(tmp_path):
    """Counterweight: the ordinary run writes both (the key-shaped block
    makes a finding, so SARIF is written, and blocks, so exit 1)."""
    ws = tmp_path / "ws"
    ws.mkdir()
    code, log = _run(tmp_path, ws, DIFF)
    assert code == 1 and "Decision Engine: BLOCKED" in log, log
    assert (ws / "guardspine-results.sarif").is_file(), log
    assert len(list((ws / ".guardspine" / "bundles").glob("*.json"))) == 1, log
    assert "is a link" not in log, log


def test_a_plain_run_without_links_is_green(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    code, log = _run(tmp_path, ws)
    assert code == 0, log
    assert len(list((ws / ".guardspine" / "bundles").glob("*.json"))) == 1, log


def test_a_bundle_dir_outside_the_workspace_is_written_as_given(tmp_path):
    """Counterweight: bundle_dir outside the workspace is the workflow's
    choice, even when a link leads to it."""
    ws, real = tmp_path / "ws", tmp_path / "real-out"
    ws.mkdir()
    real.mkdir()
    _link_dir(real, tmp_path / "out")
    code, log = _run(tmp_path, ws, INPUT_BUNDLE_DIR=str(tmp_path / "out"))
    assert len(_files(real)) == 1, log
    assert "is a link" not in log, log


# ".." after a link: on Linux "link/../out" is opened through the link and
# lands beside its target; Windows collapses ".." before it reaches the
# filesystem. The refusal holds on both, so these run everywhere, and a
# Linux run is the one that shows the write would have left the workspace.
@pytest.mark.parametrize("bundle_dir", ["link/../out", "../ws/link/out"])
def test_a_link_before_a_parent_step_stops_the_run(tmp_path, bundle_dir):
    ws, elsewhere = tmp_path / "ws", tmp_path / "elsewhere"
    ws.mkdir()
    elsewhere.mkdir()
    _link_dir(elsewhere, ws / "link")
    code, log = _run(tmp_path, ws, INPUT_BUNDLE_DIR=bundle_dir)
    written = [d for d in (tmp_path / "out", ws / "out", elsewhere) if d.exists() and _files(d)]
    assert written == [], log
    assert code == 1 and "is a link" in log, log


@pytest.mark.parametrize("bundle_dir,where", [("real/../out", "ws/out"), ("../elsewhere", "elsewhere")])
def test_a_parent_step_without_a_link_is_written(tmp_path, bundle_dir, where):
    ws = tmp_path / "ws"
    (ws / "real").mkdir(parents=True)
    (tmp_path / "elsewhere").mkdir()
    code, log = _run(tmp_path, ws, INPUT_BUNDLE_DIR=bundle_dir)
    assert code == 0, log
    assert len(_files(tmp_path / where)) == 1, log


@pytest.mark.parametrize("rel,links,refused", [
    ("link/../out/b.json", {"link"}, True),
    ("../ws/link/out/b.json", {"link"}, True),
    (".guardspine/bundles/b.json", {".guardspine"}, True),
    ("real/../out/b.json", set(), False),
    ("../elsewhere/b.json", set(), False),
    ("../outside-link/b.json", {"../outside-link"}, False),
])
def test_the_walk_checks_each_prefix_as_it_will_be_opened(tmp_path, monkeypatch, rel, links, refused):
    """A model of Linux: a prefix is a link when the directory it names,
    reached through real directories, is one. No filesystem links needed."""
    sys.path.insert(0, str(ROOT))
    import entrypoint

    ws = tmp_path / "ws"
    linked = {os.path.normpath(ws / name) for name in links}
    monkeypatch.setattr(Path, "is_symlink", lambda self: os.path.normpath(self) in linked)
    if hasattr(Path, "is_junction"):
        monkeypatch.setattr(Path, "is_junction", lambda self: False)
    if refused:
        with pytest.raises(SystemExit):
            entrypoint.refuse_linked_output(ws / rel, ws)
    else:
        assert entrypoint.refuse_linked_output(ws / rel, ws) is None
