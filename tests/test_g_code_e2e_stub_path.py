"""The weekly g-code-e2e workflow's stub path, run through main() on every PR.

g-code-e2e.yml runs this repository's Action on a schedule with PYTHONPATH
pointed at tests/stubs, so `github` resolves to the offline stubs, and
STUB_DIFF_PATH serving tests/fixtures/diff.patch. When main() started
reading pr.head.sha the stub had no sha, and the scheduled run failed every
week with AttributeError while every PR stayed green. This test runs the
same path as a subprocess, so a stub that main() can no longer drive fails
here, on the pull request:

- inputs and step env are read from the workflow's own step and resolved
  through action.yml's INPUT_* mapping, not restated here;
- the shipped tests/stubs and tests/fixtures are copied byte for byte into a
  scratch workspace, which stands in for the checkout;
- the environment is an allowlist, so no provider key from the shell reaches
  the Action;
- the dashboard URL is a loopback server standing in for production;
- tests/netguard refuses any non-loopback connect or name lookup, and the
  first test shows it does.
"""
import hashlib
import functools
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "g-code-e2e.yml"
NETGUARD = ROOT / "tests" / "netguard"
# The only variables taken from the shell: what an interpreter needs to start.
KEEP = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR",
        "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL")
BLOCKED = "OUTBOUND-BLOCKED"


def _resolve(value, ctx):
    def sub(match):
        expr = match.group(1).strip()
        if expr not in ctx:
            raise KeyError(f"unresolved workflow expression: {expr}")
        return ctx[expr]
    return re.sub(r"\$\{\{(.*?)\}\}", sub, str(value))


@functools.cache
def _deps_need_user_site():
    """User-site startup code (.pth files) runs before the guard's
    sitecustomize, so the child runs with PYTHONNOUSERSITE=1 whenever the
    Action's dependencies import without the user site, as in CI, where
    setup-python installs them into the interpreter. On a machine whose
    dependencies live only in the user site, the user site stays on and its
    .pth files run unguarded; the tests still run there, they do not skip."""
    env = {k: v for k, v in os.environ.items() if k.upper() in KEEP}
    deps = "import requests, yaml, unidiff, cryptography, guardspine_kernel, guardspine_prompts"
    return subprocess.run([sys.executable, "-s", "-c", deps], env=env, capture_output=True,
                          timeout=60).returncode != 0


def _base_env(**extra):
    env = {k: v for k, v in os.environ.items() if k.upper() in KEEP}
    env.update(PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1", **extra)
    if not _deps_need_user_site():
        env["PYTHONNOUSERSITE"] = "1"
    return env


class _Dashboard(BaseHTTPRequestHandler):
    posts = []  # (path, parsed body) of every request, in order

    def log_message(self, *args):
        pass

    def _answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        self.posts.append((self.path, body))
        if self.path == "/api/v1/bundles/import":
            self._answer(200, {"verified": True, "bundle_id": body.get("bundle_id")})
        elif self.path == "/api/v1/approvals":
            self._answer(200, {})
        else:
            self._answer(404, {"detail": "not served by this test"})

    def do_GET(self):
        self.posts.append((self.path, None))
        self._answer(404, {"detail": "not served by this test"})


@pytest.fixture
def dashboard():
    _Dashboard.posts = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Dashboard)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", _Dashboard.posts
    finally:
        server.shutdown()
        server.server_close()


def test_the_network_guard_refuses_outbound_and_allows_loopback(dashboard, tmp_path):
    """Positive control: without this, "no OUTBOUND-BLOCKED in the run" proves nothing.
    The targets cannot reach anyone if the guard is broken: 192.0.2.1 is
    TEST-NET-1 (RFC 5737) and .invalid never resolves (RFC 6761)."""
    base, posts = dashboard
    port = base.rsplit(":", 1)[1]
    probe = (
        "import socket, urllib.request\n"
        "def sock():\n"
        "    s = socket.socket()\n"
        "    s.settimeout(2)\n"
        "    return s\n"
        "for name, attempt in [\n"
        "    ('connect', lambda: sock().connect(('192.0.2.1', 9))),\n"
        "    ('connect_ex', lambda: sock().connect_ex(('192.0.2.1', 9))),\n"
        "    ('getaddrinfo', lambda: socket.getaddrinfo('guard-probe.invalid', 443)),\n"
        "    ('gethostbyname', lambda: socket.gethostbyname('guard-probe.invalid')),\n"
        "    ('gethostbyname_ex', lambda: socket.gethostbyname_ex('guard-probe.invalid')),\n"
        "    ('urlopen', lambda: urllib.request.urlopen('https://192.0.2.1/', timeout=2)),\n"
        "]:\n"
        "    try:\n"
        "        attempt()\n"
        "        print(name, 'NOT BLOCKED')\n"
        "    except OSError as exc:\n"
        "        print(name, 'blocked' if 'tests/netguard' in str(exc) else 'OTHER ' + repr(exc))\n"
        f"urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:{port}/api/v1/approvals',"
        " data=b'{}', method='POST'), timeout=5)\n"
        "print('loopback ok')\n"
    )
    p = subprocess.run([sys.executable, "-c", probe], cwd=tmp_path, capture_output=True, text=True,
                       timeout=60, env=_base_env(PYTHONPATH=str(NETGUARD)))
    assert p.returncode == 0, p.stderr
    assert p.stdout.split("\n") == ["connect blocked", "connect_ex blocked", "getaddrinfo blocked",
                                    "gethostbyname blocked", "gethostbyname_ex blocked", "urlopen blocked",
                                    "loopback ok", ""]
    assert p.stderr.count(BLOCKED) == 6
    assert posts == [("/api/v1/approvals", {})]


def _workflow_step():
    wf = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    [step] = [s for job in wf["jobs"].values() for s in job["steps"] if s.get("uses") == "./"]
    return wf, step


def _action_env(wf, step, ctx):
    """What the runner hands the container: action.yml's runs.env, with each
    input taken from the step's `with:` or else its default, then the step's
    own env."""
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    given = {k: _resolve(v, ctx) for k, v in step.get("with", {}).items()}
    unknown = set(given) - set(action["inputs"])
    assert not unknown, f"workflow passes inputs action.yml lacks: {unknown}"
    env = {}
    for name, expr in action["runs"]["env"].items():
        key = re.fullmatch(r"\$\{\{\s*inputs\.(\w+)\s*\}\}", expr).group(1)
        env[name] = given.get(key, _resolve(action["inputs"][key].get("default", ""), ctx))
    env.update({k: _resolve(v, ctx) for k, v in step.get("env", {}).items()})
    return env


def test_the_scheduled_stub_run_completes_through_main(dashboard, tmp_path):
    base, posts = dashboard
    ws = tmp_path / "workspace"
    for part in ("stubs", "fixtures"):
        shutil.copytree(ROOT / "tests" / part, ws / "tests" / part)
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"schedule": "17 6 * * 1"}), encoding="ascii")
    outputs = tmp_path / "outputs.txt"
    outputs.write_text("", encoding="ascii")
    key = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()

    wf, step = _workflow_step()
    ctx = {
        "github.token": "stub-token",
        "github.workspace": str(ws),
        "github.run_id": "4242",
        "github.run_attempt": "1",
        "secrets.GUARDSPINE_ATTESTATION_KEY": key,
        "secrets.GUARDSPINE_API_KEY": "gsk_" + "0" * 64,
        "env.ATTESTATION_KEY_ID": wf["env"]["ATTESTATION_KEY_ID"],
        "env.GUARDSPINE_API_URL": base + "/api/v1",  # loopback, never production
    }
    action_env = _action_env(wf, step, ctx)
    assert Path(action_env["PYTHONPATH"]) == ws / "tests" / "stubs"
    env = _base_env(**action_env)
    # The workflow's stubs first; the guard only adds itself after them.
    env["PYTHONPATH"] = action_env["PYTHONPATH"] + os.pathsep + str(NETGUARD)
    env.update(GITHUB_WORKSPACE=str(ws), GITHUB_EVENT_PATH=str(event), GITHUB_EVENT_NAME="schedule",
               GITHUB_REPOSITORY="owner/repo", GITHUB_SHA="a" * 40, GITHUB_REF="refs/heads/main",
               GITHUB_OUTPUT=str(outputs))

    p = subprocess.run([sys.executable, "-B", str(ROOT / "entrypoint.py")], cwd=ws, env=env,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240)
    tail = (p.stdout[-3000:] + "\n--- stderr ---\n" + p.stderr[-3000:]).replace(key, "<key>")
    assert key.splitlines()[1] not in p.stdout + p.stderr
    assert p.returncode == 0, tail
    assert BLOCKED not in p.stderr, tail

    out = dict(re.findall(r"^(\w+)<<(?:EOF_\w+)\n(.*?)\n", outputs.read_text(encoding="utf-8"), re.M))
    assert out.get("bundle_signed") == "true", out
    [(path, bundle)] = [(pa, b) for pa, b in posts if pa == "/api/v1/bundles/import"]
    assert bundle["bundle_id"] == out["bundle_id"]
    # The stub's head is what main() analyzed, and its reviews were read:
    # "none", not "unavailable".
    served = (ws / "tests" / "fixtures" / "diff.patch").read_text(encoding="utf-8")
    assert bundle["human_review"] == {"status": "none", "approvers": [],
                                      "analyzed_head": hashlib.sha1(served.encode("utf-8")).hexdigest()}
    assert "Could not read PR reviews" not in p.stdout
