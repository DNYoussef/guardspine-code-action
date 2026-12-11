"""Install helper for the GuardSpine Code Action.

Run each command from inside a clone of the target repository, with the same arguments in
bash and PowerShell:   python3 guardspine_install.py <command> --repo OWNER/NAME
(use `python` where `python3` does not exist). Standard library only; Python 3.9+.

Commands, in order: preflight, setup-verifier, key, workflow, open-pr, wait, verify.
`cleanup` is for removing the install, only on the human's instruction.
Each prints "OK <command>: ..." and exits 0, or prints "STOP <command>: ..." and exits 1.
No state is kept in the shell: every command re-reads the repository and GitHub, and the
little it must remember lives in ~/.guardspine/<OWNER>__<NAME>/state.json, outside the clone.
That state file is the only file the helper ever rewrites. It never overwrites the workflow,
a secret, the public key or an evidence copy; where one exists it reuses it or stops.

Never prints a key. Private keys exist only in temporary folders outside the clone (the
signing key until it is piped to `gh secret set` on stdin; a throwaway wrong key during
verify). Each folder is removed before the command ends; if removal fails the command says
where key material may remain and stops.

Test seam, never set in a real install: GS_FAKE_GH (a stand-in for gh). Every command
refuses to run while it is set unless GS_ALLOW_FAKE_GH=1 is also set.
"""
import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ACTION = "DNYoussef/guardspine-code-action@a3716e2901765c095aad1df9c94014dcdbe3358a"
CHECKOUT = "actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5"
UPLOAD = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"
VERIFY_PIP = ("git+https://github.com/DNYoussef/guardspine-verify"
              "@18c2ea2d38ce0d92270aba6b29f548b4579687d5")
VERIFY_VERSION = "2.0.0"
PYYAML_PIN = "pyyaml==6.0.3"
SIGNING_SECRET = "GUARDSPINE_ATTESTATION_KEY"
WORKFLOW_PATH = ".github/workflows/codeguard.yml"
WORKFLOW_FILE = "codeguard.yml"
WORKFLOW_NAME = "GuardSpine Code"
BRANCH = "guardspine-code-install"
CARD_MARKER = "<!-- guardspine-codeguard -->"
HOME = Path.home() / ".guardspine"
VENV = HOME / "venv-verify-18c2ea2"

# Allow-lists for every value that comes from a person or from GitHub and is written into
# the workflow or passed to a program. Literal identifier characters only: no "${{",
# whitespace, control characters, quotes or leading dash.
SAFE_MODEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._:/-]{0,98}[A-Za-z0-9._-])?")  # no trailing : or /
SAFE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
SAFE_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/(?!\.\.?$)[A-Za-z0-9_.][A-Za-z0-9_.-]{0,99}")
SAFE_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}")

# provider -> (secret holding the model key, action input for it, default models)
PROVIDERS = {
    "openrouter": ("OPENROUTER_API_KEY", "openrouter_api_key",
                   ["anthropic/claude-sonnet-4.5", "openai/gpt-5.2", "google/gemini-3.8-flash"]),
    "anthropic": ("ANTHROPIC_API_KEY", "anthropic_api_key", ["claude-haiku-4-5-20251001"]),
    "openai": ("OPENAI_API_KEY", "openai_api_key", ["gpt-4.1-mini"]),
    "ollama": (None, None, ["llama3.3"]),
    "none": (None, None, []),
}
TIER_MODELS = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 3}  # analyzer.py TIER_MODEL_COUNT


class Stop(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise Stop(msg)


def safe(value, pattern, what):
    need(isinstance(value, str) and pattern.fullmatch(value) is not None,
         f"{what} {value!r} is not allowed: use letters, digits and . _ : / - only")
    return value


def check_models(provider, models):
    """Every model value, before state is saved and again before the workflow is rendered."""
    need(provider in PROVIDERS, f"unknown provider {provider!r}")
    need(isinstance(models, list), "models must be a list")
    need(provider != "none" or not models, "provider none takes no models")
    need(provider == "none" or models, "at least one model is needed")
    need(len(models) <= 3, "at most three models (model_1 to model_3)")
    for m in models:
        safe(m, SAFE_MODEL, "model")
        got = route(m, provider == "openrouter", provider == "ollama")
        need(got == provider, f"model {m!r} would be routed to {got}, not {provider}; the Action would drop it")
        if provider == "openrouter":
            need(re.fullmatch(r"[a-z0-9-]+/[A-Za-z0-9._:-]+", m), f"OpenRouter model {m!r}: use a vendor/model id from openrouter.ai/models")
        if provider == "ollama":
            need(re.fullmatch(r"[a-z0-9][a-z0-9._-]*(:[a-z0-9._-]+)?", m), f"Ollama model {m!r}: use a plain library name like llama3.3")


def check_runner(provider, runner):
    """Ollama runs only on the runner the human approved, picked by a label only that runner has."""
    if provider == "ollama":
        safe(runner, SAFE_LABEL, "runner label")
        need(runner.lower() not in ("self-hosted", "linux", "x64", "arm64", "windows", "macos"),
             f"runner label {runner!r} is a default label every self-hosted runner can carry; use the custom label (H4)")
    else:
        need(runner is None, "--runner-label is only for provider ollama")


def clean(text):
    """Last useful lines of a program's error output, with anything key-shaped removed."""
    keep = [l for l in text.strip().splitlines()
            if l.strip() and "PRIVATE KEY" not in l and not re.search(r"[A-Za-z0-9+/=]{32,}", l)]
    return " | ".join(keep[-3:])[:400] or "no output"


def run(cmd, *, inp=None, check=True, env=None, cwd=None):
    p = subprocess.run(cmd, input=inp, capture_output=True, env=env, cwd=cwd)
    out = p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    if check and p.returncode != 0:
        raise Stop(f"`{' '.join(str(c) for c in cmd[:3])} ...` failed (exit {p.returncode}): {clean(err)}")
    return p.returncode, out, err


def fake_gh_guard():
    need(not os.environ.get("GS_FAKE_GH") or os.environ.get("GS_ALLOW_FAKE_GH") == "1",
         "GS_FAKE_GH is set, which replaces gh; unset it")


def gh(*args, inp=None, check=True):
    fake_gh_guard()
    fake = os.environ.get("GS_FAKE_GH")
    cmd = [sys.executable, fake] if fake else ["gh"]
    return run(cmd + list(args), inp=inp, check=check)


def gh_json(*args):
    out = gh(*args)[1]
    try:
        return json.loads(out or "null")
    except json.JSONDecodeError:
        raise Stop(f"gh {' '.join(args[:2])} did not return JSON")


def git(*args, check=True):
    return run(["git"] + list(args), check=check)


def route(spec, openrouter, ollama):
    """Same order and case handling as v2.8.0 src/analyzer.py _parse_model_spec (lines 578-612)."""
    if spec.startswith("concentrate/"):
        return "concentrate"
    if "/" in spec:
        return "openrouter" if openrouter else spec.split("/", 1)[0]
    m = spec.lower()
    if "claude" in m:
        return "anthropic"
    if "gpt" in m or "o1" in m:
        return "openai"
    if ollama and any(x in m for x in ("llama", "mistral", "codellama", "phi", "qwen", "mixtral", "gemma")):
        return "ollama"
    return "openrouter" if openrouter else "ollama"


def venv_path():
    return VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def venv_python():
    need(venv_path().exists(), f"the verifier environment {VENV} is missing: run setup-verifier first")
    return venv_path()


def state_dir(repo):
    return HOME / repo.replace("/", "__")


def load_state(repo):
    f = state_dir(repo) / "state.json"
    need(f.exists(), f"no state for {repo}: run preflight first")
    st = json.loads(f.read_text(encoding="utf-8"))
    need(st.get("repo", "").lower() == repo.lower(), f"state file {f} is for {st.get('repo')}")
    check_models(st.get("provider"), st.get("models"))
    check_runner(st.get("provider"), st.get("runner"))
    safe(st.get("default_branch"), SAFE_BRANCH, "default branch")
    return st


def save_state(repo, st):
    d = state_dir(repo)
    d.mkdir(parents=True, exist_ok=True)
    (d / "state.json").write_text(json.dumps(st, indent=2), encoding="utf-8")


def write_new(path, data):
    """Create path with data; if it exists, reuse it only when identical, else stop."""
    path = Path(path)
    if path.exists():
        need(path.read_bytes() == data, f"{path} exists with different content; not overwriting; ask the human")
        return "reused"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "xb") as f:
        f.write(data)
    return "written"


def clone_root():
    return Path(git("rev-parse", "--show-toplevel")[1].strip()).resolve()


def outside_clone(path):
    root = clone_root()
    p = Path(path).resolve()
    need(root != p and root not in p.parents, f"{p} is inside the clone {root}")


@contextlib.contextmanager
def private_tmp(prefix):
    """A temporary folder outside the clone that may hold a private key."""
    tmp = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        outside_clone(tmp)
        yield tmp
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if tmp.exists():
            print(f"WARNING: private key material may remain in {tmp}; delete that folder by hand.")
            raise Stop(f"could not remove {tmp}, which may hold a private key; delete it by hand")


def same_repo(repo):
    here = gh_json("repo", "view", "--json", "nameWithOwner")["nameWithOwner"]
    need(here.lower() == repo.lower(), f"this clone is {here}, not {repo}")
    fetch = git("remote", "get-url", "--all", "origin")[1].split()
    push = git("remote", "get-url", "--all", "--push", "origin")[1].split()
    need(len(fetch) == 1 and push == fetch,
         f"origin must have exactly one URL, used for both fetch and push; fetch {fetch}, push {push}")
    m = re.fullmatch(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([^/]+/[^/]+?)(?:\.git)?/?", fetch[0])
    need(m and m.group(1).lower() == repo.lower(), f"origin URL {fetch[0]!r} is not github.com/{repo}")


def synced_default(default):
    """Fetch the default branch from origin; return its commit."""
    git("fetch", "--quiet", "origin", f"refs/heads/{default}")
    return git("rev-parse", "FETCH_HEAD")[1].strip()


def existing_installs():
    """The target path, plus every workflow that already uses the Action."""
    root = clone_root()
    found = [WORKFLOW_PATH] if (root / WORKFLOW_PATH).exists() else []
    wf = root / ".github" / "workflows"
    if wf.is_dir():
        for f in sorted(wf.iterdir()):
            text = f.read_text(encoding="utf-8", errors="replace").lower() if f.is_file() else ""
            if "guardspine-code-action" in text or "codeguard-action" in text:
                found.append(f".github/workflows/{f.name}")
    return sorted(set(found))


def secret_names(repo):
    return {s["name"] for s in gh_json("secret", "list", "--app", "actions", "-R", repo, "--json", "name")}


def render_workflow(provider, models, runner=None):
    check_models(provider, models)  # again, right before any value reaches the file
    check_runner(provider, runner)
    secret, key_input, _ = PROVIDERS[provider]
    lines = ["          github_token: ${{ secrets.GITHUB_TOKEN }}",
             "          risk_threshold: L3"]
    if provider != "none":
        lines.append("          ai_review: true   # opt-in: sends diff content to the provider below, nowhere else")
    else:
        lines.append("          ai_review: false  # rules only: no diff content leaves the runner for AI review")
    if key_input:
        lines.append(f"          {key_input}: ${{{{ secrets.{secret} }}}}")
    if provider == "ollama":
        lines += ["          ollama_host: http://ollama:11434   # job network only; no host port",
                  f"          ollama_model: \"{models[0]}\""]
    lines += [f"          model_{i}: \"{m}\"" for i, m in enumerate(models, 1)]   # quoted: off, null, 1e3 stay text
    lines.append(f"          attestation_key: ${{{{ secrets.{SIGNING_SECRET} }}}}")
    if provider == "ollama":
        runs_on = "\n".join([
            f"    runs-on: [self-hosted, linux, \"{runner}\"]   # only the runner the human approved carries this label",
            "    services:",
            "      ollama:",
            "        image: ollama/ollama",
            "        volumes:",
            "          - ollama-models:/root/.ollama",
            "        options: >-",
            "          --health-cmd \"ollama list\" --health-interval 5s",
            "          --health-timeout 5s --health-retries 30"])
        cmds = []
        for m in models:
            cmds += [f"          docker exec \"$OLLAMA_CID\" ollama pull {m}",
                     f"          docker exec \"$OLLAMA_CID\" ollama show {m} > /dev/null"]
        pull = "\n".join([
            "      - name: Pull the Ollama models (fails the job if a pull fails)",
            "        env:",
            "          OLLAMA_CID: ${{ job.services.ollama.id }}",
            "        run: |",
            "          set -e"] + cmds) + "\n"
    else:
        runs_on, pull = "    runs-on: ubuntu-latest", ""
    return f"""name: {WORKFLOW_NAME}
on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  analyze:
{runs_on}
    steps:
      - uses: {CHECKOUT} # v4.3.1
{pull}      - uses: {ACTION} # v2.8.0
        id: guard
        with:
{chr(10).join(lines)}
      - name: Show result (fails if the bundle is not signed)
        if: always()
        env:
          TIER: ${{{{ steps.guard.outputs.risk_tier }}}}
          DECISION: ${{{{ steps.guard.outputs.decision }}}}
          MODELS: ${{{{ steps.guard.outputs.models_used }}}}
          SIGNED: ${{{{ steps.guard.outputs.bundle_signed }}}}
        run: |
          echo "tier=$TIER decision=$DECISION models_used=$MODELS bundle_signed=$SIGNED"
          if [ "$SIGNED" != "true" ]; then
            echo "::error::Evidence bundle is not signed: no {SIGNING_SECRET} in this run (fork and Dependabot pull requests get no secrets)"
            exit 1
          fi
      - uses: {UPLOAD} # v4.6.2
        if: always()
        with:
          name: evidence-bundle
          path: .guardspine/bundles/
          include-hidden-files: true   # the folder name starts with a dot; it holds only bundles
          if-no-files-found: error
          retention-days: 30           # GitHub may cap this lower
"""


# ---------------------------------------------------------------- commands

def cmd_preflight(a):
    for tool in ("git",) + (() if os.environ.get("GS_FAKE_GH") else ("gh",)):
        need(shutil.which(tool), f"{tool} is not on PATH")
    need(sys.version_info >= (3, 9), "Python 3.9 or later is needed")
    safe(a.approved_repo, SAFE_REPO, "--approved-repo")
    need(a.approved_repo.lower() == a.repo.lower(),
         f"--repo {a.repo} is not the repository the admin approved in Step 0 ({a.approved_repo})")
    provider = a.provider
    secret, _, defaults = PROVIDERS[provider]
    models = [m.strip() for m in a.models.split(",") if m.strip()] if a.models else list(defaults)
    check_models(provider, models)
    check_runner(provider, a.runner_label)
    outside_clone(Path(__file__))
    gh("auth", "status")
    same_repo(a.repo)
    info = gh_json("repo", "view", a.repo, "--json", "visibility,defaultBranchRef,viewerPermission")
    need(info["visibility"] == "PRIVATE", f"{a.repo} is {info['visibility']}, this helper installs only on PRIVATE repositories")
    default = safe(info["defaultBranchRef"]["name"], SAFE_BRANCH, "default branch")
    branch = git("rev-parse", "--abbrev-ref", "HEAD")[1].strip()
    need(branch == default, f"the clone is on {branch}, not the default branch {default}")
    need(git("status", "--porcelain")[1].strip() == "", "the working tree has uncommitted changes")
    need(git("rev-parse", "HEAD")[1].strip() == synced_default(default),
         f"local {default} differs from origin's {default} (unpushed or missing commits); sync it first")
    found = existing_installs()
    need(not found, f"an installation may already exist: {', '.join(found)}; compare with the human first")
    rc_l = git("show-ref", "--verify", "--quiet", f"refs/heads/{BRANCH}", check=False)[0]
    rc_r = git("ls-remote", "--exit-code", "--heads", "origin", BRANCH, check=False)[0]
    need(rc_r in (0, 2), f"could not read origin's branches (git ls-remote exit {rc_r})")
    need(rc_l != 0 and rc_r == 2, f"branch {BRANCH} already exists locally or on origin")
    secrets = secret_names(a.repo)
    need(secret is None or secret in secrets, f"secret {secret} is missing: the human sets it (H2)")
    pub = state_dir(a.repo) / "signing.pub.pem"
    if SIGNING_SECRET in secrets:
        need(pub.exists(), f"{SIGNING_SECRET} already exists and its public key is not at {pub}; ask the human")
    else:
        need(not pub.exists(), f"{pub} exists but {SIGNING_SECRET} does not; the human decides (delete the file to make a new key)")
    outside_clone(HOME)
    save_state(a.repo, {"repo": a.repo, "provider": provider, "models": models, "runner": a.runner_label,
                        "default_branch": default})
    print(f"OK preflight: {a.repo} PRIVATE, origin matches, on {default} in sync, clean, no existing install, "
          f"provider {provider}, models {models or 'none'}, permission {info['viewerPermission']}, "
          f"state in {state_dir(a.repo)}")


def cmd_setup_verifier(a):
    outside_clone(VENV)
    HOME.mkdir(parents=True, exist_ok=True)
    if not venv_path().exists():
        run([sys.executable, "-m", "venv", str(VENV)])
    run([str(venv_python()), "-m", "pip", "install", "--quiet", VERIFY_PIP, PYYAML_PIN], cwd=HOME)  # cwd: nothing lands in the clone
    out = run([str(venv_python()), "-m", "pip", "show", "guardspine-verify"])[1]
    need(f"Version: {VERIFY_VERSION}" in out, f"guardspine-verify is not {VERIFY_VERSION}")
    print(f"OK setup-verifier: guardspine-verify {VERIFY_VERSION} in {VENV}")


def make_keypair(folder):
    code = ("import sys\n"
            "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
            "from cryptography.hazmat.primitives import serialization as s\n"
            "k = Ed25519PrivateKey.generate()\n"
            "open(sys.argv[1], 'wb').write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption()))\n"
            "open(sys.argv[2], 'wb').write(k.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo))\n")
    priv, pub = Path(folder) / "signing.pem", Path(folder) / "signing.pub.pem"
    run([str(venv_python()), "-c", code, str(priv), str(pub)])
    return priv, pub


def cmd_key(a):
    st = load_state(a.repo)
    same_repo(a.repo)
    pub = state_dir(a.repo) / "signing.pub.pem"
    if SIGNING_SECRET in secret_names(a.repo):
        need(pub.exists(), f"{SIGNING_SECRET} exists but {pub} does not; ask the human")
        print(f"OK key: {SIGNING_SECRET} already set by an earlier run; public key {pub}")
        return
    need(not pub.exists(), f"{pub} exists but {SIGNING_SECRET} does not; the human decides (delete the file to make a new key)")
    venv_python()
    with private_tmp("gs-key-") as tmp:
        priv, tmp_pub = make_keypair(tmp)
        rc, _, err = gh("secret", "set", SIGNING_SECRET, "--app", "actions", "-R", a.repo,
                        inp=priv.read_bytes(), check=False)
        if rc == 0:
            write_new(pub, tmp_pub.read_bytes())
    present = SIGNING_SECRET in secret_names(a.repo)
    if rc != 0:
        hint = " (HTTP 403: this account may not set secrets on this repository)" if "403" in err else ""
        need(False, f"gh secret set failed (exit {rc}): {clean(err)}{hint}; secret present now: {present}; "
                     "the private key was deleted and no public key was kept; "
                     + ("the upload may have reached GitHub, so the human deletes that secret before a retry"
                        if present else "run key again"))
    need(present, f"gh secret set exit 0 but {SIGNING_SECRET} is not listed; ask the human")
    st["public_key"] = str(pub)
    save_state(a.repo, st)
    print(f"OK key: {SIGNING_SECRET} set; temporary key folder removed; public key {pub}")


def yaml_check(path, st):
    code = "import json,sys,yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1], encoding='utf-8'))))"
    doc = json.loads(run([str(venv_python()), "-c", code, str(path)])[1])
    steps = doc["jobs"]["analyze"]["steps"]
    guard = [s for s in steps if s.get("id") == "guard"]
    need(len(guard) == 1 and guard[0].get("uses") == ACTION, "the Action step is missing or not pinned")
    w = guard[0]["with"]
    models = [str(w[k]) for k in ("model_1", "model_2", "model_3") if k in w]
    need(models == st["models"], f"models in the file {models} differ from preflight {st['models']}")
    need(w.get("ai_review") is (st["provider"] != "none"), "ai_review does not match the provider")
    need("guardspine_api_url" not in w and "guardspine_api_key" not in w, "GuardSpine backend inputs must stay unset")
    want = (["self-hosted", "linux", st["runner"]] if st["provider"] == "ollama" else "ubuntu-latest")
    need(doc["jobs"]["analyze"].get("runs-on") == want, f"runs-on is {doc['jobs']['analyze'].get('runs-on')}, expected {want}")
    host = str(w.get("ollama_host", ""))
    need(not re.search(r"localhost|127\.0\.0\.1", host), "ollama_host must not be localhost")
    text = Path(path).read_text(encoding="utf-8")
    exprs = [x.strip() for x in re.findall(r"\$\{\{(.*?)\}\}", text, re.S)]
    need(text.count("${{") == len(exprs), "an expression in the workflow is not closed")
    allowed = {"secrets.GITHUB_TOKEN", f"secrets.{SIGNING_SECRET}", "job.services.ollama.id",
               "steps.guard.outputs.risk_tier", "steps.guard.outputs.decision",
               "steps.guard.outputs.models_used", "steps.guard.outputs.bundle_signed"}
    if PROVIDERS[st["provider"]][0]:
        allowed.add(f"secrets.{PROVIDERS[st['provider']][0]}")
    need(set(exprs) <= allowed, f"unexpected expressions in the workflow: {sorted(set(exprs) - allowed)}")
    return sorted(set(re.findall(r"secrets\.([A-Za-z0-9_]+)", text)) - {"GITHUB_TOKEN"})


def cmd_workflow(a):
    st = load_state(a.repo)
    same_repo(a.repo)
    venv_python()
    need(SIGNING_SECRET in secret_names(a.repo), f"{SIGNING_SECRET} is not set: run key first")
    found = existing_installs()
    need(not found, f"an installation may already exist: {', '.join(found)}")
    need(git("rev-parse", "--abbrev-ref", "HEAD")[1].strip() == st["default_branch"], "not on the default branch")
    need(git("status", "--porcelain")[1].strip() == "", "the working tree has uncommitted changes")
    need(git("rev-parse", "HEAD")[1].strip() == synced_default(st["default_branch"]),
         f"local {st['default_branch']} differs from origin's; sync it first")
    text = render_workflow(st["provider"], st["models"], st.get("runner"))
    git("checkout", "-b", BRANCH)
    target = clone_root() / WORKFLOW_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "x", encoding="utf-8", newline="\n") as f:  # "x": never overwrite
        f.write(text)
    used = yaml_check(target, st)
    missing = sorted(set(used) - secret_names(a.repo))
    need(not missing, f"secrets used by the workflow but not set: {missing}")
    git("add", "--", WORKFLOW_PATH)
    staged = git("diff", "--cached", "--name-only")[1].split()
    need(staged == [WORKFLOW_PATH], f"staged files are {staged}, expected only {WORKFLOW_PATH}")
    git("commit", "-m", "Add GuardSpine Code for PR governance", "--", WORKFLOW_PATH)
    print(f"OK workflow: {WORKFLOW_PATH} written and committed on {BRANCH}; parses; pinned; secrets used {used}")


def pr_info(repo):
    prs = gh_json("pr", "list", "-R", repo, "--head", BRANCH, "--state", "open", "--json", "number,url,headRefOid")
    need(len(prs) == 1, f"expected one open pull request from {BRANCH}, found {len(prs)}")
    pr = prs[0]
    need(isinstance(pr.get("number"), int) and re.fullmatch(r"[0-9a-f]{40}", str(pr.get("headRefOid"))),
         "unexpected pull request data from gh")
    return pr


def cmd_open_pr(a):
    st = load_state(a.repo)
    same_repo(a.repo)
    need(git("rev-parse", "--abbrev-ref", "HEAD")[1].strip() == BRANCH, f"not on {BRANCH}: run workflow first")
    need(git("status", "--porcelain")[1].strip() == "", "the working tree has uncommitted changes")
    existing = gh_json("pr", "list", "-R", a.repo, "--head", BRANCH, "--state", "open", "--json", "number")
    need(not existing, f"a pull request from {BRANCH} is already open")
    base = synced_default(st["default_branch"])
    count = git("rev-list", "--count", f"{base}..HEAD")[1].strip()
    files = git("diff", "--name-only", base, "HEAD")[1].split()
    need(count == "1" and files == [WORKFLOW_PATH],
         f"the branch has {count} commits over origin's {st['default_branch']} changing {files}; expected one commit changing only {WORKFLOW_PATH}")
    git("push", "-u", "origin", BRANCH)
    body = ("Adds the GuardSpine Code Action pinned to commit a3716e2 (v2.8.0). "
            + ("AI review sends diff content only to the configured model provider. " if st["provider"] != "none"
               else "AI review is off (rules only). ")
            + "Nothing is sent to GuardSpine. Merging this is the human approval of the workflow.")
    gh("pr", "create", "-R", a.repo, "--head", BRANCH, "--base", st["default_branch"],
       "--title", "Add GuardSpine Code (pinned to v2.8.0)", "--body", body)
    pr = pr_info(a.repo)
    pr_files = [f["path"] for f in gh_json("pr", "view", str(pr["number"]), "-R", a.repo, "--json", "files")["files"]]
    need(pr_files == [WORKFLOW_PATH], f"pull request #{pr['number']} changes {pr_files}, expected only {WORKFLOW_PATH}; ask the human")
    print(f"OK open-pr: pull request #{pr['number']} {pr['url']} head {pr['headRefOid'][:7]}, changes only {WORKFLOW_PATH}")


def cmd_wait(a):
    load_state(a.repo)
    same_repo(a.repo)
    pr = pr_info(a.repo)  # re-read: the head may have moved since open-pr
    deadline = time.time() + a.find_minutes * 60
    while True:
        runs = gh_json("run", "list", "-R", a.repo, "--branch", BRANCH, "--event", "pull_request", "-L", "50",
                       "--json", "databaseId,workflowName,headSha")
        mine = [r for r in runs if r["workflowName"] == WORKFLOW_NAME and r["headSha"] == pr["headRefOid"]]
        need(len(mine) <= 1, f"{len(mine)} runs for head {pr['headRefOid'][:7]}; ask the human which one")
        if mine:
            break
        need(time.time() < deadline, f"no {WORKFLOW_NAME} run for head {pr['headRefOid'][:7]} after {a.find_minutes} min "
                                     "(Actions disabled, action not allowed (H3), or no runner?)")
        time.sleep(a.poll_seconds)
    run_id = int(mine[0]["databaseId"])
    deadline = time.time() + a.run_minutes * 60
    while True:
        r = gh_json("run", "view", str(run_id), "-R", a.repo, "--json", "status,conclusion,headSha")
        need(r["headSha"] == pr["headRefOid"], "run head does not match the pull request head")
        if r["status"] == "completed":
            break
        need(time.time() < deadline, f"run {run_id} not finished after {a.run_minutes} min")
        time.sleep(a.poll_seconds)
    comments = gh_json("pr", "view", str(pr["number"]), "-R", a.repo, "--json", "comments")["comments"]
    cards = [c for c in comments if CARD_MARKER in (c.get("body") or "")]
    need(cards, "no Decision Card comment on the pull request")
    print(f"OK wait: run {run_id} for head {pr['headRefOid'][:7]} completed, conclusion {r['conclusion']}; "
          f"Decision Card present ({len(cards)})")


def verify_json(bundle, pub):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", COLUMNS="200")
    cmd = [str(venv_python()), "-m", "guardspine_verify.cli", str(bundle), "--public-key", str(pub), "-f", "json"]
    rc, out, err = run(cmd, check=False, env=env)
    try:
        return rc, json.loads(out)
    except json.JSONDecodeError:
        raise Stop(f"guardspine-verify exit {rc} without a JSON result: {clean(err or out)}")


def verify_text(bundle, pub):
    env = dict(os.environ, PYTHONIOENCODING="utf-8", COLUMNS="200")
    return run([str(venv_python()), "-m", "guardspine_verify.cli", str(bundle), "--public-key", str(pub)],
               check=False, env=env)[1]


def cmd_verify(a):
    st = load_state(a.repo)
    same_repo(a.repo)
    venv_python()
    pub = state_dir(a.repo) / "signing.pub.pem"
    need(pub.exists(), f"public key {pub} not found")
    pr = pr_info(a.repo)
    runs = gh_json("run", "list", "-R", a.repo, "--branch", BRANCH, "--event", "pull_request", "-L", "50",
                   "--json", "databaseId,workflowName,headSha,status")
    mine = [r for r in runs if r["workflowName"] == WORKFLOW_NAME and r["headSha"] == pr["headRefOid"]
            and r["status"] == "completed"]
    need(len(mine) == 1, f"expected one completed run for head {pr['headRefOid'][:7]}, found {len(mine)}: run wait")
    with private_tmp("gs-bundle-") as tmp:
        gh("run", "download", str(int(mine[0]["databaseId"])), "-R", a.repo, "-n", "evidence-bundle", "-D", str(tmp))
        files = sorted(tmp.glob(f"bundle-pr{pr['number']}-*.json"))
        need(len(files) == 1, f"expected exactly one bundle-pr{pr['number']}-*.json, found {[f.name for f in files]}")
        bundle_path = files[0]
        raw = bundle_path.read_bytes()
        b = json.loads(raw.decode("utf-8"))
        ctx = b.get("context") or {}
        need(str(ctx.get("repository", "")).lower() == a.repo.lower(), f"bundle is for {ctx.get('repository')}")
        need(ctx.get("pr_number") == pr["number"], f"bundle is for PR {ctx.get('pr_number')}")
        need(ctx.get("head_branch") == BRANCH, f"bundle is for branch {ctx.get('head_branch')}")
        need(bundle_path.name == f"bundle-pr{pr['number']}-{str(ctx.get('commit_sha', ''))[:7]}.json",
             "bundle file name does not match its signed commit")
        # On pull_request events the Action records GITHUB_SHA, GitHub's test merge commit
        # (entrypoint.py 578, 880, 924). Accept the head itself or a commit whose parents include it.
        sha = str(ctx.get("commit_sha", ""))
        need(re.fullmatch(r"[0-9a-f]{40}", sha), f"bundle commit {sha!r} is not a commit id")
        parents = [x["sha"] for x in gh_json("api", f"repos/{a.repo}/commits/{sha}")["parents"]]
        need(sha == pr["headRefOid"] or pr["headRefOid"] in parents,
             f"bundle commit {sha[:7]} is not the pull request head {pr['headRefOid'][:7]} or a merge of it")
        need(b.get("signatures"), "bundle is not signed")
        rc, res = verify_json(bundle_path, pub)
        text = verify_text(bundle_path, pub)
        need(rc == 0 and res.get("verified") and res.get("cryptographically_verified")
             and "BUNDLE VERIFIED (CRYPTOGRAPHICALLY)" in text, f"intact bundle did not verify: {res.get('errors')}")
        edited = tmp / "control-tier-edited.json"
        e = json.loads(raw.decode("utf-8"))
        e["summary"]["risk_tier"] = "L4" if e["summary"].get("risk_tier") == "L0" else "L0"
        edited.write_text(json.dumps(e, ensure_ascii=False), encoding="utf-8")
        wrong_dir = tmp / "wrong-key"
        wrong_dir.mkdir()
        _, wrong_pub = make_keypair(wrong_dir)
        (wrong_dir / "signing.pem").unlink()
        for name, path, key in (("tier-edited copy", edited, pub), ("wrong public key", bundle_path, wrong_pub)):
            rc, r = verify_json(path, key)
            need(rc == 1 and not r.get("verified")
                 and any("CRYPTOGRAPHIC VERIFICATION FAIL" in x for x in r.get("errors", [])),
                 f"control '{name}' did not fail as it must (exit {rc})")
        snap = b.get("analysis_snapshot") or {}
        mmr = snap.get("multi_model_review") or {}
        used = int(snap.get("models_used") or 0)
        configured = len(st["models"])
        # The Action picks the model count from the preliminary tier, before AI review can
        # raise the final tier (analyzer.py 795-809; entrypoint passes no tier_override).
        prelim = str(snap.get("preliminary_tier") or (b.get("summary") or {}).get("risk_tier"))
        expected = min(max(TIER_MODELS.get(prelim, 0), int(mmr.get("models_requested") or 0)), configured)
        keep = state_dir(a.repo) / "evidence" / bundle_path.name
        kept = write_new(keep, raw)
    summary = (f"tier {b['summary'].get('risk_tier')} (models chosen at {prelim}), "
               f"decision {snap.get('decision') or b['summary'].get('decision')}, "
               f"models {used} of {expected} expected ({configured} configured); copy {kept} at {keep}")
    if used < expected:
        need(a.accept_reduced, f"REDUCED COVERAGE: {summary}; errors {mmr.get('model_errors')}; "
                               "fix the key or model ids, or the human accepts with --accept-reduced")
        print(f"OK verify: REDUCED COVERAGE accepted by the human; intact bundle verified cryptographically; "
              f"tier-edited copy and wrong key both rejected; {summary}")
    else:
        print(f"OK verify: intact bundle verified cryptographically; tier-edited copy and wrong key both "
              f"rejected; {summary}")


CLEANUP_BY_HAND = ("Do the rest by hand, in this order: in the repository's Actions tab disable the GuardSpine Code "
                   "workflow; cancel every queued or running run of it and wait until none is left; delete the secret "
                   f"{SIGNING_SECRET}; delete the evidence-bundle artifact of every run of that workflow; check that the "
                   "secret and those artifacts are gone; then delete the folder {} on this machine")


def workflow_runs(repo):
    """Every run of this workflow file, all pages: (id, status)."""
    pages = gh_json("api", "--paginate", "--slurp", f"repos/{repo}/actions/workflows/{WORKFLOW_FILE}/runs?per_page=100")
    return [(int(r["id"]), r["status"]) for page in pages for r in page["workflow_runs"]]


def workflow_artifacts(repo):
    """evidence-bundle artifacts of this workflow's runs only, all pages."""
    ids = []
    for run_id, _ in workflow_runs(repo):
        pages = gh_json("api", "--paginate", "--slurp", f"repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100")
        ids += [int(x["id"]) for page in pages for x in page["artifacts"] if x["name"] == "evidence-bundle"]
    return ids


def cmd_cleanup(a):
    """Remove the install: only when the human says so."""
    need(a.confirm_delete == a.repo, "--confirm-delete must repeat --repo exactly")
    same_repo(a.repo)
    open_prs = gh_json("pr", "list", "-R", a.repo, "--head", BRANCH, "--state", "open", "--json", "number")
    need(not open_prs, f"pull request from {BRANCH} is still open; the human closes it first")
    try:
        cleaned = clean_up(a)
    except Exception as e:  # a Stop or anything unexpected: the human gets the manual steps either way
        why = str(e) if isinstance(e, Stop) else f"unexpected {type(e).__name__}: {clean(str(e))}"
        raise Stop(f"{why}. Nothing after that step was done. {CLEANUP_BY_HAND.format(state_dir(a.repo))}")
    print(f"OK cleanup: workflow disabled (confirmed); {cleaned[0]} runs cancelled and none unfinished; "
          f"{SIGNING_SECRET} deleted; {cleaned[1]} evidence-bundle artifacts of this workflow deleted, none remain; "
          f"{state_dir(a.repo)} deleted. Still for the human: remove {WORKFLOW_PATH} from the default branch if it "
          "was merged; Decision Card comments stay on the pull requests.")


def clean_up(a):
    repo = a.repo
    rc, _, err = gh("workflow", "disable", WORKFLOW_FILE, "-R", repo, check=False)
    need(rc == 0, f"gh workflow disable failed (exit {rc}): {clean(err)}")
    state = gh_json("api", f"repos/{repo}/actions/workflows/{WORKFLOW_FILE}").get("state")
    need(state == "disabled_manually", f"the workflow state is {state!r}, not disabled_manually")
    deadline = time.time() + a.wait_minutes * 60
    cancelled = set()
    while True:
        active = [i for i, status in workflow_runs(repo) if status != "completed"]
        if not active:
            break
        for i in set(active) - cancelled:
            if gh("run", "cancel", str(i), "-R", repo, check=False)[0] == 0:
                cancelled.add(i)   # a failed cancel is retried on the next poll
        need(time.time() < deadline, f"runs still unfinished after {a.wait_minutes} min: {active}")
        time.sleep(a.poll_seconds)
    if SIGNING_SECRET in secret_names(repo):
        gh("secret", "delete", SIGNING_SECRET, "--app", "actions", "-R", repo)
    need(SIGNING_SECRET not in secret_names(repo), f"{SIGNING_SECRET} is still listed")
    ids = workflow_artifacts(repo)
    for i in ids:
        gh("api", "-X", "DELETE", f"repos/{repo}/actions/artifacts/{i}")
    need(not workflow_artifacts(repo), "evidence-bundle artifacts of this workflow remain after deletion")
    need(all(status == "completed" for _, status in workflow_runs(repo)), "a run of the workflow started during cleanup")
    shutil.rmtree(state_dir(repo), ignore_errors=True)
    need(not state_dir(repo).exists(), f"could not delete {state_dir(repo)}")
    return len(cancelled), len(ids)


COMMANDS = ("preflight", "setup-verifier", "key", "workflow", "open-pr", "wait", "verify", "cleanup")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in COMMANDS:
        s = sub.add_parser(name)
        s.add_argument("--repo", required=True, help="OWNER/NAME, exactly as the human named it")
        if name == "preflight":
            s.add_argument("--provider", required=True, choices=sorted(PROVIDERS))
            s.add_argument("--models", default="", help="comma-separated, overrides the provider defaults")
            s.add_argument("--runner-label", default=None,
                           help="ollama only: the custom label only the approved self-hosted runner has (H4)")
            s.add_argument("--approved-repo", required=True,
                           help="the repository exactly as the admin approved it in Step 0 (the human gives it)")
        if name in ("wait", "cleanup"):
            s.add_argument("--poll-seconds", type=float, default=15)
        if name == "wait":
            s.add_argument("--find-minutes", type=float, default=15)
            s.add_argument("--run-minutes", type=float, default=45)
        if name == "cleanup":
            s.add_argument("--confirm-delete", required=True, help="repeat OWNER/NAME to confirm deletion")
            s.add_argument("--wait-minutes", type=float, default=30)
        if name == "verify":
            s.add_argument("--accept-reduced", action="store_true",
                           help="the human accepts fewer models than configured")
    a = p.parse_args(argv)
    try:
        fake_gh_guard()
        safe(a.repo, SAFE_REPO, "--repo")
        globals()["cmd_" + a.cmd.replace("-", "_")](a)
    except Stop as e:
        print(f"STOP {a.cmd}: {e}. Hand this to the human.")
        return 1
    except Exception as e:  # every error path ends in a STOP line, never a bare traceback
        print(f"STOP {a.cmd}: unexpected {type(e).__name__}: {clean(str(e))}. Hand this to the human.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
