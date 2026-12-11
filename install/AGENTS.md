# AGENTS.md: install the GuardSpine Code Action in one repository

For an AI coding agent (Claude Code, Codex, Gemini CLI, Cursor, Aider) working in a clone of
the target repository. Status: the helper was tested offline against a stand-in for `gh`;
this sequence has not yet been run end to end against GitHub.

What you install: one workflow file, `.github/workflows/codeguard.yml`, that runs the
GuardSpine Code Action pinned to commit a3716e2901765c095aad1df9c94014dcdbe3358a (release
v2.8.0) when a pull request is opened, reopened or updated. It posts a Decision Card comment
and stores a signed evidence bundle as a workflow artifact. Diff content goes only to the
model provider the human picks, with the human's own key, or nowhere if AI review is off.
Nothing is sent to GuardSpine.

## How to run this file

- The pack is the `install/` folder of https://github.com/DNYoussef/guardspine-code-action:
  this file, `INSTALL-GUIDE.md` and the helper `guardspine_install.py`. Below, `<PACK>` is
  the path of that folder on this machine; type the real path.
- Keep the pack OUTSIDE the clone of the target repository. The helper refuses to run from
  inside it. For example, clone the Action repository next to the target clone, not in it.
- Every step is ONE command to the helper. The command is the same in bash and in
  PowerShell. Use `python3` in bash and `python` in PowerShell. Run every step from the
  root of the target clone.
- Do not carry anything between steps in shell variables. Each step re-reads the repository
  and GitHub, and the helper keeps the little it must remember in
  `~/.guardspine/<OWNER>__<NAME>/` (outside the clone). Its `state.json` there is the one
  file the helper rewrites; nothing else in that folder is ever overwritten.
- A step passed when its last line starts with `OK <step>:` and the exit code is 0. A step
  failed when it prints `STOP <step>: ...` and exits 1. On any STOP, or any other error,
  stop and show the human the command and its full output. Do not retry with other
  arguments, and do not work around the helper by running its commands by hand.

## Rules (always)

1. Never print, echo, log, paste, commit or upload a private key or an API key. Never open
   or `cat` a `.pem` file other than a `.pub.pem`. The helper creates the signing key in a
   temporary folder outside the clone, pipes it to `gh secret set` on standard input, and
   deletes the folder before it returns. If the folder cannot be deleted, the helper prints
   `WARNING: private key material may remain in <folder>` and stops; give that to the human.
2. Never create, request or type a model API key, and never ask the human to paste one into
   the chat. The human creates the key and sets it as a GitHub secret (H2). You never see
   its value; the helper checks only that the secret's name exists.
3. Never merge the pull request, change repository settings, set or delete any secret by
   hand, or overwrite anything. If something the helper would write already exists, it
   stops; hand that to the human.
4. Never set `guardspine_api_url` or `guardspine_api_key`.
5. The only change to the repository is `.github/workflows/codeguard.yml`, on the branch
   `guardspine-code-install`.
6. Run `cleanup` only when the human tells you to, and only with `--confirm-delete`.

## Step 0. HUMAN ONLY: stop here and hand this block to the human

The agent does none of H0 to H5. Show this block and wait until the human answers every
item. If the human cannot confirm H0, stop for good: nothing below may run.

- H0. You have admin rights on the target repository and you approve installing the
  GuardSpine Code Action in it. Tell the agent the repository as OWNER/NAME. The helper
  installs only in a PRIVATE repository; on any other it stops.
- H1. Choose the model provider. This decides where diff content goes:
  `openrouter` (one key, several vendors' models, runs on GitHub-hosted runners),
  `ollama` (models on your own self-hosted runner; diff content stays there),
  `anthropic`, `openai`, or `none` (no AI review; no diff content leaves the runner for
  review).
- H2. For openrouter, anthropic or openai: create the model key yourself with the provider,
  then add it as a repository secret yourself, in your own terminal:
  `gh secret set OPENROUTER_API_KEY` (or `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`) and paste
  the key at gh's prompt. Never put a key in a file, a commit or this chat. Ollama and
  none need no key.
- H3. If your organization allows only selected GitHub Actions, an admin allows
  `DNYoussef/guardspine-code-action`, `actions/checkout` and `actions/upload-artifact`.
- H4. Choose the runner. openrouter, anthropic, openai and none run on GitHub-hosted
  runners (`ubuntu-latest`). For ollama: a self-hosted Linux runner with Docker, registered
  to this repository, that you approve for this job. Give that runner a custom label that
  no other runner available to this repository has (for example `guardspine-ollama-1`),
  and tell the agent the label. The workflow runs only on a runner carrying it. See
  "Ollama" below.
- H5. Decide who may read the evidence bundles. They are stored as workflow artifacts of
  this repository (30 days requested, capped by your settings), so anyone who can read
  the repository can download them. Set repository access accordingly.
- Before step 1, confirm `<PACK>/guardspine_install.py` is the reviewed file:
  `python3 -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" <PACK>/guardspine_install.py`
  must print exactly
  `d291a2965236b0d845fe08fcac9a2451bf635ac15e2b3ff85f0c8d14946e2402`.
  If it prints anything else, stop.

Items for the human at the end (the agent never does these): merge or close the pull
request; accept reduced model coverage (step 7); rotate or delete the signing key;
remove the installation (see "Stopping").

## Step 1. Preflight

```
python3 <PACK>/guardspine_install.py preflight --repo OWNER/NAME --approved-repo OWNER/NAME --provider PROVIDER
```
`--repo` is the clone's repository; pass the OWNER/NAME the human gave in H0 to
`--approved-repo` as well (the helper requires both and stops if they differ);
`PROVIDER` is the H1 answer. Optional `--models a,b,c` replaces the default models (at most
three; see "Models"). For `ollama` only, add `--runner-label LABEL` with the H4 label; it is
refused for any other provider and refused if it is a default label (`self-hosted`,
`linux`, `x64`, `arm64`, `windows`, `macos`).

CHECK: `OK preflight:`. It stops if any of these is false: the two names match; this clone
is that repository, and origin has exactly one URL, used for both fetch and push (no second
push URL), pointing at it on github.com; it is PRIVATE; the clone is on the default branch
with no uncommitted changes and the same commit as origin's default branch; no
`.github/workflows/codeguard.yml` exists and no workflow already uses the Action; branch
`guardspine-code-install` exists neither locally nor on origin; the model key secret from
H2 exists (names only, values are never read); each model name uses only letters, digits
and `. _ : / -` (so no `${{`, spaces, quotes or control characters can reach the workflow)
and routes to the chosen provider; the signing secret and its public key in
`~/.guardspine/<OWNER>__<NAME>/` either both exist or neither does.

## Step 2. Install the offline verifier

```
python3 <PACK>/guardspine_install.py setup-verifier --repo OWNER/NAME
```
CHECK: `OK setup-verifier: guardspine-verify 2.0.0`. It installs guardspine-verify at
commit 18c2ea2d38ce0d92270aba6b29f548b4579687d5 and pyyaml 6.0.3 into a virtual
environment at `~/.guardspine/venv-verify-18c2ea2` (never into the system Python).

## Step 3. Create the signing key

```
python3 <PACK>/guardspine_install.py key --repo OWNER/NAME
```
CHECK: `OK key:`. The helper makes a new Ed25519 key pair in a temporary folder outside the
clone, sets the private key as the secret `GUARDSPINE_ATTESTATION_KEY` through standard
input, keeps only the public key at `~/.guardspine/<OWNER>__<NAME>/signing.pub.pem`, and
deletes the temporary folder. If the secret already exists it changes nothing. If a public
key is there but the secret is not, it stops: the human decides. If `gh secret set` fails,
the private key is deleted, no public key is kept, and the STOP line carries gh's own error
(lines that look like key material are removed) and whether the secret now exists. An
HTTP 403 means the account may not set secrets on this repository. If the secret exists
after a failure, the human deletes it before anyone runs `key` again.

## Step 4. Write the workflow

```
python3 <PACK>/guardspine_install.py workflow --repo OWNER/NAME
```
CHECK: `OK workflow:`. The helper re-checks that no installation exists, creates branch
`guardspine-code-install`, writes the file (refusing to overwrite), parses it, checks the
Action pin, the models, `ai_review` and that every secret it names exists, and commits
only that file. Then show the human the file: `git show --stat HEAD` and
`git show HEAD -- .github/workflows/codeguard.yml`.

## Step 5. Open the pull request

```
python3 <PACK>/guardspine_install.py open-pr --repo OWNER/NAME
```
CHECK: `OK open-pr: pull request #N URL head SHA, changes only
.github/workflows/codeguard.yml`. Before pushing, the helper checks that the branch is one
commit over origin's default branch and changes only that file; after opening, it asks
GitHub for the pull request's files and stops if there is any other. Give the human the
URL.

## Step 6. Wait for the run on that pull request

```
python3 <PACK>/guardspine_install.py wait --repo OWNER/NAME
```
CHECK: `OK wait:`. The helper finds the one run of workflow "GuardSpine Code" whose head
commit is the pull request's current head, waits for it to finish (15 minutes to appear,
45 to finish, then STOP), and checks for the Decision Card comment (marker
`<!-- guardspine-codeguard -->`). The run's "Show result" step fails if the bundle is not
signed. A failed run conclusion is reported, not hidden: if the Action decided `block`, the
run fails by design (exit 1); show the human.

## Step 7. Verify the evidence bundle

```
python3 <PACK>/guardspine_install.py verify --repo OWNER/NAME
```
CHECK: `OK verify: intact bundle verified cryptographically; tier-edited copy and wrong
key both rejected; ...`. The helper downloads the artifact of that one run into a
temporary folder outside the clone, requires exactly one file named
`bundle-pr<N>-<first 7 of the signed commit>.json`, checks the bundle's signed context
(repository, pull request number, branch, commit). The signed commit must be the pull
request head itself, or a commit whose parents include the head: on a pull request run it
is GitHub's test merge commit, so the helper asks GitHub for its parents. Then it runs
guardspine-verify with the public key from step 3 and requires exit 0 AND the text
`BUNDLE VERIFIED (CRYPTOGRAPHICALLY)`. Two controls must fail with
`CRYPTOGRAPHIC VERIFICATION FAILED`: a copy with only `summary.risk_tier` changed, and the
intact bundle checked against a freshly made wrong public key. A copy of the bundle is kept
in `~/.guardspine/<OWNER>__<NAME>/evidence/`; an identical copy already there is reused,
and a different file with that name stops the step.

Models: the Action chooses how many models to ask from its preliminary tier, before AI
review can raise the final tier (v2.8.0 `src/analyzer.py` lines 795 to 809). The helper
reads that tier from the bundle (`analysis_snapshot.preliminary_tier`) and compares the
models that answered with the number for it (L1 one, L2 two, L3 and L4 three), capped at
the number configured. If fewer answered, it prints `STOP verify: REDUCED COVERAGE ...`
with the model errors. Hand that to the human. Only the human may accept it, by having you
rerun with `--accept-reduced`; the line then reads `OK verify: REDUCED COVERAGE accepted
by the human; ...`. The install pull request changes only a workflow file, so it is
expected at tier L2 (two models); a three-model setup is fully exercised only on an L3 or
L4 change. With provider `none` the expected count is 0 and the step passes on the
signature checks alone.

## Step 8. Hand back

Tell the human: the pull request URL, the `OK` lines of steps 6 and 7, and that merging is
their decision. Stop.

## Models

Defaults per provider (the helper writes them as `model_1` to `model_3`):

| Provider | Default models | Model key secret |
|---|---|---|
| openrouter | anthropic/claude-sonnet-4.5, openai/gpt-5.2, google/gemini-3.8-flash | OPENROUTER_API_KEY |
| anthropic | claude-haiku-4-5-20251001 | ANTHROPIC_API_KEY |
| openai | gpt-4.1-mini | OPENAI_API_KEY |
| ollama | llama3.3 (the only Ollama name this pack names) | none |
| none | none, `ai_review: false` | none |

The Action routes a model by its name (v2.8.0 `src/analyzer.py` lines 578 to 612) and drops
one it cannot route, without an error. So preflight applies the same rule and stops on a
mismatch: OpenRouter names must be `vendor/model`; an OpenAI model must contain `gpt` or
`o1`, or carry the prefix `openai/` (write `openai/o3`: with provider `openai` the Action
strips the prefix and calls OpenAI directly with `o3`, and with `openrouter` it sends
`openai/o3` to OpenRouter); an Anthropic model must contain `claude` or carry the prefix
`anthropic/`; an Ollama name must be a plain lowercase library name with no `/` and must
not contain `gpt`, `o1` or `claude`. Every name uses only letters, digits and `. _ : / -`.

## Ollama (NOT TESTED against GitHub)

For `--provider ollama` the helper writes a job that runs on `[self-hosted, linux, "LABEL"]`
(LABEL from H4, quoted so a label such as `123` stays text, so no other self-hosted runner
can take the job) with an `ollama/ollama` service container and no published host port:
the Action reaches it only as `http://ollama:11434` on the job's own Docker network. The
service must pass its health check (`ollama list`) before any step runs, and a step before
the Action pulls every configured model (`ollama pull`, then `ollama show`) and fails the
job if any fails. Not air-gapped: the runner downloads the `ollama/ollama` image from
Docker Hub and the model from registry.ollama.ai (llama3.3 is tens of gigabytes; the runner
needs the disk and memory for it). Diff content stays on the runner. The Action asks Ollama
for a review without a structured-output setting (`src/analyzer.py` lines 1818-1822) and
rejects a reply that is not valid JSON, so a local model may fail more often; `verify` then
reports REDUCED COVERAGE. None of this has run against GitHub.

## Pull requests that get no signature

GitHub does not give secrets to workflows triggered from forks or by Dependabot. On those
pull requests the bundle is not signed and the "Show result" step fails the run on
purpose. That is the designed outcome, not an install fault.

## Stopping (human decision)

When the human decides to remove the installation, and only on the human's instruction,
after the human has closed the install pull request:

```
python3 <PACK>/guardspine_install.py cleanup --repo OWNER/NAME --confirm-delete OWNER/NAME
```
CHECK: `OK cleanup:`. The helper disables the workflow and confirms GitHub shows it as
disabled; lists every run of `codeguard.yml` (all pages), cancels each unfinished one and
waits until none is unfinished (30 minutes, then STOP); deletes `GUARDSPINE_ATTESTATION_KEY`
and confirms it is gone; deletes the `evidence-bundle` artifact of each run of this
workflow (artifacts of other workflows are left alone) and confirms none remain; checks
again that no run is unfinished; then deletes `~/.guardspine/<OWNER>__<NAME>/` on this
machine. If any step cannot be confirmed, or an unexpected error happens, it stops there,
does nothing after it, and prints the remaining steps for the human to do by hand, ending
with deleting that folder on this machine. The human still removes the workflow file from
the default branch if it was merged, and deletes that folder on any other machine that ran
this file. Decision Card comments stay on the pull requests.
