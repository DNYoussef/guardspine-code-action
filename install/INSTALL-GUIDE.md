# GuardSpine Code Action: install in one repository (about 20 minutes)

For an engineer with admin rights on the repository, or their own AI coding agent (the
agent follows AGENTS.md in this folder). Sources in brackets: [R: section] = the Action's
README at v2.8.0; [A: n] = action.yml line n; [F] = flagged, not from the README or
action.yml (see the end). Status: the helper was tested offline against a stand-in for
`gh`; this sequence has not yet been run end to end against GitHub.

## a. Before anything changes

1. A person with admin rights on the repository approves the install, chooses the model
   provider, creates the model key and sets it as a repository secret themselves, and
   chooses the runner (GitHub-hosted for OpenRouter, Anthropic, OpenAI or none; a
   self-hosted runner they approve, with its own label, for Ollama). AGENTS.md Step 0
   lists these. Install only in the repository that person names.
2. The repository is PRIVATE (the helper stops on any other). Anyone who can read it can
   download the evidence bundles, so that person decides who has read access.
3. You have: `git`, `gh` (GitHub CLI) logged in with the right to set repository secrets,
   and Python 3.9 or later (`python3` on Linux and macOS, `python` on Windows). No
   `openssl` is needed.
4. The pack folder (`install/` of this repository: this guide, AGENTS.md,
   `guardspine_install.py`) is outside the clone. Check the helper's SHA-256 first; the
   value is in AGENTS.md Step 0.

## b. Install with the helper (same commands in bash and PowerShell)

Run from the root of a clean clone, on the default branch, in sync with origin. Each command prints
`OK <step>: ...` or `STOP <step>: ...` and exits 0 or 1. Each step re-reads GitHub and the
repository, so nothing is kept in shell variables. AGENTS.md explains every check.

```
python3 <PACK>/guardspine_install.py preflight --repo OWNER/NAME --approved-repo OWNER/NAME --provider openrouter
python3 <PACK>/guardspine_install.py setup-verifier --repo OWNER/NAME
python3 <PACK>/guardspine_install.py key --repo OWNER/NAME
python3 <PACK>/guardspine_install.py workflow --repo OWNER/NAME
python3 <PACK>/guardspine_install.py open-pr --repo OWNER/NAME
python3 <PACK>/guardspine_install.py wait --repo OWNER/NAME
python3 <PACK>/guardspine_install.py verify --repo OWNER/NAME
```

What the helper will not do: overwrite anything, or push anything but the one workflow
file. `preflight` and `workflow` stop if `.github/workflows/codeguard.yml` exists, if any
workflow already uses the Action, or if the branch `guardspine-code-install` exists.
`preflight` and `key` stop if `GUARDSPINE_ATTESTATION_KEY` exists without its public key on
this machine, or the public key exists without the secret. `open-pr` stops unless the
branch is one commit over origin's default branch changing only the workflow file, and
checks the pull request's file list on GitHub after opening it. `verify` reuses an
identical evidence copy and stops on a different one. Those cases go to a person. The one
file the helper rewrites is its own `~/.guardspine/OWNER__NAME/state.json`.

The signing key [A: 38-41]: `key` makes an Ed25519 key pair in a temporary folder outside
the clone, pipes the private key to `gh secret set GUARDSPINE_ATTESTATION_KEY` on standard
input, keeps the public key at `~/.guardspine/OWNER__NAME/signing.pub.pem`, and deletes the
folder. The private key exists only on that machine's disk for those seconds, then in the
GitHub secret, and in each run's Action process while it signs [F1]. If the folder cannot be
deleted, the helper prints a WARNING with its path and stops. If `gh secret set` fails, the
STOP line carries gh's error with key-shaped lines removed. GuardSpine never sees the key.
Rotating it is a person's decision: delete the secret and the public key file, then run
`key` again.

## c. The workflow it writes

Pinned to the v2.8.0 commit, not the moving `@v2` tag. This is the OpenRouter version,
byte for byte what `workflow` writes for `--provider openrouter`:

```yaml
name: GuardSpine Code
on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4.3.1
      - uses: DNYoussef/guardspine-code-action@a3716e2901765c095aad1df9c94014dcdbe3358a # v2.8.0
        id: guard
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          risk_threshold: L3
          ai_review: true   # opt-in: sends diff content to the provider below, nowhere else
          openrouter_api_key: ${{ secrets.OPENROUTER_API_KEY }}
          model_1: "anthropic/claude-sonnet-4.5"
          model_2: "openai/gpt-5.2"
          model_3: "google/gemini-3.8-flash"
          attestation_key: ${{ secrets.GUARDSPINE_ATTESTATION_KEY }}
      - name: Show result (fails if the bundle is not signed)
        if: always()
        env:
          TIER: ${{ steps.guard.outputs.risk_tier }}
          DECISION: ${{ steps.guard.outputs.decision }}
          MODELS: ${{ steps.guard.outputs.models_used }}
          SIGNED: ${{ steps.guard.outputs.bundle_signed }}
        run: |
          echo "tier=$TIER decision=$DECISION models_used=$MODELS bundle_signed=$SIGNED"
          if [ "$SIGNED" != "true" ]; then
            echo "::error::Evidence bundle is not signed: no GUARDSPINE_ATTESTATION_KEY in this run (fork and Dependabot pull requests get no secrets)"
            exit 1
          fi
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        if: always()
        with:
          name: evidence-bundle
          path: .guardspine/bundles/
          include-hidden-files: true   # the folder name starts with a dot; it holds only bundles
          if-no-files-found: error
          retention-days: 30           # GitHub may cap this lower
```

`guardspine_api_url` and `guardspine_api_key` are not set, so nothing is synced to
GuardSpine [A: 163-168]. The upload step needs `include-hidden-files: true` because
upload-artifact v4.4 and later skip anything under a folder whose name starts with a dot
[F4].

Other providers (`--provider`; the helper writes these lines instead of the OpenRouter four):

| Provider | Lines in the Action step | Secret the human sets |
|---|---|---|
| anthropic [R: Option 3] | `anthropic_api_key`, `model_1: claude-haiku-4-5-20251001` | ANTHROPIC_API_KEY |
| openai [R: Option 4] | `openai_api_key`, `model_1: gpt-4.1-mini` | OPENAI_API_KEY |
| ollama [R: Option 2] | `ollama_host: http://ollama:11434`, `ollama_model: llama3.3`, `model_1: llama3.3` | none |
| none | `ai_review: false` and no model lines | none |

Model names must route to the provider you chose; the helper stops if one would not [F3].
`model_1` reviews L1 and up, `model_2` L2 and up, `model_3` L3 and up [A: 81-89].

Ollama, NOT TESTED [F2]. GitHub's hosted runners have no local model, so this needs a
self-hosted Linux runner with Docker that you approve for this job. Give that runner a custom label no other runner available to the repository has,
and pass it to `preflight` as `--runner-label LABEL`. The helper writes
`runs-on: [self-hosted, linux, "LABEL"]` (quoted, so a label such as `123` stays text), so only a runner carrying that label can take the
job [F11], an `ollama/ollama` service
container with NO published host port and a health check (`ollama list`), and a step before
the Action that pulls every configured model with `docker exec` (`ollama pull`, then
`ollama show`) and fails the job if any of them fails. The
Action, itself a Docker container, reaches Ollama only as `http://ollama:11434` on the job's
network. Not air-gapped: the runner downloads the Ollama image from Docker Hub and the model
from registry.ollama.ai (llama3.3 is tens of gigabytes), and still talks to GitHub and
ghcr.io. Diff content stays on the runner.

## d. What you see on the pull request

A Decision Card comment with the verdict (merge, merge-with-conditions or block), the risk
tier and findings [R: Install (1 minute), step 3] [R: Decision Card (PR Comment)]. The run
log's "Show result" line prints the tier, decision, `models_used` and `bundle_signed`
[A: 170-197]. The bundle is the run's `evidence-bundle` artifact.

- The workflow runs when a pull request is opened, reopened or updated; not on pushes to
  other branches. Pull requests from forks and from Dependabot get no secrets, so their
  bundles are unsigned and "Show result" fails the run on purpose [F9].
- Coverage: at tier L1 the Action asks one model, L2 two, L3 and L4 three, capped at the
  number configured; L0 asks none [R: Risk Tiers] [F3]. It picks the count from its
  preliminary tier, before AI review can raise the final one, and the bundle records that
  tier. `verify` stops with REDUCED COVERAGE if fewer answered, and the card says "Model
  review coverage incomplete" [F5].
- `block` fails the check; `merge-with-conditions` does not unless `fail_on_high_risk: true`
  [R: Decision Engine] [A: 50-53].

## e. Verify a bundle

`verify` does this for the install pull request: it picks the one run for the pull
request's current head commit, downloads its artifact to a temporary folder outside the
clone, requires exactly one `bundle-pr<N>-<sha7>.json`, checks the signed context
(repository, pull request, branch, commit; the signed commit must be the pull request
head itself or a merge commit whose parents include it, which on `pull_request` runs is
GitHub's test merge commit [F10]), and requires exit 0 and
"BUNDLE VERIFIED (CRYPTOGRAPHICALLY)". It then proves the check can fail: a copy with only
`summary.risk_tier` edited, and the intact bundle against a wrong public key, must both
fail with "CRYPTOGRAPHIC VERIFICATION FAILED".

To check one later bundle by hand, name one file, never a pattern, and look for the
wording, not only the exit code:
```
~/.guardspine/venv-verify-18c2ea2/bin/guardspine-verify BUNDLE.json --public-key ~/.guardspine/OWNER__NAME/signing.pub.pem
```
On Windows the program is `~\.guardspine\venv-verify-18c2ea2\Scripts\guardspine-verify.exe`.
Without `--public-key` the verifier checks format and hash chain only, and a copy with
`summary.risk_tier` edited still passes as "FORMAT ONLY" (tested). An unsigned bundle with
`--public-key` also exits 0 as "FORMAT ONLY", which is why the wording matters [F6].

## f. What goes where

| What | Goes to | Source |
|---|---|---|
| Diff content for AI review | Only the provider you chose, only with `ai_review: true`. OpenRouter is a gateway: it passes the request to the model's host (Anthropic, OpenAI, Google) under its own terms | [A: 90-93] [R: FAQ, "Is my code sent anywhere?"] [F7] |
| Diff analysis, risk tier, signing | Inside your GitHub runner | [R: FAQ] |
| Decision Card comment | Your pull request on GitHub | [R: Install (1 minute)] |
| Signing private key | Temporary folder on the installing machine (deleted), the GitHub secret, the Action process during each run | step b [F1] |
| Public key, evidence copy | `~/.guardspine/OWNER__NAME/` on the installing machine | step b |
| Model keys | Your repository secrets | AGENTS.md H2 |
| Evidence bundles | Your workflow artifacts (30 days requested) | step c [F4] |
| GuardSpine | Nothing: backend URL and key unset | [A: 163-168] [F7] |

The runner also fetches the Action from GitHub and its container image from ghcr.io
[A: 200-202]; the helper's `setup-verifier` fetches guardspine-verify from GitHub and its
dependencies from PyPI.

## g. Stopping

To remove the installation (a decision for the person with admin rights): remove the
workflow, delete the installation's evidence bundles and artifacts, and delete the signing
secret. A person closes the install pull request if it is open, then runs (UNTESTED against GitHub; run offline against the
stand-in for `gh`) [F1]:

```
python3 <PACK>/guardspine_install.py cleanup --repo OWNER/NAME --confirm-delete OWNER/NAME
```

In order, it: disables the workflow and confirms GitHub reports it disabled, so no new run
starts; lists every run of `codeguard.yml` through all pages, cancels each unfinished one
and waits until none is unfinished (a run still going holds the key and could upload a new
bundle after the deletion); deletes `GUARDSPINE_ATTESTATION_KEY` and confirms it is gone;
deletes the `evidence-bundle` artifact of each run of this workflow only (another
workflow's artifact with the same name is left alone) and confirms none remain; checks again
that no run is unfinished; then deletes `~/.guardspine/OWNER__NAME/` on this machine. If a
step cannot be confirmed, including a failed disable, or an unexpected error happens, it
stops there, does nothing after it, and prints the remaining steps to do by hand in the
Actions tab, ending with deleting `~/.guardspine/OWNER__NAME/` on this machine.

Then open a pull request that deletes `.github/workflows/codeguard.yml` if it was merged,
and delete `~/.guardspine/OWNER__NAME/` on every other machine that ran the helper. The
Decision Card comments stay on the pull requests unless someone deletes them.

## Flagged (not stated in the README or action.yml)

- F1. The `gh` commands are GitHub CLI, checked against `--help` on gh 2.78.0, not the
  README. The helper passes the private key to `gh secret set` on standard input. GitHub
  secrets cannot be read back, but the Action loads the key in its process to sign.
- F2. NOT TESTED. The Action runs in a Docker container [A: 200-202], so `localhost` inside
  it is the container, not the runner; the README's `http://localhost:11434` would not
  reach a service container. `job.services.ollama.id`, service health options and named
  volumes are GitHub Actions features, not the Action's.
- F3. From the Action's code (src/analyzer.py lines 438-444 and 578-612): names with
  `claude` route to Anthropic, `gpt` or `o1` to OpenAI, `vendor/model` names to OpenRouter
  when its key is set; a model whose provider is not configured is left out without an
  error. The tier counts are TIER_MODEL_COUNT.
- F4. upload-artifact v4.6.2 (commit ea165f8) README "Uploading Hidden Files" and its
  `include-hidden-files` input. GitHub caps artifact retention by repository and
  organization settings; the request for 30 days is honored only up to that cap. The
  README's 2555-day example would exceed it.
- F5. From src/pr_commenter.py lines 244-249; the run log line "AI models used: N,
  failed: M" is entrypoint.py line 732.
- F6. `--public-key` is a guardspine-verify v2.0.0 option (guardspine_verify/cli.py), not in
  the Action README. Tested 2026-12-10 on v2.8.0 bundles: right key exit 0
  CRYPTOGRAPHICALLY, wrong key exit 1, tier-edited copy exit 1; without the key a
  `summary.risk_tier` edit exits 0.
- F7. OpenRouter calls carry two headers naming GuardSpine's Action: `HTTP-Referer:
  https://github.com/DNYoussef/codeguard-action` and `X-Title: GuardSpine CodeGuard`
  (src/analyzer.py lines 1974-1977). OpenRouter sees them; no code, keys or bundles go to
  GuardSpine.
- F8. OpenRouter model IDs checked 2026-12-10 against https://openrouter.ai/api/v1/models
  (no key, no other data sent): anthropic/claude-sonnet-4.5, openai/gpt-5.2 and
  google/gemini-3.8-flash are listed and support structured outputs, which the Action
  requests. The README's google/gemini-3-flash is not listed. Anthropic and OpenAI direct
  model IDs were not checked (no key).
- F9. GitHub's rule for workflows triggered from forks and by Dependabot; not tested here.
- F10. The Action records `GITHUB_SHA` as the bundle's commit and file name (entrypoint.py
  lines 578, 880, 924). For `pull_request` events GitHub sets it to the test merge commit,
  not the head. GitHub behavior, not tested against GitHub here. GitHub can
  discard an old test merge commit; if it is gone, `verify` stops when it asks GitHub for
  that commit's parents, and a person decides.
- F11. GitHub Actions sends a job to a self-hosted runner only if the runner has every
  label in `runs-on`. The label keeps other runners out only if no other runner has it; the
  human assigns it. GitHub behavior, not tested here.
