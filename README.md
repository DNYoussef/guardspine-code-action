# GuardSpine Code

**AI-powered code governance with cryptographically verifiable evidence bundles**

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-GuardSpine%20Code-blue?logo=github)](https://github.com/marketplace/actions/guardspine-code)
[![License: BSL 1.1](https://img.shields.io/badge/license-BSL%201.1-blue.svg)](LICENSE)

---

> **New here?** Start with the [5-Minute Quick Start](docs/QUICKSTART.md) -- one workflow file, one API key, done.

## The Problem

GitHub shows *that* someone clicked "Approve."
GuardSpine proves *what* they reviewed.

When an auditor asks "How did this payment logic change get approved?", GitHub gives you a green checkmark. GuardSpine gives you:
- The exact diff they saw
- The risk tier at approval time
- Cryptographic proof nothing changed after review
- A hash-chained evidence bundle you can verify independently

## Install (1 minute)

**1. Add secrets** (pick any AI provider, or skip for rules-only mode):

| Secret | Required | Notes |
|--------|----------|-------|
| `GITHUB_TOKEN` | Auto | Provided by GitHub Actions automatically |
| `OPENROUTER_API_KEY` | Pick one | Recommended - single key, 100+ models |
| `ANTHROPIC_API_KEY` | Pick one | Direct Claude access |
| `OPENAI_API_KEY` | Pick one | Direct GPT access |
| `CONCENTRATE_API_KEY` | Pick one | [Concentrate](#option-5-concentrate-pinned-hosts) gateway; you pin the serving host for every model |
| `PII_SHIELD_API_KEY` | Deprecated | No longer used. [PII-Shield](#pii-shield-integration) runs in-process; enable with `pii_shield_enabled: true` |

Ollama requires no API key (self-hosted, air-gapped).

**2. Create `.github/workflows/codeguard.yml`:**

```yaml
name: GuardSpine Code
on: [pull_request]

permissions:
  contents: read
  pull-requests: write

jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4
      - uses: DNYoussef/guardspine-code-action@v2
        id: guard
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          openrouter_api_key: ${{ secrets.OPENROUTER_API_KEY }}
          ai_review: true   # opt-in: sends diff content to the provider above
          risk_threshold: L3
          # PII-Shield: redact common secret formats and some personal data
          # from AI prompts, comments and evidence bundles (see PII-Shield Integration).
          # Runs in-process via WASM -- no endpoint or API key needed.
          pii_shield_enabled: true
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        if: always()
        with:
          name: evidence-bundle
          path: .guardspine/bundles/
```

> **Pin this action by commit SHA.** The examples above use a moving tag for
> readability, but this step receives your API keys. A moving tag (`@v1`,
> `@v2`, `@v2.2.0`) resolves to whatever that ref points at when the workflow
> runs, so anyone who can move the tag — or push a new image to the matching
> registry tag — can read every secret passed to the step. Note that the
> examples already pin `actions/checkout` and `actions/upload-artifact` by SHA;
> apply the same rule here, because this is the step holding the credentials:
>
> ```yaml
> - uses: DNYoussef/guardspine-code-action@<full-40-char-commit-sha> # v2.x.y
> ```
>
> This follows [GitHub's hardening guidance](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions).
> Dependabot updates SHA pins and keeps the trailing version comment current.

**3. Open a PR.** You will see a Decision Card comment with the verdict (merge / merge-with-conditions / block), risk tier, and findings. The evidence bundle appears in workflow artifacts.

**Verify a bundle locally** (optional):
```bash
pip install guardspine-verify && guardspine-verify .guardspine/bundles/*.json
```

> **Troubleshooting**: Missing artifact? Ensure `bundle_dir` matches upload path. Hard fail on L4? Set `fail_on_high_risk: false` (default). No AI review? It is off by default; set `ai_review: true` and configure an API key or `ollama_host`. PII-Shield failing? It runs in-process (no endpoint to check). `pii_shield_fail_closed: false` lets the run continue with the text unredacted, recorded in the bundle as `failed_open`; in `remote` mode an engine exception still fails the run.

---

## Architecture

```
PR opened/updated
       |
       v
1. DIFF ANALYSIS
   Parse unified diff, extract file changes and hunks.
   Detect sensitive zones: auth, payment, crypto, database,
   security, pii, config, infra, xss, command_injection,
   deserialization, template_injection, path_traversal, weak_crypto.
   Generate SHA-256 diff hash for integrity.
       |
       v
2. TIER-BASED MULTI-MODEL AI REVIEW (only with `ai_review: true`; default is rules-only)
   Models requested per risk tier (not fallback -- actual multi-review):
     L0 (Trivial)  -> 0 models (rules-only, no AI)
     L1 (Low)      -> 1 model
     L2 (Medium)   -> 2 models + rubric scoring
     L3 (High)     -> 3 models + rubric scoring
     L4 (Critical) -> 3 models + rubric scoring + human approval
   Models run in parallel. Consensus: majority vote + rubric aggregation.
       |
       v
3. RISK CLASSIFICATION
   Three scoring dimensions:
     - File patterns (auth/payment/pii path matching)
     - Sensitive zones (keyword detection in diff content)
     - Change size (lines added + removed)
   Final tier = max(scores), boosted by rubric/zone findings.
   AI consensus modulates severity: approve -> downgrade zone findings,
   request_changes -> upgrade medium findings to high.
       |
       v
4. DECISION ENGINE
   Findings in, one verdict out: merge, merge-with-conditions, or block.
   Provable findings (deterministic detections) can hard-block.
   Opinion findings (AI-generated) are advisory-only -- they can trigger
   merge-with-conditions but never block.
   Policy profiles control which severities block vs. condition.
       |
       v
5. EVIDENCE BUNDLE
   Hash-chained event sequence (guardspine-spec v0.2.0):
     PR Submitted -> Analysis Complete -> Risk Classified -> Approval (if L3+)
   Supports Ed25519, RSA, ECDSA, or HMAC-SHA256 signatures.
       |
       v
6. OUTPUTS
   - Decision Card (PR comment): verdict, risk tier, findings, conditions
   - Evidence Bundle (JSON artifact): hash chain, event log, signatures
   - SARIF (optional): findings as GitHub Security alerts
```

---

## Decision Engine

The decision engine is the core of GuardSpine Code. It collapses all findings into exactly one of three verdicts:

| Verdict | Meaning | When |
|---------|---------|------|
| **merge** | Safe to merge | No hard blocks, no conditions |
| **merge-with-conditions** | Reviewer action needed on 1-2 items | High/critical non-provable findings present |
| **block** | Cannot merge | Provable critical finding detected |

### Provable vs. Opinion Findings

This distinction is fundamental to the decision engine:

- **Provable findings** come from deterministic detection: regex-matched sensitive zones, rubric rule pattern matches, file path classification. These are reproducible -- run the same diff twice, get the same findings. Provable findings can hard-block a PR.

- **Opinion findings** come from AI model reviews. They are non-deterministic and model-dependent. Opinion findings can only trigger `merge-with-conditions` (surfaced for human review), never `block`. This prevents AI hallucinations from blocking merges.

### Decision Policies

Three built-in policies control how findings map to verdicts. Set via `decision_policy` input.

**standard** (default): Block only on provable critical findings. Non-provable criticals and all high-severity findings become conditions (max 2).

**strict**: Block on any critical (provable or not) and on provable high-severity findings. Non-provable highs and provable mediums become conditions.

**advisory**: Never auto-block. All criticals and highs become conditions. Use this when ramping up trust in the system.

Custom policies are YAML files with three keys: `hard_block_rules`, `condition_rules`, `max_conditions`. See `src/decision_profiles/` for examples.

### AI Consensus Modulation

When AI models review the diff, their consensus adjusts finding severity before the decision engine runs:

- **AI approves (agreement >= 0.6)**: Zone-based findings are double-downgraded (critical -> high, high -> low). This reduces false positives from keyword matches the AI confirmed as benign. Rubric findings are never downgraded.
- **AI requests changes (agreement >= 0.6)**: Medium findings are upgraded to high. AI concerns are injected as non-provable high-severity findings.
- **AI comments (uncertain)**: Zone findings are single-downgraded. AI concerns are injected as medium-severity.
- **AI minority dissent**: Concerns from a single dissenting model are injected as medium-severity advisory items.

---

## Dependencies

Runtime dependency floors (`requirements.in`; locked with hashes in
`requirements.txt`):

| Package | Purpose |
|---------|---------|
| `PyGithub>=2.1.0` | GitHub API for PR operations |
| `requests>=2.31.0` | HTTP client |
| `pyyaml>=6.0` | YAML parsing for rubrics and policies |
| `unidiff>=0.7.5` | Unified diff parsing |
| `cryptography>=41.0` | Bundle signing (Ed25519, RSA, ECDSA) |
| `guardspine-kernel>=0.2.0` | Evidence bundle types and canonical JSON |
| `openai>=1.0.0` | OpenAI/OpenRouter API adapter |
| `anthropic>=0.18.0` | Anthropic API adapter |
| `pii-shield-wasi==2.1.1` | In-process PII-Shield redaction engine (WASM) |
| `toml==0.10.2` | TOML parsing |

The decision engine (`src/decision_engine.py`) is the canonical copy. It was originally developed in `guardspine-product`, which was frozen on 2026-04-04. There is no upstream to sync from. This file is self-contained (depends only on stdlib + yaml) and is owned by this repo.

---

### Risk Tiers

| Tier | Label | AI Models (with `ai_review: true`) | Rubric | Description | Default Action |
|------|-------|-----------|--------|-------------|----------------|
| **L0** | Trivial | 0 (none) | No | Docs, comments, formatting | Auto-approve |
| **L1** | Low | 1 | No | Tests, non-critical code | Auto-approve |
| **L2** | Medium | 2 | Yes | Feature code, minor changes | Auto-approve |
| **L3** | High | 3 | Yes | Auth, config, sensitive areas | Requires approval |
| **L4** | Critical | 3 | Yes | Payments, PII, security, crypto | Requires HUMAN approval |

---

### Diff Analysis Output

![GuardSpine Code Diff Analysis](docs/diff-analysis-demo.png)

*Sensitive zones automatically detected in auth and payment code with risk tier assignment*

---

## Features

### Decision Card (PR Comment)

Every PR gets a decision card comment showing:
- Verdict: merge, merge-with-conditions, or block
- Risk tier with rationale
- Hard blocks (provable failures that prevent merge)
- Conditions (max 2 items requiring reviewer action)
- Advisory findings (collapsed, informational)

### Evidence Bundles

Cryptographically verifiable JSON bundles following [guardspine-spec](https://github.com/DNYoussef/guardspine-spec) v0.2.0. Contains:
- Hash-chained event sequence (tamper-evident)
- v0.2.0 `items` + `immutability_proof` (canonical)
- Legacy `events` + `hash_chain` (backward compatible, will be removed in next major)
- Diff snapshot at analysis time
- Risk assessment details
- Approval records (when applicable)
- Optional cryptographic signatures

Verify any bundle independently -- see [Verification](#verification) section below.

### Compliance Rubrics

Pre-built rubric YAML files come from the pinned `guardspine-prompts` package:

| Rubric | File | Purpose |
|--------|------|---------|
| default | `default.yaml` | General code quality |
| security | `security.yaml` | Security-focused patterns |
| soc2 | `soc2-controls.yaml` | SOC 2 CC6/CC7/CC8 evidence mapping |
| hipaa | `hipaa-safeguards.yaml` | HIPAA 164.312 safeguard documentation |
| pci-dss | `pci-dss-requirements.yaml` | PCI-DSS Req 3/6/8 evidence |
| connascence | `connascence.yaml` | Coupling analysis |
| safety-violations | `safety-violations.yaml` | Safety-critical code patterns |
| nasa-safety | `nasa-safety.yaml` | NASA Power of Ten rules |
| theater-detection | `theater-detection.yaml` | Security theater detection |

Custom rubrics are YAML files with a `rules` key. Place them in `.guardspine/rubrics/` or pass a path via the `rubric` input. Rules support `pattern`/`patterns` (regex), `severity`, `message`, and `exceptions` (glob patterns to skip).

> **Note**: These are *evidence mappings* that help document your existing controls -- they do not make you compliant by themselves. Always work with your auditors.

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    rubric: hipaa  # or: soc2, pci-dss, default, security, or path to custom YAML
```

### SARIF Integration

Export findings to GitHub Security tab:

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    upload_sarif: true

- uses: github/codeql-action/upload-sarif@b0c4fd77f6c559021d78430ec4d0d169ae74a4eb # v3
  with:
    sarif_file: guardspine-results.sarif
```

### Auto-Merge

Clean PRs (decision=merge, tier below threshold) can be auto-merged:

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    auto_merge: true
    auto_merge_method: squash  # or merge, rebase
```

Requires `contents: write` permission on the workflow.

## Configuration

### Inputs

| Input | Description | Default |
|-------|-------------|---------|
| `risk_threshold` | Tier at which to require approval (L0-L4) | `L3` |
| `rubric` | Policy rubric (default, security, soc2, hipaa, pci-dss, or custom YAML path) | `default` |
| `github_token` | GitHub token for PR operations | Required |
| `post_comment` | Post Decision Card comment | `true` |
| `generate_bundle` | Create evidence bundle artifact | `true` |
| `upload_sarif` | Upload to GitHub Security tab | `false` |
| `fail_on_high_risk` | Block merge if over threshold (exit 1) | `false` |
| `rubrics_dir` | Directory containing rubric YAML files | `.guardspine/rubrics` |
| `risk_policy` | Path to YAML that overrides risk patterns/thresholds | - |
| `bundle_dir` | Directory to write evidence bundles. Output files inside the workspace (this directory and `guardspine-results.sarif`) are not written through links; the run stops with an error if a path has one | `.guardspine/bundles` |
| `decision_policy` | Decision engine policy: standard, strict, advisory, or path to custom YAML | `standard` |
| `deliberate` | Enable deliberation (multi-round cross-checking between AI models) | `false` |
| `auto_merge` | Auto-merge clean PRs (decision=merge, tier below threshold) | `false` |
| `auto_merge_method` | Merge method: merge, squash, or rebase | `squash` |
| **Model Configuration** | | |
| `model_1` | First model (L1+). Format: `provider/model`, just `model`, or `concentrate/<host>/<model>` | Auto-detect |
| `model_2` | Second model (L2+). Same formats as `model_1` | Auto-detect |
| `model_3` | Third model (L3+). Same formats as `model_1` | Auto-detect |
| `ai_review` | Enable AI-powered code review. Sends diff content to the configured model provider, so it is opt-in | `false` |
| **API Keys** | | |
| `openai_api_key` | OpenAI key for GPT models (optional) | - |
| `anthropic_api_key` | Anthropic key for Claude models (optional) | - |
| `openrouter_api_key` | OpenRouter key (access 100+ models) (optional) | - |
| `concentrate_api_key` | Concentrate gateway key (optional). Models must be `concentrate/<host>/<model>` | - |
| `ollama_host` | Ollama server URL for local AI (optional) | - |
| `guardspine_api_url` | GuardSpine backend URL for dashboard sync and Slack alerts | - |
| `guardspine_api_key` | GuardSpine service API key for backend auth | - |

### Outputs

| Output | Description |
|--------|-------------|
| `risk_tier` | Assessed risk tier (L0-L4) |
| `risk_drivers` | JSON array of top risk drivers |
| `bundle_path` | Path to evidence bundle |
| `findings_count` | Number of policy findings |
| `requires_approval` | Whether approval needed (true/false) |
| `models_used` | Number of AI models that reviewed |
| `consensus_risk` | Multi-model consensus: approve/request_changes/comment |
| `agreement_score` | How much models agreed (0.0-1.0) |
| `decision` | Decision engine verdict: merge, merge-with-conditions, or block |
| `merged` | Whether PR was auto-merged |
| `merge_sha` | Merge commit SHA (if merged) |

## Advanced Usage

### Recording Human Approvals

Each bundle has a `human_review` block with the commit analyzed and a status:
`recorded`, `none` or `unavailable` (the review lookup failed). Every approver also gets a sealed
`approval_granted` event naming the review and the commit it approved. Only a
person's current approval of the commit this run analyzed counts. Bots, the PR
author, withdrawn approvals and approvals of other commits don't. If the PR's head
moves during the run, or the analyzed diff doesn't match that commit (including
diffs too large for one API response), the status is `unavailable`. PII-Shield
leaves approver logins in place, since naming them is the point of the record.

A `pull_request` run usually happens before anyone has approved, so also run on
approvals. This runs the full analysis again, including any AI review you've
configured, and the `if` limits that to approvals. Review runs never auto-merge,
even with `auto_merge` on:

```yaml
on:
  pull_request:
  pull_request_review:
    types: [submitted]

jobs:
  analyze:
    if: github.event_name != 'pull_request_review' || github.event.review.state == 'approved'
```

### Custom Risk Threshold per Branch

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    risk_threshold: ${{ github.base_ref == 'main' && 'L2' || 'L3' }}
```

### Custom Decision Policy

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    decision_policy: strict  # or: advisory, standard, path/to/custom.yaml
```

### Custom Risk Policy

Override file patterns, zone severities, or size thresholds with a YAML file:

```yaml
# .guardspine/risk-policy.yaml
file_patterns:
  L4:
    - payment
    - billing
    - hipaa
zone_severity:
  payment: critical
  auth: critical
size_thresholds:
  large: 1000
  medium: 200
  small: 50
```

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    risk_policy: .guardspine/risk-policy.yaml
```

Each of the three sections is optional; `size_thresholds`, when present, needs all three sizes.

On pull requests, a `risk_policy` file and a custom `decision_policy` file are read from the branch the pull request
targets, the same way rubric files are, at the path the workflow names; links in the pull request do not change which
file that is. A file that is not on that branch (added by the pull request, generated by an earlier step, or outside
the repository) stops the run, and so does a link there: name the file it points to. Merge a policy into the branch
first, and it governs every later pull request into that branch. The names `standard`, `strict` and `advisory` always
load the profiles that ship with the Action.

### Multi-Model AI Configuration

Configure up to 3 AI models for tier-based review. Models are used based on risk tier (L1: 1 model, L2: 2 models, L3+: 3 models).

#### Option 1: OpenRouter (Recommended - 3 diverse models via single API)

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    github_token: ${{ secrets.GITHUB_TOKEN }}
    openrouter_api_key: ${{ secrets.OPENROUTER_API_KEY }}
    ai_review: true   # opt-in: sends diff content to the provider above
    model_1: anthropic/claude-sonnet-4.5   # Used for L1+
    model_2: openai/gpt-5.2                 # Used for L2+
    model_3: google/gemini-3-flash          # Used for L3+
```

#### Option 2: Ollama (Air-Gapped - 3 local models)

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    github_token: ${{ secrets.GITHUB_TOKEN }}
    ollama_host: http://localhost:11434
    ai_review: true   # opt-in: sends diff content to the provider above
    model_1: llama4
    model_2: mistral-large
    model_3: codellama-70b
```

#### Option 3: Mixed Providers (diversity of opinion)

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    github_token: ${{ secrets.GITHUB_TOKEN }}
    anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
    openai_api_key: ${{ secrets.OPENAI_API_KEY }}
    ollama_host: http://localhost:11434
    ai_review: true   # opt-in: sends diff content to the provider above
    model_1: claude-haiku-4-5-20251001  # Uses Anthropic
    model_2: gpt-4.1-mini               # Uses OpenAI
    model_3: llama4                      # Uses Ollama
```

#### Option 4: Single Provider (legacy/simple)

Provide one API key and set `ai_review: true` -- GuardSpine Code will use default models:

```yaml
# Anthropic only (uses Claude Haiku 4.5 for all tiers)
- uses: DNYoussef/guardspine-code-action@v2
  with:
    anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
    ai_review: true   # opt-in: sends diff content to the provider above

# OpenAI only (uses GPT 4.1 Mini for all tiers)
- uses: DNYoussef/guardspine-code-action@v2
  with:
    openai_api_key: ${{ secrets.OPENAI_API_KEY }}
    ai_review: true   # opt-in: sends diff content to the provider above
```

#### Option 5: Concentrate (pinned hosts)

[Concentrate](https://concentrate.ai) is an OpenAI-compatible gateway. Every model is written as
`concentrate/<host>/<model>`, so you choose which company serves it. The host must be one of
`deepinfra`, `fireworks` or `novita`, the hosts Concentrate lists as zero-data-retention. Any other
form is a configuration error rather than a silent fallback.

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    github_token: ${{ secrets.GITHUB_TOKEN }}
    concentrate_api_key: ${{ secrets.CONCENTRATE_API_KEY }}
    ai_review: true   # opt-in: sends diff content to the provider above
    model_1: concentrate/deepinfra/mimo-v2.6-pro   # Used for L1+
    model_2: concentrate/deepinfra/glm-5.3         # Used for L2+
    model_3: concentrate/deepinfra/kimi-k3         # Used for L3+
```

How this provider behaves:

- Requests go only to `https://api.concentrate.ai/v1`. There is no base-URL input, and redirects are refused.
- Each review may use up to 4000 output tokens, because reasoning models think before they answer. Other providers keep 1000.
- Fork and Dependabot runs receive no secrets. Concentrate models are then skipped with a warning, and the evidence bundle lists them under `models_skipped`, so reduced coverage is visible.
- The evidence bundle records `provider: concentrate`, the model you requested (`model_name`) and the model the gateway reported (`model_id`, or `not reported`) as separate fields, plus the gateway-reported cost of every call in `concentrate_cost`. A missing cost makes the total `unknown`, never zero.
- Turn on zero data retention and logging off in your Concentrate account settings; the action cannot see or enforce them.

| Provider | Data Residency | Best For |
|----------|----------------|----------|
| **Ollama** | Your infrastructure | Air-gapped/regulated environments |
| **OpenRouter** | OpenRouter servers | Flexibility, model diversity |
| **Concentrate** | Concentrate gateway, then the host you pin per model | Choosing the serving host yourself |
| **Anthropic** | Anthropic servers | Direct Claude access |
| **OpenAI** | OpenAI servers | Existing OpenAI users |

#### Ollama Setup (Local/On-Prem - Air-Gapped)

Ollama runs models locally -- no data leaves your infrastructure. For enterprises with strict data residency requirements.

```yaml
jobs:
  analyze:
    runs-on: self-hosted
    services:
      ollama:
        image: ollama/ollama
        ports:
          - 11434:11434
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4
      - name: Pull Ollama model
        run: |
          curl -X POST http://localhost:11434/api/pull -d '{"name": "llama3.3"}'
      - uses: DNYoussef/guardspine-code-action@v2
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          ollama_host: http://localhost:11434
          ai_review: true   # opt-in: sends diff content to the provider above
          ollama_model: llama4
```

### Archive Evidence Bundles

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  id: codeguard

- uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
  with:
    name: evidence-bundle
    path: ${{ steps.codeguard.outputs.bundle_path }}
    retention-days: 2555  # 7 years for compliance
```

### Matrix Testing with Rubrics

```yaml
strategy:
  matrix:
    rubric: [soc2, hipaa, pci-dss]

steps:
  - uses: DNYoussef/guardspine-code-action@v2
    with:
      rubric: ${{ matrix.rubric }}
```

## Evidence Bundle Format

Bundles follow the [guardspine-spec](https://github.com/DNYoussef/guardspine-spec) v0.2.0/v0.2.1.
When PII-Shield is enabled, bundles include a `sanitization` attestation block (v0.2.1).
Its `stages` map records, for each stage (AI prompt, PR comment, SARIF, evidence bundle),
which engine ran and whether it changed the text. A stage that let text through unredacted
(`pii_shield_fail_closed: false`) is recorded as `method: none`, `status: failed_open`.
In mode `remote` an engine exception fails the run instead.
For backward compatibility, legacy `events` + `hash_chain` fields are still emitted:

```json
{
  "version": "0.2.0",
  "guardspine_spec_version": "0.2.0",
  "bundle_id": "gsb_abc123def456",
  "created_at": "2024-01-15T10:30:00Z",
  "context": {
    "repository": "acme/payments",
    "pr_number": 42,
    "commit_sha": "abc123..."
  },
  "events": [
    {"event_type": "pr_submitted", "hash": "..."},
    {"event_type": "analysis_completed", "hash": "..."},
    {"event_type": "risk_classified", "hash": "..."}
  ],
  "hash_chain": {
    "algorithm": "sha256",
    "final_hash": "...",
    "event_count": 3
  },
  "items": [
    {"item_id": "event-0000", "content_type": "guardspine/codeguard/pr_submitted", "content_hash": "sha256:..."}
  ],
  "immutability_proof": {
    "hash_chain": [{"sequence": 0, "chain_hash": "sha256:..."}],
    "root_hash": "sha256:..."
  },
  "summary": {
    "risk_tier": "L3",
    "requires_approval": true
  }
}
```

## Verification

Anyone can verify a bundle without trusting GuardSpine.

### Install Options

```bash
# Option 1: From Git (always works)
pip install git+https://github.com/DNYoussef/guardspine-verify

# Option 2: From PyPI (when available)
pip install guardspine-verify

# Option 3: Docker (zero dependencies)
docker run --rm -v $(pwd):/data ghcr.io/dnyoussef/guardspine-verify /data/bundle.json
```

### Verify a Bundle

![GuardSpine Verifier](docs/verifier-demo.png)

*Cryptographic verification with evidence summary -- no trust required*

```bash
guardspine-verify evidence-bundle.json

# Output:
# [OK] Hash chain verified (3 events)
# [OK] Final hash matches: abc123...
# [OK] Bundle integrity confirmed
```

## For AI Coding Agents

This section is for AI agents (Claude Code, Codex CLI, Gemini CLI, Aider, etc.) that are asked to set up code governance.

### Agent Installation Instructions

When a user asks you to "add code governance" or "set up GuardSpine", execute these steps:

```bash
# Step 1: Create workflow file
mkdir -p .github/workflows

# Step 2: Write the workflow
cat > .github/workflows/codeguard.yml << 'EOF'
name: GuardSpine Code
on:
  pull_request:
    types: [opened, synchronize]

permissions:
  contents: read
  pull-requests: write

jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4
      - uses: DNYoussef/guardspine-code-action@v2
        id: codeguard
        with:
          github_token: ${{ secrets.GITHUB_TOKEN }}
          risk_threshold: L3
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4
        if: always()
        with:
          name: evidence-bundle
          path: .guardspine/bundles/
EOF

# Step 3: Commit
git add .github/workflows/codeguard.yml
git commit -m "Add GuardSpine Code for PR governance"
```

### Agent Configuration Options

| User Request | Configuration |
|--------------|---------------|
| "strict governance" | `risk_threshold: L2, decision_policy: strict` |
| "only block critical" | `risk_threshold: L4` |
| "advisory mode" | `decision_policy: advisory` |
| "we're SOC 2" | `rubric: soc2` |
| "we handle health data" | `rubric: hipaa` |
| "we process payments" | `rubric: pci-dss` |
| "use local AI only" | Add `ollama_host: http://localhost:11434` and `ai_review: true` |
| "use Claude for analysis" | Add `anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}` and `ai_review: true` |
| "auto-merge clean PRs" | `auto_merge: true` |

### Agent Behavior Guidelines

1. **Always commit workflow files** -- do not just show the YAML, actually create the file
2. **Use appropriate rubric** -- if the codebase has `/auth`, `/payment`, or health-related code, suggest the matching rubric
3. **Explain outputs** -- tell the user they will see PR comments and can find bundles in workflow artifacts
4. **Do not overclaim** -- say "evidence mappings for audit support" not "makes you compliant"

### Detecting Existing Installation

Before installing, check:
```bash
# Check if already installed
if [ -f .github/workflows/codeguard.yml ]; then
  echo "GuardSpine Code already installed"
  cat .github/workflows/codeguard.yml
fi
```

---

## PII-Shield Integration

GuardSpine Code integrates [PII-Shield](https://github.com/pii-shield/pii-shield) to redact secrets and some personal data from AI prompts, PR comments, evidence bundles and SARIF before they leave the runner. [What It Redacts](#what-it-redacts) lists what it catches and what it does not.

### Why PII-Shield Matters

Every AI code review sends diff content to language models. That diff might contain:

- **API keys** hardcoded during development (`sk_live_...`, `AKIA...`)
- **Database credentials** in migration files or config changes
- **PII** in test fixtures, seed data, or log format strings
- **Internal hostnames** and infrastructure details in config files

Without sanitization, these secrets get forwarded to whichever AI provider you have configured -- OpenRouter, Anthropic, OpenAI, or any other third party. Even with Ollama (local models), secrets persist in evidence bundles that may be stored for years and shared with auditors.

PII-Shield reduces this by detecting high-entropy strings using **Shannon entropy analysis** combined with **bigram frequency detection** (real secrets have different character distribution than code identifiers). Detected values are replaced with deterministic HMAC tokens (`[HIDDEN:a1b2c3]`), so a value written the same way maps to the same token in the diff, the comment, SARIF and the bundle -- preserving referential integrity without exposing the underlying value. Punctuation the engine takes into a match changes the token: an email followed by a full stop, or inside backticks, gets a different token from the same email on its own or in quotes.

### What PII-Shield Is

[PII-Shield](https://github.com/pii-shield/pii-shield) is a Go project created by [Ilya Ploskovitov](https://github.com/aragossa). This Action runs its WebAssembly build, published as `pii-shield-wasi`, in-process on the runner:

- **Entropy-based secret detection** plus common secret and personal-data formats
- **Deterministic tokens** -- for a given `pii_shield_salt_fingerprint`, the same matched text always produces the same `[HIDDEN:...]` token
- **No network** -- no endpoint, API key or sidecar

### What It Redacts

Measured with `pii-shield-wasi` 2.1.1 on synthetic values, three to five per row, one per diff line, on its own and in an assignment. These are samples, not a guarantee of coverage: detection depends on the value and the text around it.

| Sample redacted | Sample not redacted |
|----------|--------------|
| GitHub tokens, AWS access keys, `sk_live_` style keys, JWTs | Personal names |
| Password values in assignments | Phone numbers |
| Email addresses | IPv4 addresses |
| Payment card numbers, with or without spaces (four random numbers that pass the Luhn check were; the common test number `4111 1111 1111 1111` was not) | A password or token inside a URL (`https://user:secret@host`) |

Treat anything in the right-hand column as sent as written. If a diff can carry it, keep `ai_review` off for that repository or remove the value from the diff.

US Social Security numbers are hidden by a check in this Action, not by the engine (which hid 2 of 200 synthetic ones on a diff line). Whenever the shield is on, every line the engine answers for is checked for three, two and four digits joined by a dash or a space (`123-45-6789`, `123 45 6789`), any area number included, and for nine digits written together on a line that names them (`ssn`, `ITIN`, `social security`, `tax id`, `taxpayer`). The check replaces each number it finds with `[HIDDEN:ssn]`, the same token for every number, and the sanitization block lists `us_ssn` under `local_checks`. The number is always hidden, but when it touches something the engine hides too, such as an email address, the engine's token can cover `[HIDDEN:ssn]` or cut into it. Nine digits written together on a line that does not name them are sent as written: on synthetic ordinary values, a rule hiding them also changed 45 of 200 decimal ids, 50 of 400 dates and times, 46 of 400 international phone numbers and 165 of 300 other numbers (sizes, zip+4 codes, amounts). The two separators must match (`123-45 6789` is not matched), a name and its number on different lines are not linked, and a number touching a letter or digit, or one link in a longer chain of digit groups (`x123-45-6789`, `1-123-45-6789`), is not matched. A JSON value is checked on its own, so in `{"ssn": "123456789"}` the digits are sent as written.

Text reaches the engine one line at a time, and each string value of a bundle or SARIF document on its own, so a match cannot run into the next line and the documents keep their keys, value types and line breaks. On the synthetic email, card number, AWS key ID and API token measured (one of each), a value was hidden on its own, in single or double quotes, in angle brackets or parentheses, after `key=`, as a JSON string value, before a comma or semicolon, at the end of a line and in a `mailto:` link. Inside backticks or before a full stop, the email, the AWS key ID and the API token measured (one of each) took the punctuation into the token, so the value got a different token than elsewhere; the card number measured (one) kept its token. That card number after `key=`, in a JSON pair or in a URL came back as its usual token plus a second one. A line that comes back as more than one line, or as the engine wrapper's `[PII_SHIELD_DROP` marker, is an engine error, handled by `pii_shield_fail_closed`. In the diff sent for AI review, hunk headers, `index` and mode lines, and the leading `+`, `-` or space of each line within its hunk's line counts are kept (a line beyond the counts of a malformed hunk is redacted whole, so its tag can be lost, but its content is still redacted); file paths in headers go to the engine one segment at a time, and the engine hides many file names (`README.md`, `user_profile.py`) along with any segment that holds personal data.

### Where PII-Shield Runs in the Pipeline

```
PR Diff (raw)
  |
  +-- SHA-256 hash (raw diff preserved for integrity proof)
  |
  +-- PII-Shield sanitize -----> Sanitized diff
        |                            |
        |                     AI model review (Claude/GPT/Gemini/Ollama)
        |                            |
        +-- PR Comment (sanitized) --+
        |                            |
        +-- Evidence Bundle (sanitized, then hash-chained)
        |
        +-- SARIF output (sanitized)
```

The raw diff is **never** modified. PII-Shield operates on copies sent to AI models and external outputs. After redacting the evidence bundle, the Action rebuilds its event hashes, items and immutability proof from the redacted content and re-seals it (re-signing when `attestation_key` is set), so the saved bundle passes the integrity checks of the Action's `verify_bundle_chain` and guardspine-kernel's `verify_bundle`. A signed bundle passes the kernel's `verify_bundle` only when the caller supplies the matching public key (`public_keys`); `verify_bundle_chain` checks signatures only when given trusted keys or fingerprints. The chain covers the redacted content, not the original.

### PII-Shield Configuration

```yaml
- uses: DNYoussef/guardspine-code-action@v2
  with:
    github_token: ${{ secrets.GITHUB_TOKEN }}
    openrouter_api_key: ${{ secrets.OPENROUTER_API_KEY }}
    ai_review: true   # opt-in: sends diff content to the provider above
    pii_shield_enabled: true
    pii_shield_salt_fingerprint: sha256:your-org-salt-fingerprint
    pii_shield_fail_closed: true
    pii_shield_sanitize_comments: true
    pii_shield_sanitize_bundle: true
    pii_shield_sanitize_sarif: true
```

Redaction runs in-process on the Actions runner via the published
`pii-shield-wasi` WASM package. No endpoint, API key, or network access is
required, and nothing being sanitized leaves the runner.

| Input | Default | Description |
|-------|---------|-------------|
| `pii_shield_enabled` | `false` | Enable PII-Shield sanitization |
| `pii_shield_mode` | `auto` | `auto` and `remote` both sanitize in-process; `local` is rejected when the shield is enabled (it performs no redaction, so the run fails instead of passing raw text through) |
| `pii_shield_endpoint` | `""` | Deprecated, ignored. Redaction is in-process; a value only produces a warning |
| `pii_shield_api_key` | `""` | Deprecated, ignored. There is no endpoint to authenticate to |
| `pii_shield_timeout` | `5` | Deprecated, ignored. There is no HTTP request to time out |
| `pii_shield_salt_fingerprint` | `sha256:00000000` | Key for the deterministic `[HIDDEN:...]` tokens; recorded in the bundle's `sanitization` block |
| `pii_shield_fail_closed` | `true` | Fail the action if sanitization errors occur. With `false`, a stage the engine could not redact continues unredacted and the bundle records `method: none`, `status: failed_open`; in mode `remote` an engine exception still fails the run |
| `pii_shield_sanitize_comments` | `true` | Sanitize PR comments before posting |
| `pii_shield_sanitize_bundle` | `true` | Sanitize evidence bundles before writing |
| `pii_shield_sanitize_sarif` | `true` | Sanitize SARIF output before upload |

Compatibility: the engine takes its settings only from the inputs above. `PII_*` environment variables set in a workflow do not reach the engine, including any that set or enforce a salt; use `pii_shield_salt_fingerprint`. The `pii_safe_regex_list` input is still accepted and still ignored, with a warning.

### Hash Field Preservation

GuardSpine's own SHA-256 hashes are high-entropy by design -- the exact thing PII-Shield is built to detect. Without special handling, PII-Shield would flag every `content_hash`, `chain_hash`, and `root_hash` in a bundle as a secret.

GuardSpine Code extracts these fields before sanitization and puts them back after:

- any field whose name ends in `_hash` (`content_hash`, `chain_hash`, `root_hash`, `diff_hash`, ...)
- `signature_value`, `public_key_id`, `final_hash`

Other values can be redacted too, including identifiers such as an event's `actor`. In an evidence bundle, the bundle's id and creation time, each event's type and timestamp, and the bounded fields of the bundle's own redaction metadata (mode, provider, status, counts, hashes, stage names, engine version and the configured `pii_shield_salt_fingerprint`, but not engine error messages) are put back after sanitization, and the event hashes, items, proof and seal are rebuilt, so the bundle still verifies. The repository name in `context.repository` is put back too, from the runner's `GITHUB_REPOSITORY`, so a redacted bundle can still be matched to its project; the same name anywhere else in the bundle (a PR title, for example) stays redacted.

### Use One Salt Value Across Services

Tokens are keyed by `pii_shield_salt_fingerprint`, and the value **must be the same across all services** in your organization that produce or consume GuardSpine bundles. If codeguard-action, rlm-docsync, and adapter-webhook each use a different salt, the same secret will produce different `[HIDDEN:...]` tokens in each system -- breaking cross-bundle correlation and audit trail consistency.

---

## Source Layout

```
codeguard-action/
  action.yml              GitHub Action definition (inputs, outputs, Docker)
  entrypoint.py           Main entrypoint, wires all components
  requirements.in         Runtime dependency floors
  requirements.txt        Generated runtime dependency lock with hashes
  requirements-ci.in      CI/test dependency floors
  requirements-ci.txt     Generated CI/test dependency lock with hashes
  Dockerfile              Docker image for GitHub Actions
  src/
    analyzer.py           Diff parser, sensitive zone detection, multi-model AI review
    risk_classifier.py    Risk tier classification (L0-L4), rubric evaluation
    decision_engine.py    Findings -> verdict (canonical copy, self-contained)
    bundle_generator.py   Evidence bundle creation (guardspine-spec v0.2.0)
    pr_commenter.py       Decision Card rendering and posting
    sarif_exporter.py     SARIF output for GitHub Security tab
    canonical_json.py     RFC 8785 canonical JSON serialization
    pii_shield.py         PII-Shield client (in-process WASM, no network)
    decision_profiles/    YAML policy files (standard, strict, advisory)
  tests/                  Test suite
  eval/                   Evaluation harness
  docs/                   Documentation and demo images
```

---

## FAQ

**Q: Does this replace code review?**
A: No. GuardSpine Code adds *evidence* to your existing review process. Humans still review; GuardSpine proves what they saw.

**Q: What if I disagree with the risk tier?**
A: The tier is based on file patterns, zone detection, and change size. You can adjust the threshold, create custom rubrics, or override risk patterns with a `risk_policy` YAML file.

**Q: Can AI block my PR?**
A: No. AI-generated findings are marked as opinions (non-provable). They can trigger `merge-with-conditions` to surface concerns for human review, but only provable deterministic findings can `block` a PR. This is enforced by the decision engine.

**Q: Is my code sent anywhere?**
A: Diffs are analyzed locally in the GitHub runner. AI features (optional) send diffs to your configured AI provider. Enable [PII-Shield](#pii-shield-integration) to redact common secret formats and some personal data before diffs reach the provider; see [What It Redacts](#what-it-redacts).

**Q: Do I need PII-Shield?**
A: If you use AI review (OpenRouter, Anthropic, OpenAI), PII-Shield redacts what it detects before diffs reach third-party APIs. [What It Redacts](#what-it-redacts) shows sampled examples of what it caught and missed; it is not a coverage guarantee. If you only use Ollama (local), PII-Shield still sanitizes evidence bundles that may be stored long-term or shared with auditors. It is optional but strongly recommended for production.

**Q: How long should I keep bundles?**
A: SOC 2 typically requires 1 year, HIPAA 6 years, PCI-DSS varies. Consult your compliance team.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

Business Source License 1.1 (source-available) -- see [LICENSE](LICENSE). Free for non-commercial, evaluation, and small-organization use (annual revenue under USD 1,000,000); other production use requires a commercial license from GuardSpine, Inc. Each version converts to Apache-2.0 four years after its release.

---

**GuardSpine** -- Evidence infrastructure for AI-mediated work.

[Website](https://guardspine.ai) | [Docs](https://docs.guardspine.ai)
