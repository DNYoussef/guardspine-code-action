#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 GuardSpine, Inc.
# Licensed under the Business Source License 1.1. See LICENSE for terms.
# Change License: Apache-2.0. Change Date: see LICENSE.
"""
GuardSpine CodeGuard GitHub Action Entrypoint

Analyzes PR diffs, evaluates risk, and generates evidence bundles.
"""

import copy
import json
import os
import sys
import hashlib
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from github import Auth, Github
from github.PullRequest import PullRequest

from src.analyzer import DiffAnalyzer, format_review_diagnostics
from src.risk_classifier import RiskClassifier
from src.bundle_generator import BundleGenerator, build_governance_record
from src.pr_commenter import PRCommenter
from src.sarif_exporter import SARIFExporter, is_policy_finding
from src.pii_shield import PIIShieldClient, PIIShieldError
from src import analyzer, risk_classifier, sarif_exporter, secret_detector
from src.severity import normalize_severity

from src.decision_engine import Finding as AuditFinding, DecisionEngine, PROFILE_NAMES, render_decision_card


def get_env(name: str, default: str = "") -> str:
    """Get environment variable with default."""
    return os.environ.get(name, default)


def parse_bool(value: str) -> bool:
    """Parse boolean from string."""
    return value.lower() in ("true", "1", "yes")


def parse_float(value: str, default: float) -> float:
    """Parse a float from string with fallback."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def resolve_path(raw: Optional[str], workspace: Path) -> Optional[Path]:
    """Resolve a possibly-relative path against the GitHub workspace."""
    if not raw:
        return None
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = workspace / candidate
    return candidate


def refuse_linked_output(path: Path, workspace: Path) -> None:
    """Stop the run if writing *path* would go through a link inside the
    workspace.

    The workspace holds the checked-out code, so an output file is written
    there only through real directories. Each prefix of the path is checked
    as it will be opened, ".." included, so a link is caught before a ".."
    after it could step back out. A prefix is only normalised to decide
    whether it lies inside the workspace; one outside is the workflow's
    choice and is not checked.
    """
    part = Path(path.parts[0])
    for name in path.parts[1:]:
        part = part / name
        try:
            Path(os.path.normpath(part)).relative_to(workspace)
        except ValueError:
            continue
        # is_junction exists from Python 3.12; junctions exist only on Windows.
        if part.is_symlink() or getattr(part, "is_junction", lambda: False)():
            print(
                f"::error::{path} would be written through {part}, which is a link; "
                "output files inside the workspace are not written through links. "
                "This output file was not written."
            )
            sys.exit(1)


# Secret kinds the detector reports besides its structural patterns.
_OTHER_SECRET_KINDS = ("aws_secret_key", "aws_access_key_id", "aws_credential_pair", "jwt",
                       "hardcoded_credential", "high_entropy")


def _strings_in(node: Any):
    if isinstance(node, dict):
        for value in node.values():
            yield from _strings_in(value)
    elif isinstance(node, list):
        for value in node:
            yield from _strings_in(value)
    elif isinstance(node, str):
        yield node


def own_strings() -> frozenset[str]:
    """Strings this Action and its shipped rubrics define, which reach the
    bundle and SARIF as whole values: zone and secret-kind findings, the
    rules of every rubric shipped in the image, the SARIF rule entries made
    from them, and the Action's own names. The engine hides many of them
    (zone names, rule ids, "GuardSpine") because they look random to it.
    They are public, so a value equal to one of them reveals nothing. This
    is a public-vocabulary exception by whole value, wherever the value
    appears: a path, login or repository rubric value equal to a member
    skips the engine too. It reuses public strings and adds none; a
    repository's own rubric is not in this set and still goes to the engine.
    Read from the modules, not the names main() runs with.
    """
    zones = [*analyzer.DiffAnalyzer.SENSITIVE_PATTERNS, "entropy_secret"]
    kinds = [kind for kind, *_ in secret_detector._STRUCTURAL_BLOCK] + list(_OTHER_SECRET_KINDS)
    findings = [{"id": f"ZONE-{z.upper()}", "rule_id": f"sensitive-{z}", "zone": z,
                 "message": f"Sensitive {z} code modified"} for z in zones]
    findings += [{"id": f"SECRET-{k.upper()}", "rule_id": f"secret-{k}", "zone": "entropy_secret",
                  "message": f"Hardcoded secret detected ({k})"} for k in kinds]
    findings += [{"id": f"AI-{kind}-{i}", "rule_id": "ai-consensus"}
                 for kind in ("CONCERN", "MINORITY", "COMMENT") for i in range(3)]
    findings.append({"id": "AI-COVERAGE", "rule_id": "ai-availability"})
    for path in sorted(set(risk_classifier.RiskClassifier.shipped_rubrics().values())):
        try:
            rules, _ = risk_classifier.RiskClassifier._parse_rubric_file(path)
        except (OSError, ValueError):
            continue  # its strings go to the engine like anyone else's
        findings += [{"id": f"RUBRIC-{r['id']}", "rule_id": r["id"], "message": r["message"],
                      "control_name": r["control_name"], "control_category": r["control_category"]}
                     for r in rules]
    exporter = sarif_exporter.SARIFExporter()
    words = {"guardspine-codeguard", exporter.TOOL_NAME, exporter.SCHEMA_URI, exporter.TOOL_URI}
    for finding in findings:
        words.update(_strings_in(finding))
        words.update(_strings_in(exporter._create_rule(finding)))
    return frozenset(words)


def resolve_existing_file(
    raw: Optional[str],
    bases: list[Path],
    extensions: tuple[str, ...] = ("", ".yaml", ".yml"),
) -> Optional[Path]:
    """Resolve an input path/name to an existing file across base directories."""
    if not raw:
        return None

    candidate = Path(raw)
    roots = [Path(p) for p in bases]
    if candidate.is_absolute():
        roots = [Path(".")]
    elif Path(".") not in roots:
        roots.append(Path("."))

    seen: set[Path] = set()
    for root in roots:
        base = candidate if candidate.is_absolute() else (root / candidate)
        for ext in extensions:
            test = base if (ext == "" or base.suffix) else base.with_suffix(ext)
            resolved = test.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            if resolved.exists():
                return resolved
    return None


def _merge_sensitive_zones(
    base_zones: list[dict[str, Any]],
    extra_zones: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Merge sensitive zones without duplicate zone/file/line entries."""
    merged = list(base_zones or [])
    seen = {
        (
            z.get("zone"),
            z.get("file"),
            z.get("line"),
            z.get("content_preview"),
        )
        for z in merged
    }
    for zone in extra_zones or []:
        key = (
            zone.get("zone"),
            zone.get("file"),
            zone.get("line"),
            zone.get("content_preview"),
        )
        if key in seen:
            continue
        seen.add(key)
        merged.append(zone)
    return merged


def _merge_redaction_counts(
    base: dict[str, int],
    extra: dict[str, int],
) -> dict[str, int]:
    merged = {str(k): int(v) for k, v in (base or {}).items()}
    for key, value in (extra or {}).items():
        merged[str(key)] = merged.get(str(key), 0) + int(value)
    return merged


def _init_sanitization_summary(
    pii_result: Any,
    salt_fingerprint: str,
) -> dict[str, Any]:
    details = pii_result.to_metadata().get("details", {})
    return {
        "engine_name": "pii-shield",
        # Checks the Action ran besides the engine, from each stage's
        # result; a stage where the engine did not run reports none.
        "local_checks": [],
        # Set by the WASM client from installed package metadata; "unknown"
        # only when that metadata is unreadable or the engine never ran
        # (passthrough modes). The old schema_version fallback was an
        # HTTP-response field nothing sets any more, so it always fell
        # through and every summary said "unknown" -- a field that is
        # always "unknown" trains people to ignore the summary.
        "engine_version": str(details.get("engine_version") or "unknown"),
        # Constant on purpose: the "provider_native" branch keyed on
        # mode == "remote", which no result can report since the HTTP
        # client was deleted. The engine's tokens are deterministic HMACs;
        # the checks in local_checks use fixed tokens.
        "method": "deterministic_hmac",
        "token_format": "[HIDDEN:<id>]",
        "salt_fingerprint": salt_fingerprint,
        "redaction_count": 0,
        "redactions_by_type": {},
        "input_hash": pii_result.input_hash,
        "output_hash": pii_result.output_hash,
        "applied_to": [],
        # Per stage: which engine ran ("pii-shield-wasi", or "passthrough"
        # / "none" when nothing redacted) and whether it changed the text.
        # The summary fields above aggregate; this says what happened where.
        "stages": {},
        "status": "none",
    }


def _mark_failed_open(summary: dict[str, Any] | None, stage: str) -> None:
    """Record that a stage failed open (fail_closed off): its output may be unredacted.

    Sticky: a later stage that does redact cannot hide it.
    """
    print(
        f"::warning::PII-Shield redaction failed open for {stage}: "
        "output may contain unredacted content"
    )
    if summary is None:
        return
    if stage not in summary["applied_to"]:
        summary["applied_to"].append(stage)
    # An exception path has no result: nothing ran and nothing changed.
    summary["stages"].setdefault(stage, {"mode": "none", "provider": "none", "text_changed": False})
    summary["method"] = "none"
    summary["status"] = "failed_open"


def _record_sanitization_stage(
    summary: dict[str, Any] | None,
    stage: str,
    result: Any,
) -> dict[str, Any] | None:
    if summary is None:
        return None

    if stage not in summary["applied_to"]:
        summary["applied_to"].append(stage)
    summary["stages"][stage] = {
        "mode": result.mode,
        "provider": result.provider,
        "text_changed": bool(result.changed),
    }

    for check in result.metadata.get("local_checks", []):
        if check not in summary["local_checks"]:
            summary["local_checks"].append(check)

    summary["redaction_count"] += int(max(result.redaction_count, 0))
    summary["redactions_by_type"] = _merge_redaction_counts(
        summary.get("redactions_by_type", {}),
        result.redactions_by_type,
    )
    if result.provider == "passthrough" or "engine_error_type" in result.metadata:
        _mark_failed_open(summary, stage)
    elif summary["status"] == "failed_open":
        pass
    elif result.changed:
        summary["status"] = "sanitized"
    elif summary["status"] == "none" and result.redaction_count > 0:
        summary["status"] = "partial"
    return summary


class _StripAuthOnCrossOriginRedirect(urllib.request.HTTPRedirectHandler):
    """Drop the Authorization header if a redirect crosses origin.

    urllib's default redirect handler re-sends every header -- including the
    Bearer API key -- to the redirect target, even a different host. A
    backend/CDN redirect could therefore forward the production key to an
    arbitrary origin. Same-origin redirects (scheme+host+port unchanged) keep
    working; a cross-origin redirect gets the request WITHOUT the credential.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            def _origin(u):
                s = urllib.parse.urlsplit(u)
                # Normalize the default port so https://h and https://h:443 are
                # the SAME origin (a redirect that only makes the default port
                # explicit must not spuriously strip auth).
                port = s.port or {"https": 443, "http": 80}.get(s.scheme)
                return (s.scheme, s.hostname, port)

            if _origin(req.full_url) != _origin(newurl):
                for store in (getattr(new, "headers", {}), getattr(new, "unredirected_hdrs", {})):
                    for k in [h for h in store if h.lower() == "authorization"]:
                        store.pop(k, None)
        return new


_ORIGIN_SAFE_OPENER = urllib.request.build_opener(_StripAuthOnCrossOriginRedirect)


def _post_to_backend(api_url: str, api_key: str, path: str, payload: dict):
    """POST JSON to the GuardSpine backend.

    Returns the parsed response dict on a 2xx (``{}`` if the body is empty/not
    JSON), or ``None`` on any failure (HTTP error, unreachable, exception).
    Callers get the response so they can check ``verified``; ``None`` is an
    unambiguous "the evidence did not land" signal (see ``_bundle_sync_failed``).
    """
    url = api_url.rstrip("/") + path
    body = json.dumps(payload, default=str).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        resp = _ORIGIN_SAFE_OPENER.open(req, timeout=15)
        raw = resp.read()
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError):
            parsed = {}
        return parsed if isinstance(parsed, dict) else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:200]
        print(f"::warning::GuardSpine backend POST {path} failed ({exc.code}): {detail}")
    except urllib.error.URLError as exc:
        print(f"::warning::GuardSpine backend unreachable ({path}): {exc.reason}")
    except Exception as exc:
        print(f"::warning::GuardSpine backend POST {path} error: {exc}")
    return None


def _bundle_sync_failed(import_result) -> bool:
    """Did the evidence bundle fail to durably land + verify in the backend?

    ``import_result`` is what ``_post_to_backend("/bundles/import", ...)``
    returned. STRICT: only an explicit ``verified: True`` counts as success.
    The backend contract guarantees a 2xx carries ``verified`` (unverified
    imports are rejected 422), so anything else -- ``None``, missing field,
    ``null``, ``0``, ``"false"`` -- means the evidence did not provably land.
    """
    return not (isinstance(import_result, dict) and import_result.get("verified") is True)


def _bundle_is_signed(bundle) -> bool:
    """Does this bundle carry an attestation signature?

    STRICT, and deliberately so: only a non-empty LIST of signatures counts.
    Absent, empty, ``null`` or a truthy non-list all resolve to False, because
    "we cannot tell" must land on the weaker claim rather than the stronger.

    Note this reads the RESULT, not the key. A run that supplied a key which
    then produced no signature is unsigned, and saying otherwise would be the
    exact lie this guards against.
    """
    return bool(isinstance(bundle, dict)
                and isinstance(bundle.get("signatures"), list)
                and bundle["signatures"])


def _attestation_notice(bundle) -> Optional[str]:
    """The GitHub annotation for an unsigned bundle, or None when signed.

    Two tiers exist by design (see BundleGenerator.seal_bundle): the keyless
    ``bundle_hash`` is tamper-evidence anyone can recompute, while a signature
    adds non-repudiation. Both are legitimate; conflating them is not. Emitting
    nothing let an unsigned bundle be uploaded as a 90-day evidence artifact
    while the run said only "Evidence bundle generated".

    Returns None when signed so the annotation stays rare enough to read -- a
    warning on every run trains reviewers to ignore it.
    """
    if _bundle_is_signed(bundle):
        return None
    return (
        "::warning::Evidence bundle is NOT signed: it carries the keyless "
        "bundle_hash (tamper-evidence, recomputable by anyone) but no "
        "attestation signature, so it does not establish non-repudiation. "
        "Set the attestation_key input to sign it."
    )


class RubricUnavailableError(RuntimeError):
    """The configured rubric cannot be resolved from a trusted source.

    Raised rather than returning None so the scan stops instead of silently
    governing with a different policy. See the fail-closed gate in
    tests/test_rubric_resolution_fails_closed.py.
    """

def _base_ref_file(
    workspace: Path, path: str, allow_directory: bool = False,
) -> tuple[Optional[str], Optional[str], list[str], bool]:
    """Read a repository file from the PR base ref, not the checkout.

    Returns (text, ref, failures, refused). A path the base ref does not have
    is "not there": text is None and refused is False, so a caller may try
    another name. An entry that is there but cannot be used (a link, a
    directory, not UTF-8, or a git command that fails for any reason other
    than an unknown ref) sets refused, and the last failure says why.
    `allow_directory` makes a directory count as "not there".
    """
    import subprocess

    base_ref = get_env("GITHUB_BASE_REF")
    if not base_ref:
        return None, None, [], False

    # -c safe.directory: the action runs as root inside its container against
    # a workspace owned by the runner user, so git refuses the repository as
    # "dubious ownership" and every read fails. Verified live on v2.4.0:
    # without this the base-ref lookup returned nothing and the scan fell back
    # to the default pack, which is the failure this whole path exists to
    # prevent. Read-only commands against a checkout the runner already made;
    # nothing further is being trusted.
    git = ["git", "-c", f"safe.directory={workspace}"]
    # UTF-8 with surrogateescape: bytes that are not UTF-8 never raise inside
    # subprocess (a crash on Linux, a silent empty read on Windows); they are
    # caught below and named.
    run = dict(cwd=str(workspace), capture_output=True, text=True, encoding="utf-8",
               errors="surrogateescape", timeout=15)

    failures: list[str] = []
    for ref in (f"origin/{base_ref}", base_ref):
        try:
            entry = subprocess.run([*git, "ls-tree", "-z", ref, "--", path], **run)
        except (OSError, subprocess.SubprocessError) as exc:
            failures.append(f"{ref}: {path}: {exc}")
            return None, None, failures, True
        if entry.returncode != 0:
            failures.append(f"{ref}: {path}: {entry.stderr.strip() or f'exit {entry.returncode}'}")
            if "Not a valid object name" in entry.stderr:
                continue  # this ref is not there
            return None, None, failures, True
        modes = {e.split(" ", 1)[0] for e in entry.stdout.split("\0")
                 if e.endswith(f"\t{path}")}
        if not modes or (allow_directory and modes == {"040000"}):
            failures.append(f"{ref}: {path} is not there")
            continue
        # Only a regular file is read. `git show` on a link prints its target
        # text, and on a directory a listing; neither is a policy.
        if not modes & {"100644", "100755"}:
            failures.append(f"{ref}: {path} is a link; name the file it points to"
                            if "120000" in modes else f"{ref}: {path} is not a file")
            return None, None, failures, True
        try:
            result = subprocess.run([*git, "show", f"{ref}:{path}"], **run)
        except (OSError, subprocess.SubprocessError) as exc:
            failures.append(f"{ref}: {path}: {exc}")
            return None, None, failures, True
        if result.returncode != 0:
            failures.append(f"{ref}: {path}: {result.stderr.strip() or f'exit {result.returncode}'}")
            return None, None, failures, True
        try:
            result.stdout.encode("utf-8")
        except UnicodeEncodeError:
            failures.append(f"{ref}: {path} is not UTF-8 text")
            return None, None, failures, True
        return result.stdout, ref, failures, False
    return None, None, failures, False


def _base_ref_config_packs(workspace: Path) -> list[str]:
    """Read rubric_packs from .guardspine/config.yml AS OF THE BASE REF.

    Governance config must not be PR-controlled. actions/checkout leaves the PR
    head in the workspace, so reading the file from disk would let a PR ship a
    pack that matches nothing, point rubric_packs at it, and be judged by a
    policy it wrote for itself (verified: zero findings on obvious payment code).

    Reads the base ref's copy via git instead. If the base ref is unavailable
    (not a PR, or a shallow clone without it), returns [] -- the scan falls back
    to the workflow's `rubric:` input rather than trusting the PR's copy.
    """
    config_text, ref, failures, _refused = _base_ref_file(workspace, ".guardspine/config.yml")
    if config_text is not None:
        packs = RiskClassifier.parse_config_packs(config_text)
        if packs:
            print(f"Rubric packs (from base ref {ref}): {', '.join(packs)}")
        return packs
    if not get_env("GITHUB_BASE_REF"):
        return []  # not a pull_request event; nothing to compare against

    # Say WHY it failed. The first version of this warning did not, so a git
    # ownership refusal was indistinguishable from a repo that has no config.
    print(
        "::warning::Could not read .guardspine/config.yml from the base ref; "
        "ignoring rubric_packs (the PR's own copy is not trusted). "
        + " | ".join(failures)
    )
    return []


def _trusted_rubric_path(
    workspace: Path, rubric: str, rubrics_dir: Optional[Path] = None, kind: str = "Rubric",
    search_dirs: tuple[Path, ...] = (),
) -> Optional[Path]:
    """Resolve a rubric or policy file from the base ref on PRs, otherwise from
    the workspace. `kind` names the file in the refusal. On PRs, `search_dirs`
    are tried first, and every candidate is a path inside the repository,
    worked out from the name alone and looked up on the base ref: files and
    links in the checkout play no part."""
    if not get_env("GITHUB_BASE_REF"):
        bases = [workspace]
        if rubrics_dir:
            bases.append(rubrics_dir)
        return resolve_existing_file(rubric, bases=bases, extensions=("", ".yaml", ".yml"))

    workspace = workspace.resolve()
    candidate = Path(rubric)
    roots = [*search_dirs, workspace]
    if rubrics_dir:
        rubrics_dir = Path(rubrics_dir)
        roots.append(rubrics_dir if rubrics_dir.is_absolute() else workspace / rubrics_dir)
    if candidate.is_absolute():
        roots = [Path(".")]

    failures: list[str] = []
    seen: set[Path] = set()
    for root in roots:
        base = candidate if candidate.is_absolute() else root / candidate
        for ext in ("", ".yaml", ".yml"):
            path = base if (not ext or base.suffix) else base.with_suffix(ext)
            path = Path(os.path.normpath(path))
            if path in seen:
                continue
            seen.add(path)
            try:
                repo_path = path.relative_to(workspace).as_posix()
            except ValueError:
                continue  # external files cannot be a PR's governing policy
            # A directory at the bare name (a repository with rubrics/ naming
            # a rubric "rubrics") is passed over so the .yaml and .yml forms
            # are tried; anything else there but unusable stops the search.
            text, _ref, read_failures, refused = _base_ref_file(
                workspace, repo_path, allow_directory=not ext and not base.suffix)
            if refused:
                raise RubricUnavailableError(
                    f"{kind} '{rubric}' cannot govern this scan: {read_failures[-1]}. "
                    "No other file is used in its place."
                )
            if text is None:
                failures.extend(f"{repo_path} ({failure})" for failure in read_failures)
                continue

            import atexit
            import tempfile

            with tempfile.NamedTemporaryFile(
                mode="w", suffix=path.suffix or ".yaml", delete=False, encoding="utf-8",
            ) as trusted_file:
                trusted_file.write(text)
            trusted_path = Path(trusted_file.name)
            atexit.register(trusted_path.unlink, missing_ok=True)
            return trusted_path

    raise RubricUnavailableError(
        f"{kind} '{rubric}' is not available from the base ref, so it "
        "cannot govern this scan. Refusing the PR's copy is deliberate: a "
        "pull request must not supply the policy that reviews it. "
        f"Fix: merge the {kind.lower()} file inside the repository into the "
        "branch the pull request targets first, then it governs every later PR "
        "into that branch -- governance changes by being merged, the same rule "
        "the rubric_packs list already follows. "
        + " | ".join(failures)
    )


# The repository directories RiskClassifier._builtin_dir_candidates searches,
# in its order (tests/test_policy_files_from_base_ref.py keeps them in step).
_REPO_RUBRIC_DIRS = ("rubrics/builtin", ".guardspine/rubrics/builtin", ".codeguard/rubrics/builtin")


def _governing_rubric_path(
    workspace: Path, rubric: str, rubrics_dir: Optional[Path] = None,
) -> Optional[Path]:
    """Return the single trusted rubric path that governs this scan."""
    workspace = workspace.resolve()

    # A pack that SHIPS in the image is not repo content, so the base ref has
    # nothing to say about it -- resolve it by NAME, before any git read.
    #
    # This used to be inferred by discovering the name and then checking the
    # discovered path against the shipped set. That works only while discovery
    # succeeds; when it does not (packaging hiccup, or a stubbed classifier),
    # a shipped name fell through to the base-ref path. Harmless while that
    # path degraded to `default`; fatal once it raises. CI caught exactly this:
    # `default` failing with "not a git repository" on a workspace that is not
    # a repo. The most common rubric in the product must not depend on a git
    # read to resolve.
    shipped = RiskClassifier.shipped_rubrics()
    if rubric in shipped:
        return shipped[rubric]

    if get_env("GITHUB_BASE_REF"):
        # The repository's rubric directories, looked up on the base ref by
        # name rather than discovered in the checkout.
        repo_dirs = tuple(workspace / d for d in _REPO_RUBRIC_DIRS)
        return _trusted_rubric_path(workspace, rubric, rubrics_dir, search_dirs=repo_dirs)

    discovered = RiskClassifier.discover_builtin_rubrics(workspace)
    path = discovered.get(rubric)
    if path:
        path = path.resolve()
        shipped_paths = {p.resolve() for p in RiskClassifier.shipped_rubrics().values()}
        if path in shipped_paths:
            return path
        return _trusted_rubric_path(workspace, str(path), rubrics_dir)
    return _trusted_rubric_path(workspace, rubric, rubrics_dir)


def main():
    """Main entrypoint for the action."""
    # Parse inputs from environment (set by GitHub Actions)
    risk_threshold = get_env("INPUT_RISK_THRESHOLD", "L3")
    if risk_threshold not in ("L0", "L1", "L2", "L3", "L4"):
        print(f"::error::Invalid risk_threshold '{risk_threshold}'. Must be one of: L0, L1, L2, L3, L4")
        sys.exit(1)
    # "" = unset -> the repo's .guardspine/config.yml rubric_packs list applies.
    # Any explicit value (including "default") overrides that list. Resolved to
    # "default" only after the distinction has been captured.
    rubric_input = get_env("INPUT_RUBRIC", "").strip()
    rubric_explicit = bool(rubric_input)
    rubric = rubric_input or "default"
    github_token = get_env("INPUT_GITHUB_TOKEN")
    post_comment = parse_bool(get_env("INPUT_POST_COMMENT", "true"))
    generate_bundle = parse_bool(get_env("INPUT_GENERATE_BUNDLE", "true"))
    upload_sarif = parse_bool(get_env("INPUT_UPLOAD_SARIF", "false"))
    fail_on_high_risk = parse_bool(get_env("INPUT_FAIL_ON_HIGH_RISK", "false"))
    # Default true: a swallowed dashboard-sync failure means the governance
    # record does not exist, so the run must not exit green (see final gate).
    fail_on_dashboard_sync_error = parse_bool(get_env("INPUT_FAIL_ON_DASHBOARD_SYNC_ERROR", "true"))
    dashboard_sync_failed = False

    # Optional AI API keys
    openai_key = get_env("INPUT_OPENAI_API_KEY") or get_env("OPENAI_API_KEY")
    anthropic_key = get_env("INPUT_ANTHROPIC_API_KEY") or get_env("ANTHROPIC_API_KEY")
    openrouter_key = get_env("INPUT_OPENROUTER_API_KEY") or get_env("OPENROUTER_API_KEY")
    openrouter_model = get_env("INPUT_OPENROUTER_MODEL", "anthropic/claude-sonnet-4.5")
    concentrate_key = get_env("INPUT_CONCENTRATE_API_KEY") or get_env("CONCENTRATE_API_KEY")

    # Ollama for local/on-prem AI (no API key needed)
    ollama_host = get_env("INPUT_OLLAMA_HOST") or get_env("OLLAMA_HOST")
    ollama_model = get_env("INPUT_OLLAMA_MODEL", "llama3.3")

    # Multi-model configuration for tier-based review
    model_1 = get_env("INPUT_MODEL_1")  # Used for L1+
    model_2 = get_env("INPUT_MODEL_2")  # Used for L2+
    model_3 = get_env("INPUT_MODEL_3")  # Used for L3+
    ai_review = parse_bool(get_env("INPUT_AI_REVIEW", "false"))

    # Deliberation (multi-round cross-checking)
    deliberate = parse_bool(get_env("INPUT_DELIBERATE", "false"))

    # PII-Shield integration (privacy-preserving AI review input)
    pii_shield_enabled = parse_bool(get_env("INPUT_PII_SHIELD_ENABLED", "false"))
    pii_shield_mode = get_env("INPUT_PII_SHIELD_MODE", "auto")
    pii_shield_endpoint = get_env("INPUT_PII_SHIELD_ENDPOINT")
    pii_shield_api_key = get_env("INPUT_PII_SHIELD_API_KEY") or get_env("PII_SHIELD_API_KEY")
    pii_shield_timeout = parse_float(get_env("INPUT_PII_SHIELD_TIMEOUT", "5"), 5.0)
    pii_shield_fail_closed = parse_bool(get_env("INPUT_PII_SHIELD_FAIL_CLOSED", "true"))
    pii_shield_salt_fingerprint = get_env("INPUT_PII_SHIELD_SALT_FINGERPRINT", "sha256:00000000")
    pii_shield_sanitize_comments = parse_bool(get_env("INPUT_PII_SHIELD_SANITIZE_COMMENTS", "true"))
    pii_shield_sanitize_bundle = parse_bool(get_env("INPUT_PII_SHIELD_SANITIZE_BUNDLE", "true"))
    pii_shield_sanitize_sarif = parse_bool(get_env("INPUT_PII_SHIELD_SANITIZE_SARIF", "true"))
    # Read but no longer forwarded anywhere. The old code exported this as
    # an environment variable for the engine; in pii-shield-wasi 2.1.1 that
    # variable is ignored when it parses and terminates the WASM runtime
    # when it does not (measured) -- so exporting it turned a config typo
    # into a total redaction outage. The client warns that it is ignored.
    pii_safe_regex_list = get_env("INPUT_PII_SAFE_REGEX_LIST")
    pii_client = PIIShieldClient(
        enabled=pii_shield_enabled,
        mode=pii_shield_mode,
        endpoint=pii_shield_endpoint,
        api_key=pii_shield_api_key,
        timeout_seconds=pii_shield_timeout,
        fail_closed=pii_shield_fail_closed,
        salt_fingerprint=pii_shield_salt_fingerprint,
        safe_regex_list=pii_safe_regex_list,
    )

    # Auto-merge
    auto_merge = parse_bool(get_env("INPUT_AUTO_MERGE", "false"))
    auto_merge_method = get_env("INPUT_AUTO_MERGE_METHOD", "squash")

    # GuardSpine backend integration (dashboard sync + Slack alerts)
    guardspine_api_url = get_env("INPUT_GUARDSPINE_API_URL")
    guardspine_api_key = get_env("INPUT_GUARDSPINE_API_KEY")

    # Decision policy
    decision_policy_raw = get_env("INPUT_DECISION_POLICY", "standard")

    # Policy and rubric locations
    workspace = Path(get_env("GITHUB_WORKSPACE", ".")).resolve()
    rubrics_dir = resolve_path(get_env("INPUT_RUBRICS_DIR", ".guardspine/rubrics"), workspace)
    risk_policy_raw = get_env("INPUT_RISK_POLICY")
    bundle_dir = resolve_path(get_env("INPUT_BUNDLE_DIR", ".guardspine/bundles"), workspace) or (workspace / ".guardspine" / "bundles")

    # Load event data
    with open(get_env("GITHUB_EVENT_PATH")) as f:
        event = json.load(f)

    # GITHUB_BASE_REF is only set on pull_request and pull_request_target
    # events, and it is what keeps a PR from supplying its own rubric or policy.
    # Any other event that carries a pull request (pull_request_review,
    # pull_request_review_comment) takes the base ref from the event before any
    # rubric or policy is resolved. Never override the runner's value.
    is_review_event = get_env("GITHUB_EVENT_NAME") == "pull_request_review"
    event_pr = event.get("pull_request", {})
    event_base_ref = event_pr.get("base", {}).get("ref")
    if event_base_ref and not get_env("GITHUB_BASE_REF"):
        os.environ["GITHUB_BASE_REF"] = event_base_ref
    if is_review_event and not get_env("GITHUB_BASE_REF"):
        print("::error::pull_request_review event has no base ref; refusing to trust "
              "the checkout's rubric and policy files")
        sys.exit(1)
    # With no base ref, nothing in the repository can govern a pull request:
    # only the shipped rubrics and profiles may.
    if event_pr and not get_env("GITHUB_BASE_REF"):
        named = [name for name, from_repo in (
            (risk_policy_raw, True),
            (decision_policy_raw, decision_policy_raw not in PROFILE_NAMES),
            (rubric, rubric not in RiskClassifier.shipped_rubrics()),
        ) if name and from_repo]
        if named:
            print("::error::The event carries a pull request but no base ref; refusing "
                  f"to trust the checkout's rubric and policy files ({', '.join(named)})")
            sys.exit(1)

    # Policy files the workflow names are read like rubrics: from the base ref
    # on pull requests (refused if not there), from the workspace otherwise.
    risk_policy_path = None
    if risk_policy_raw:
        risk_policy_path = _trusted_rubric_path(workspace, risk_policy_raw, kind="Risk policy")
        if not risk_policy_path:
            print(f"::error::Risk policy file not found: {resolve_path(risk_policy_raw, workspace)}")
            sys.exit(1)

    decision_policy = decision_policy_raw
    if decision_policy_raw not in PROFILE_NAMES:
        resolved_policy = _trusted_rubric_path(workspace, decision_policy_raw, kind="Decision policy")
        if not resolved_policy:
            print(f"::error::Decision policy file not found: {decision_policy_raw}")
            sys.exit(1)
        decision_policy = str(resolved_policy)

    # On a pull request an unresolvable rubric raises RubricUnavailableError
    # (caught at the boundary below) instead of returning None, so there is no
    # longer a "fall back to default" branch here -- governing with a policy
    # the config did not name is the defect that change removed.
    rubric_path = _governing_rubric_path(workspace, rubric, rubrics_dir)
    if not rubric_path and rubric not in RiskClassifier.builtin_names(workspace):
        print(f"::error::Rubric file not found: {rubric}")
        sys.exit(1)

    # GitHub context
    github_repository = get_env("GITHUB_REPOSITORY")
    github_sha = get_env("GITHUB_SHA")
    github_ref = get_env("GITHUB_REF")

    if not github_token:
        print("::error::GitHub token is required")
        sys.exit(1)

    # Get PR number
    pr_number = event.get("pull_request", {}).get("number")
    if not pr_number:
        if os.environ.get("STUB_DIFF_PATH"):
            pr_number = event.get("number", 1)
        else:
            print("::notice::Not a pull request event, skipping analysis")
            sys.exit(0)

    print(f"::group::GuardSpine CodeGuard Analysis")
    print(f"Repository: {github_repository}")
    print(f"PR: #{pr_number}")
    print(f"Risk threshold: {risk_threshold}")
    print(f"Rubric: {rubric}")
    print("::endgroup::")

    # Initialize GitHub client
    gh = Github(auth=Auth.Token(github_token))
    repo = gh.get_repo(github_repository)
    pr = repo.get_pull(pr_number)
    # Approvals only count for the commit this run analyzes. Captured before the
    # diff is fetched and rechecked after the reviews are read.
    analyzed_head = event_pr.get("head", {}).get("sha") or pr.head.sha

    # Get diff
    print("::group::Fetching PR diff")
    raw_diff_content = fetch_pr_diff(pr)
    diff_content_for_ai = raw_diff_content
    pii_shield_result = None
    sanitization_summary: dict[str, Any] | None = None
    print(f"Diff size: {len(raw_diff_content)} bytes")

    if pii_shield_enabled:
        try:
            pii_shield_result = pii_client.sanitize_diff(raw_diff_content)
            diff_content_for_ai = pii_shield_result.sanitized_text
            sanitization_summary = _init_sanitization_summary(
                pii_shield_result,
                pii_shield_salt_fingerprint,
            )
            sanitization_summary = _record_sanitization_stage(
                sanitization_summary,
                "ai_prompt",
                pii_shield_result,
            )
            if pii_shield_result.changed:
                print(
                    f"::notice::PII-Shield redacted {pii_shield_result.redaction_count} "
                    f"match(es) for AI review input"
                )
            elif (pii_shield_result.provider != "passthrough"
                  and "engine_error_type" not in pii_shield_result.metadata):
                print("::notice::PII-Shield enabled; no redactable content detected")
        except PIIShieldError as exc:
            print(f"::error::PII-Shield failed in fail-closed mode: {exc}")
            sys.exit(1)
        except Exception as exc:
            print(f"::error::Unexpected PII-Shield error: {exc}")
            sys.exit(1)
    print("::endgroup::")

    # Load the governance rubric BEFORE the review. Constructing the
    # classifier needs no analysis -- only classify() does -- and the reviewers
    # have to be shown the packs it resolves, so there is exactly one pack list
    # behind both halves of the verdict.
    print("::group::Loading rubric")
    if not workspace.exists():
        print("::error::GITHUB_WORKSPACE is not set - cannot locate repository root for rubric loading")
        sys.exit(1)
    try:
        classifier = RiskClassifier(
            rubric=rubric,
            rubric_path=rubric_path,
            policy_path=risk_policy_path,
            repo_root=workspace,
            rubric_explicit=rubric_explicit,
            config_packs=_base_ref_config_packs(workspace),
        )
    except Exception as exc:
        print(f"::error::Failed to load rubric/policy: {exc}")
        sys.exit(1)
    print("::endgroup::")

    # Analyze diff
    print("::group::Analyzing changes")
    analyzer = DiffAnalyzer(
        openai_key=openai_key,
        anthropic_key=anthropic_key,
        openrouter_key=openrouter_key,
        openrouter_model=openrouter_model,
        ollama_host=ollama_host,
        ollama_model=ollama_model,
        model_1=model_1,
        model_2=model_2,
        model_3=model_3,
        ai_review=ai_review,
        concentrate_key=concentrate_key,
    )
    # Log AI configuration for diagnostics
    print(f"AI review enabled: {ai_review}")
    configured_models = getattr(analyzer, "models", [])
    print(f"AI providers configured: {len(configured_models)}")
    for provider, model in configured_models:
        print(f"  - {provider}/{model}")
    for skipped in getattr(analyzer, "models_skipped", []) or []:
        print(f"::warning::AI review skipped for {skipped['provider']}/{skipped['model']}: "
              f"{skipped['reason']}")
    if not configured_models:
        print("::warning::No AI providers configured (no API keys found)")

    analysis = analyzer.analyze(
        raw_diff_content,
        rubric=rubric,
        deliberate=deliberate,
        ai_diff_content=diff_content_for_ai,
        # The reviewers see the controls, not just the rubric's name. Taken
        # from the classifier so the models and the regex evaluator are shown
        # the SAME rules -- these are the packs it actually loaded, from the
        # base ref, so a PR cannot rewrite what its reviewers are told to
        # look for any more than it can rewrite what the evaluator enforces.
        rubric_packs=classifier.rubric_prompt_packs(),
    )
    analysis["raw_diff_hash"] = analysis.get("diff_hash", "")
    analysis["ai_diff_hash"] = (
        f"sha256:{hashlib.sha256(diff_content_for_ai.encode('utf-8')).hexdigest()}"
    )
    if pii_shield_result:
        analysis["pii_shield"] = pii_shield_result.to_metadata()
        analysis["sensitive_zones"] = _merge_sensitive_zones(
            analysis.get("sensitive_zones", []),
            pii_shield_result.to_sensitive_zones(),
        )
        if sanitization_summary:
            analysis["sanitization"] = copy.deepcopy(sanitization_summary)
    else:
        analysis["pii_shield"] = {"enabled": False}
    print(f"Files changed: {analysis['files_changed']}")
    print(f"Lines added: {analysis['lines_added']}")
    print(f"Lines removed: {analysis['lines_removed']}")

    # Log AI review results
    mmr = analysis.get("multi_model_review") or {}
    model_errors = mmr.get("model_errors", [])
    tier_from_analysis = analysis.get("preliminary_tier", "?")
    print(f"Preliminary tier: {tier_from_analysis}")
    # One place that states requested/used/failed together, so the numbers
    # reconcile instead of inviting a subtraction across two denominators.
    for line in format_review_diagnostics(len(configured_models), mmr):
        print(line)
    if model_errors:
        for err in model_errors:
            print(f"::warning::AI model error: {err}")
    reason = mmr.get("reason")
    if reason:
        print(f"AI review note: {reason}")
    print("::endgroup::")

    # Classify risk
    print("::group::Classifying risk")
    risk_result = classifier.classify(analysis)
    risk_tier = risk_result["risk_tier"]
    risk_drivers = risk_result["risk_drivers"]
    findings = risk_result["findings"]

    print(f"Risk tier: {risk_tier}")
    print(f"Top drivers: {json.dumps(risk_drivers[:3], indent=2)}")
    print(f"Findings: {len(findings)}")
    print("::endgroup::")

    # Risk threshold context
    tier_order = ["L0", "L1", "L2", "L3", "L4"]
    threshold_index = tier_order.index(risk_threshold)
    risk_index = tier_order.index(risk_tier)
    tier_exceeds_threshold = risk_index >= threshold_index

    # --- Decision Engine ---
    print("::group::Running Decision Engine")
    audit_findings = _map_findings(findings)
    engine = DecisionEngine(decision_policy)
    decision_packet = engine.decide(audit_findings)
    requires_approval = tier_exceeds_threshold or decision_packet.decision != "merge"
    review_gate_reason = None
    if tier_exceeds_threshold and decision_packet.decision == "merge":
        review_gate_reason = (
            f"Risk tier {risk_tier} exceeds threshold {risk_threshold}. Human review required."
        )

    decision_packet.risk_tier = risk_tier
    decision_packet.threshold = risk_threshold
    decision_packet.requires_approval = requires_approval
    decision_packet.review_gate_reason = review_gate_reason
    final_decision = decision_packet.effective_decision
    synthetic_conditions = 1 if review_gate_reason else 0
    risk_result["requires_approval"] = requires_approval
    risk_result["decision"] = final_decision
    if review_gate_reason:
        risk_result["review_gate_reason"] = review_gate_reason

    decision_card_md = render_decision_card(decision_packet)
    print(f"Decision: {final_decision}")
    print(f"Hard blocks: {len(decision_packet.hard_blocks)}")
    print(f"Conditions: {len(decision_packet.conditions) + synthetic_conditions}")
    print(f"Advisory: {len(decision_packet.advisory)}")
    print("::endgroup::")

    # Set outputs
    set_output("risk_tier", risk_tier)
    set_output("risk_drivers", json.dumps(risk_drivers))
    # Policy findings only, which is what action.yml has always documented this
    # as and what consumers gate on. The availability record is not a policy
    # finding -- it says a reviewer was missing, not that the code is wrong --
    # and counting it here silently flipped `findings_count > 0` for every
    # customer during a provider outage. It travels in the log, the PR comment
    # and the bundle instead.
    set_output("findings_count", str(len([f for f in findings if is_policy_finding(f)])))
    set_output("requires_approval", str(requires_approval).lower())
    set_output("decision", final_decision)
    set_output("verdict", map_decision_to_verdict(final_decision))

    # Multi-model outputs
    models_used = analysis.get("models_used", 0)
    consensus_risk = analysis.get("consensus_risk", "")
    agreement_score = analysis.get("agreement_score", 0.0)
    set_output("models_used", str(models_used))
    set_output("consensus_risk", consensus_risk)
    set_output("agreement_score", str(agreement_score))

    # Post PR comment (Decision Card replaces old Diff Postcard)
    if post_comment:
        print("::group::Posting PR comment")
        commenter = PRCommenter(gh, repo, pr)
        comment_body = decision_card_md
        if pii_shield_enabled and pii_shield_sanitize_comments:
            try:
                comment_result = pii_client.sanitize_text(
                    decision_card_md,
                    input_format="markdown",
                    include_findings=False,
                    purpose="pr_comment",
                )
                sanitization_summary = _record_sanitization_stage(
                    sanitization_summary,
                    "pr_comment",
                    comment_result,
                )
                comment_body = comment_result.sanitized_text
                if comment_result.changed:
                    print(
                        f"::notice::PII-Shield redacted {comment_result.redaction_count} "
                        f"match(es) in PR comment body"
                    )
            except PIIShieldError as exc:
                print(f"::error::PII-Shield failed while sanitizing PR comment: {exc}")
                sys.exit(1)
            except Exception as exc:
                print(f"::warning::PII-Shield error in comment sanitization: {exc}")
                if pii_shield_fail_closed:
                    sys.exit(1)
                _mark_failed_open(sanitization_summary, "pr_comment")
        if not ai_review:
            comment_body += (
                "\n\n> AI review is off (`ai_review: false`), so this card reflects "
                "the rule-based assessment only."
            )
        try:
            commenter.post_decision_card(comment_body, analysis.get("review_coverage"))
            print("Decision Card posted")
        except Exception as exc:
            print(f"::warning::Failed to post PR comment (check GITHUB_TOKEN permissions): {exc}")
            print("::warning::Ensure workflow has 'permissions: pull-requests: write'")
        print("::endgroup::")

    # SARIF before the bundle: its redaction outcome belongs in the bundle's
    # sanitization block, which is final once the bundle is sealed.
    # The SAME predicate the exporter uses. Gating on `findings` meant an
    # availability-only set still generated a SARIF document that the
    # exporter then emptied, uploading zero results with
    # executionSuccessful true -- how code scanning is told to close
    # existing alerts. A reviewer outage must not close a customer's alerts.
    sarif_findings = [f for f in findings if is_policy_finding(f)]
    if upload_sarif and sarif_findings:
        print("::group::Generating SARIF report")
        exporter = SARIFExporter()
        sarif = exporter.export(findings, github_repository, github_sha)
        if pii_shield_enabled and pii_shield_sanitize_sarif:
            try:
                # The end time comes from the clock, and a hidden one is not a
                # valid timestamp. Fingerprints are hashed from the path and
                # message, so they still go to the engine.
                end_times = {i.get("endTimeUtc") for run in sarif.get("runs", [])
                             for i in run.get("invocations", [])} - {None}
                # As exporter.export builds it, from the runner's own setting.
                repository_uri = f"https://github.com/{github_repository}"
                sarif, sarif_result = pii_client.sanitize_json_document(
                    sarif,
                    purpose="sarif",
                    keep=own_strings() | end_times | {repository_uri},
                )
                sanitization_summary = _record_sanitization_stage(
                    sanitization_summary,
                    "sarif",
                    sarif_result,
                )
                if sarif_result.changed:
                    print(
                        f"::notice::PII-Shield redacted {sarif_result.redaction_count} "
                        f"match(es) in SARIF output"
                    )
            except PIIShieldError as exc:
                print(f"::error::PII-Shield failed while sanitizing SARIF output: {exc}")
                sys.exit(1)
            except Exception as exc:
                print(f"::warning::PII-Shield error in SARIF sanitization: {exc}")
                if pii_shield_fail_closed:
                    sys.exit(1)
                _mark_failed_open(sanitization_summary, "sarif")
        sarif_path = workspace / "guardspine-results.sarif"
        refuse_linked_output(sarif_path, workspace)

        with open(sarif_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)
            f.write("\n")

        print(f"SARIF saved: {sarif_path}")
        print("::endgroup::")

    # Generate evidence bundle
    bundle_path = None
    if generate_bundle:
        print("::group::Generating evidence bundle")
        generator = BundleGenerator()
        # Optional anti-forgery signing key (PEM). When set, bundles are signed so
        # auditors can verify offline against the producer's trusted public key.
        # Unset -> bundles are unsigned (integrity tier only). No HMAC fallback:
        # a bad key fails loud rather than silently producing a non-anti-forgery MAC.
        attestation_key = (get_env("INPUT_ATTESTATION_KEY", "")
                           or os.environ.get("GUARDSPINE_ATTESTATION_KEY", "")) or None
        # Overrides the emitted signature.public_key_id (default: a fingerprint
        # of the DER-encoded public key). Set this when the verifier (e.g. the
        # GuardSpine backend) trusts a fixed, pre-configured key_id string
        # instead -- see BundleGenerator._sign_bundle for the exact contract.
        attestation_key_id = get_env("INPUT_ATTESTATION_KEY_ID", "") or None
        # Extra entropy folded into the bundle_id seed only (commit_sha/context
        # stay real everywhere else). Plain env var, not a formal action input,
        # the same way STUB_DIFF_PATH/PYTHONPATH are CI-only hooks -- a run with
        # no real PR (e.g. workflow_dispatch) otherwise always resolves the same
        # repository/pr_number/commit_sha, so every run mints the identical
        # bundle_id and a backend that rejects duplicate imports (409) refuses
        # every run after the first. See BundleGenerator._generate_bundle_id.
        bundle_id_nonce = os.environ.get("GUARDSPINE_BUNDLE_NONCE", "")
        approvals, human_review_status = collect_human_approvals(
            repo, pr_number, analyzed_head, raw_diff_content,
        )
        # Same commit, new review: without these the bundle_id repeats and a
        # backend that rejects duplicates refuses the record. A PR run with no
        # approvals keeps its old bundle_id.
        review_run = ":".join(str(part) for part in (
            event.get("review", {}).get("id"),
            get_env("GITHUB_RUN_ID"),
            get_env("GITHUB_RUN_ATTEMPT"),
        ) if part) if is_review_event else ""
        approval_ids = ",".join(sorted(str(a["review_id"]) for a in approvals))
        bundle_id_nonce = "/".join(part for part in (
            bundle_id_nonce,
            f"review:{review_run}" if review_run else "",
            f"approvals:{approval_ids}" if approval_ids else "",
        ) if part)
        if sanitization_summary:
            analysis["sanitization"] = copy.deepcopy(sanitization_summary)
        bundle = generator.create_bundle(
            pr=pr,
            analysis=analysis,
            risk_result=risk_result,
            repository=github_repository,
            commit_sha=github_sha,
            attestation_key=attestation_key,
            attestation_key_id=attestation_key_id,
            id_nonce=bundle_id_nonce,
            governance=build_governance_record(classifier, rubric_input=rubric),
            approvals=approvals,
            human_review={"status": human_review_status, "analyzed_head": analyzed_head},
        )

        if pii_shield_enabled and pii_shield_sanitize_bundle:
            try:
                unsanitized_bundle = bundle
                bundle, bundle_result = pii_client.sanitize_json_document(
                    bundle,
                    purpose="evidence_bundle",
                    keep=own_strings(),
                )
                _restore_approval_records(bundle, unsanitized_bundle)
                _restore_redaction_records(bundle, unsanitized_bundle)
                sanitization_summary = _record_sanitization_stage(
                    sanitization_summary,
                    "evidence_bundle",
                    bundle_result,
                )
                if bundle_result.changed:
                    print(
                        f"::notice::PII-Shield redacted {bundle_result.redaction_count} "
                        f"match(es) in evidence bundle"
                    )
            except PIIShieldError as exc:
                print(f"::error::PII-Shield failed while sanitizing evidence bundle: {exc}")
                sys.exit(1)
            except Exception as exc:
                print(f"::warning::PII-Shield error in bundle sanitization: {exc}")
                if pii_shield_fail_closed:
                    sys.exit(1)
                _mark_failed_open(sanitization_summary, "evidence_bundle")

        # Every stage has run (SARIF included), so this is the final summary.
        # The analysis event keeps its own snapshot, taken when it was built.
        if sanitization_summary:
            bundle["sanitization"] = copy.deepcopy(sanitization_summary)
            if isinstance(bundle.get("analysis_snapshot"), dict):
                bundle["analysis_snapshot"]["sanitization"] = copy.deepcopy(sanitization_summary)

        # The bundle was mutated after create_bundle stamped it (sanitization +
        # optional PII redaction above); re-seal so the event chain, items,
        # proof and bundle_hash match the FINAL saved bytes -- and RE-SIGN with
        # the same key so a signed artifact stays signed (seal_bundle refuses
        # to silently drop a signature).
        generator.seal_bundle(bundle, attestation_key=attestation_key, attestation_key_id=attestation_key_id)

        # Save bundle
        bundle_path = bundle_dir / f"bundle-pr{pr_number}-{github_sha[:7]}.json"
        refuse_linked_output(bundle_path, workspace)
        bundle_dir.mkdir(parents=True, exist_ok=True)

        with open(bundle_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(bundle, f, indent=2, sort_keys=True, ensure_ascii=False, default=str)
            f.write("\n")

        # Output path relative to workspace so upload-artifact (which runs
        # outside the Docker container) can resolve it against the host
        # workspace directory.  Absolute container paths like
        # /github/workspace/... don't exist on the host.
        try:
            relative_bundle = bundle_path.relative_to(workspace)
        except ValueError:
            relative_bundle = bundle_path
        set_output("bundle_path", str(relative_bundle))
        set_output("bundle_id", bundle.get("bundle_id", ""))
        # Published so a workflow can BRANCH on the attestation tier; a log line
        # alone cannot be gated on, and the bundle is uploaded as a 90-day
        # artifact either way.
        set_output("bundle_signed", "true" if _bundle_is_signed(bundle) else "false")
        print(f"Bundle saved: {relative_bundle}")
        print(f"Bundle ID: {bundle['bundle_id']}")
        attestation_notice = _attestation_notice(bundle)
        if attestation_notice:
            print(attestation_notice)
        print("guardspine_api_url: ", guardspine_api_url)
        print("guardspine_api_key set: ", guardspine_api_key and len(guardspine_api_key))
        # Sync bundle to GuardSpine dashboard
        if guardspine_api_url and guardspine_api_key:
            import_result = _post_to_backend(guardspine_api_url, guardspine_api_key, "/bundles/import", bundle)
            if _bundle_sync_failed(import_result):
                dashboard_sync_failed = True
                print("::warning::Bundle saved locally but dashboard sync failed")
            else:
                print(f"Bundle synced to GuardSpine dashboard")
        elif guardspine_api_url or guardspine_api_key:
            # Exactly one of url/key set: sync was intended but cannot happen.
            # A silent skip here would defeat fail_on_dashboard_sync_error.
            dashboard_sync_failed = True
            print("::warning::GuardSpine sync misconfigured: set BOTH guardspine_api_url and guardspine_api_key")

        print("::endgroup::")

        # Upload as artifact
        print(f"::notice::Evidence bundle generated: {relative_bundle}")

    # Sync approval record to GuardSpine backend (triggers Slack + escalation)
    if guardspine_api_url and guardspine_api_key and generate_bundle and bundle_path:
        approval_payload = {
            "repository": github_repository,
            "pr_number": pr_number,
            "commit_sha": github_sha,
            "risk_tier": risk_tier,
            "decision": final_decision,
            "bundle_id": bundle.get("bundle_id", ""),
            "findings_count": len(findings) if findings else 0,
            "hard_blocks": len(decision_packet.hard_blocks),
            "conditions": (
                len(decision_packet.conditions) + synthetic_conditions
                if hasattr(decision_packet, "conditions")
                else synthetic_conditions
            ),
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        if _post_to_backend(guardspine_api_url, guardspine_api_key, "/approvals", approval_payload) is not None:
            print("Approval record synced to GuardSpine")

    # Determine exit status (decision engine is authoritative)
    if final_decision == "block":
        print(f"::error::Decision Engine: BLOCKED ({len(decision_packet.hard_blocks)} provable failures)")
        print(f"::error file=GUARDSPINE::Merge blocked by {len(decision_packet.hard_blocks)} provable finding(s).")
        sys.exit(1)
    elif final_decision == "merge-with-conditions":
        print(
            f"::warning::Decision Engine: CONDITIONAL "
            f"({len(decision_packet.conditions) + synthetic_conditions} reviewer action(s) required)"
        )
        if fail_on_high_risk:
            sys.exit(1)
    else:
        print(f"::notice::Decision Engine: MERGE - clean to merge (risk tier {risk_tier})")
        if auto_merge and is_review_event:
            # A review run only records the approval. It must not start merging
            # PRs that the pull_request run couldn't.
            print("::notice::Skipping auto-merge: pull_request_review run")
        elif auto_merge and risk_tier != "L4":
            if fail_on_dashboard_sync_error and dashboard_sync_failed:
                # Do not merge a PR whose governance record never landed; the
                # fatal gate below will fail this run.
                print("::warning::Skipping auto-merge: dashboard sync failed")
            else:
                bundle_id = bundle["bundle_id"] if generate_bundle and bundle_path else "none"
                _auto_merge(pr, auto_merge_method, risk_tier, bundle_id)

    # Evidence must durably land. A swallowed sync failure means the governance
    # record does not exist, so a would-be-green run must fail instead (a block
    # already exited 1 above with its own message). Escape hatch:
    # fail_on_dashboard_sync_error: false.
    if fail_on_dashboard_sync_error and dashboard_sync_failed:
        print(
            "::error::GuardSpine dashboard sync failed; the evidence bundle was not "
            "recorded (see warnings above). Set fail_on_dashboard_sync_error: false "
            "to make dashboard sync non-fatal."
        )
        sys.exit(1)

    sys.exit(0)


def _auto_merge(pr: PullRequest, merge_method: str, risk_tier: str, bundle_id: str) -> bool:
    """Merge the PR. Fail loud on error, don't swallow exceptions."""
    if pr.state != "open":
        print(f"::warning::PR #{pr.number} is {pr.state}, skipping merge")
        return False
    if pr.mergeable is False:
        print(f"::warning::PR #{pr.number} has conflicts, skipping merge")
        return False
    title = pr.title
    body = (f"Auto-merged by CodeGuard (risk: {risk_tier})\n\n"
            f"Evidence bundle: {bundle_id}")
    result = pr.merge(
        commit_title=title,
        commit_message=body,
        merge_method=merge_method,
        sha=pr.head.sha)
    if result.merged:
        print(f"::notice::Auto-merged PR #{pr.number} as {result.sha[:7]}")
        set_output("merged", "true")
        set_output("merge_sha", result.sha)
        return True
    print(f"::error::Merge failed: {result.message}")
    set_output("merged", "false")
    return False


def _map_findings(finding_dicts: list[dict]) -> list[AuditFinding]:
    """Map codeguard-action finding dicts to decision engine Finding objects."""
    mapped = []
    for fd in finding_dicts:
        location = None
        if fd.get("file"):
            location = fd["file"]
            if fd.get("line"):
                location += f":{fd['line']}"
        provable_value = fd.get("provable")
        if isinstance(provable_value, bool):
            provable = provable_value
        elif isinstance(provable_value, str):
            provable = parse_bool(provable_value)
        else:
            # Missing `provable` means NOT provable. Hard-block authority is
            # granted ONLY by an explicit provable=True from a deterministic
            # detector -- never inferred from the mere presence of a rule_id.
            # Every keyword zone (sensitive-*) and rubric rule carries a
            # rule_id but is a heuristic, so the old `bool(rule_id)` fallback
            # silently made them all provable and let comment prose hard-block.
            provable = False
        mapped.append(AuditFinding(
            severity=normalize_severity(fd.get("severity", "medium")),
            category=fd.get("control_category") or fd.get("zone") or "general",
            location=location,
            description=(
                f"{fd.get('control_name')}: {fd.get('message', '')}"
                if fd.get("control_name") else fd.get("message", "")
            ),
            recommendation=(
                f"Maps to {fd.get('rule_id')} ({fd.get('control_category')})"
                if fd.get("control_category")
                else f"Review {fd.get('rule_id', 'finding')}"
            ),
            provable=provable,
        ))
    return mapped


# --- Guard Lane Routing (document governance) ---

# Extension-to-lane mapping for non-code file types.
# Files not matching any lane use the default code review pipeline.
_EXTENSION_LANES: dict[str, str] = {
    ".pdf": "pdf",
    ".xlsx": "sheet",
    ".xlsm": "sheet",
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".bmp": "image",
    ".tiff": "image",
}


def detect_guard_lane(filename: str) -> Optional[str]:
    """Return the guard lane for *filename* based on its extension.

    Returns ``None`` when the file should use the default code lane.
    """
    ext = Path(filename).suffix.lower()
    return _EXTENSION_LANES.get(ext)


def group_files_by_lane(filenames: list[str]) -> dict[Optional[str], list[str]]:
    """Group *filenames* by their guard lane.

    Returns a dict keyed by lane name (or ``None`` for the default code lane).
    """
    groups: dict[Optional[str], list[str]] = {}
    for name in filenames:
        lane = detect_guard_lane(name)
        groups.setdefault(lane, []).append(name)
    return groups


def _diff_is_of_commit(repo, base_sha: str, head_sha: str, analyzed_diff: str) -> bool:
    """True if the analyzed diff is exactly the diff of head_sha.

    The analysis reads a mutable PR endpoint. This compares its text with the same
    diff fetched by commit ID, which can't move. A diff too large to compare, or
    from the per-file fallback, fails this check, and approvals read as unavailable.
    """
    import requests

    headers = {"Accept": "application/vnd.github.diff"}
    token = os.environ.get("INPUT_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    response = requests.get(
        f"{repo.url}/compare/{base_sha}...{head_sha}", headers=headers, timeout=30,
    )
    return response.ok and response.text == analyzed_diff


def _restore_approval_records(sanitized: dict, original: dict) -> None:
    """Put approval records back after PII sanitization.

    The engine reads a GitHub login like "david-youssef" as a name and hides it, and
    naming who approved is the point of the record.
    """
    if "human_review" in original:
        sanitized["human_review"] = original["human_review"]
    for key, event_of in (("events", lambda r: r), ("items", lambda r: r.get("content", {}))):
        for index, record in enumerate(original.get(key) or []):
            if event_of(record).get("event_type") == "approval_granted":
                sanitized[key][index] = record


# What _restore_redaction_records puts back after the bundle stage. Each field
# is written by this Action from a constant, an enum, a counter, a hash, a
# stage name, the engine's package version, the configured
# pii_shield_salt_fingerprint or the runner's GITHUB_REPOSITORY -- never from
# diff text, a PR title or body, or an exception message. Anything not listed
# (engine_error, the event actor, titles, branch names, file paths) keeps
# whatever the bundle stage made of it.
_RESTORED_FIELDS = {
    # bundle_id is a uuid5 of repository/PR/commit; created_at is the run's
    # clock. The real engine has been seen hiding created_at.
    "bundle": ("bundle_id", "created_at"),
    # context.repository is GITHUB_REPOSITORY, set by the runner to the
    # repository the workflow runs in (the base repository for a fork's pull
    # request). The GuardSpine backend files a bundle under a project only when
    # this names the project's repository, and the engine hides most owner/name
    # strings, so a redacted bundle could not be filed at all. Only this key of
    # context comes back; the branch names beside it stay as redacted.
    "context": ("repository",),
    "event": ("event_type", "timestamp"),
    "sanitization": (
        "engine_name", "local_checks", "engine_version", "method", "token_format", "salt_fingerprint",
        "redaction_count", "redactions_by_type", "input_hash", "output_hash",
        "applied_to", "stages", "status",
    ),
    "pii_shield": (
        "enabled", "mode", "provider", "changed", "redaction_count",
        "signal_count", "input_hash", "output_hash",
    ),
    "pii_shield.details": (
        "engine", "engine_version", "transport", "local_checks", "input_format", "engine_error_type",
    ),
}


def _restore_fields(target: Any, source: Any, kind: str) -> None:
    if isinstance(target, dict) and isinstance(source, dict):
        for key in _RESTORED_FIELDS[kind]:
            if key in source:
                target[key] = source[key]


def _restore_redaction_records(sanitized: dict, original: dict) -> None:
    """Put back what the Action wrote about itself after PII sanitization.

    The engine reads every string value of the bundle, so it can hide parts
    of the redaction attestation (the engine name, the salt) and of the event
    structure (an event_type such as "pr_submitted"). It also hides most
    repository names, which the backend needs readable to file the bundle.
    Only the bounded fields in _RESTORED_FIELDS come back.
    """
    def blocks(bundle):
        events = bundle.get("events") or []
        return [bundle, bundle.get("analysis_snapshot") or {},
                *(e.get("data") or {} for e in events)]

    _restore_fields(sanitized, original, "bundle")
    _restore_fields(sanitized.get("context"), original.get("context"), "context")
    for s, o in zip(sanitized.get("events") or [], original.get("events") or []):
        _restore_fields(s, o, "event")
    for s, o in zip(blocks(sanitized), blocks(original)):
        if not (isinstance(s, dict) and isinstance(o, dict)):
            continue
        _restore_fields(s.get("sanitization"), o.get("sanitization"), "sanitization")
        _restore_fields(s.get("pii_shield"), o.get("pii_shield"), "pii_shield")
        _restore_fields((s.get("pii_shield") or {}).get("details"),
                        (o.get("pii_shield") or {}).get("details"), "pii_shield.details")


def collect_human_approvals(
    repo, pr_number: int, head_sha: str, analyzed_diff: str,
) -> tuple[list[dict], str]:
    """Return the humans whose current position approves head_sha.

    A person's latest APPROVED, CHANGES_REQUESTED or DISMISSED review is their
    position; a comment doesn't change it. An approval of another commit isn't an
    approval of this one. If the PR's head has moved since head_sha was captured,
    or analyzed_diff isn't that commit's diff, nothing is recorded. Status is
    "recorded", "none" or "unavailable", so a failed lookup can never read as
    "nobody approved".

    Uses its own PR lookup: the caller's pr object must keep the analyzed head,
    because auto-merge merges that head.
    """
    try:
        pr = repo.get_pull(pr_number)
        author = pr.user.login if pr.user else None
        decisive = [
            r for r in pr.get_reviews()
            if r.user and r.submitted_at
            and r.state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")
        ]
        current = {r.user.login: r for r in sorted(decisive, key=lambda r: r.submitted_at)}
        approvals = [
            {
                "login": login,
                "review_id": r.id,
                "commit_sha": r.commit_id,
                "approved_at": r.submitted_at.isoformat(),
            }
            for login, r in sorted(current.items())
            if r.state == "APPROVED" and r.commit_id == head_sha
            and r.user.type == "User" and login != author
        ]
        if approvals and not _diff_is_of_commit(repo, pr.base.sha, head_sha, analyzed_diff):
            print(
                "::warning::The analyzed diff doesn't match the approved commit; "
                "the evidence bundle records human approvals as unavailable."
            )
            return [], "unavailable"
        # Last, on a fresh lookup, so a push during the requests above is caught.
        if repo.get_pull(pr_number).head.sha != head_sha:
            print(
                "::warning::The PR's head moved during this run; "
                "the evidence bundle records human approvals as unavailable."
            )
            return [], "unavailable"
    except Exception as exc:
        # Type name only: API error text can carry request details.
        print(
            f"::warning::Could not read PR reviews ({type(exc).__name__}); "
            "the evidence bundle records human approvals as unavailable."
        )
        return [], "unavailable"
    return approvals, "recorded" if approvals else "none"


def fetch_pr_diff(pr: PullRequest) -> str:
    """Fetch the diff content for a PR."""
    stub_path = os.environ.get("STUB_DIFF_PATH")
    if stub_path:
        path = Path(stub_path)
        if not path.is_absolute():
            workspace = Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
            path = workspace / path
        if path.exists():
            return path.read_text(encoding="utf-8")
        print(f"::error::STUB_DIFF_PATH set but file not found: {path}")
        sys.exit(1)

    import requests

    # Use the API URL (pr.url) instead of pr.diff_url (web URL).
    # The web URL (github.com/...pull/N.diff) returns 404 on private repos
    # even with a Bearer token. The API URL works for both public and private.
    diff_url = pr.url
    token = (
        os.environ.get("INPUT_GITHUB_TOKEN")
        or os.environ.get("GITHUB_TOKEN")
    )
    headers = {
        "Accept": "application/vnd.github.diff",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    response = requests.get(diff_url, headers=headers, timeout=30)
    if response.status_code == 406:
        # Large diffs may not be available via API; fall back to per-file patches.
        print("::warning::Diff too large for single API response, fetching per-file patches")
        return _fetch_pr_diff_paginated(pr, token)
    response.raise_for_status()
    return response.text


def _fetch_pr_diff_paginated(pr, token: str | None) -> str:
    """Fetch diff by iterating over PR files when the full diff is too large."""
    import requests

    parts: list[str] = []
    page = 1
    while True:
        url = f"{pr.url}/files?per_page=100&page={page}"
        headers = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        resp = requests.get(url, headers=headers, timeout=30)
        resp.raise_for_status()
        files = resp.json()
        if not files:
            break
        for f in files:
            patch = f.get("patch", "")
            if patch:
                parts.append(f"diff --git a/{f['filename']} b/{f['filename']}\n{patch}")
        page += 1
    return "\n".join(parts)


_VERDICT_MAP = {
    "merge": "APPROVE",
    "merge-with-conditions": "CONDITIONS",
    "block": "BLOCK",
}


def map_decision_to_verdict(decision: str) -> str:
    """Map decision engine verdict (merge/merge-with-conditions/block) to the stable workflow
    alias consumed by downstream repos (APPROVE/CONDITIONS/BLOCK)."""
    return _VERDICT_MAP.get(decision, "UNKNOWN")


def set_output(name: str, value: str):
    """Set GitHub Actions output."""
    output_file = os.environ.get("GITHUB_OUTPUT")
    text = str(value)
    if output_file:
        delimiter = f"EOF_{hashlib.sha256(f'{name}:{text}'.encode()).hexdigest()[:16]}"
        with open(output_file, "a", encoding="utf-8") as f:
            f.write(f"{name}<<{delimiter}\n")
            f.write(f"{text}\n")
            f.write(f"{delimiter}\n")
    else:
        # Legacy fallback with escaping.
        escaped = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::set-output name={name}::{escaped}")


if __name__ == "__main__":
    try:
        main()
    except RubricUnavailableError as exc:
        # A deliberate refusal, not a crash. Surfaced as a GitHub error
        # annotation with a chosen exit code so the customer sees the reason
        # and the remedy rather than a stack trace.
        for line in str(exc).splitlines():
            if line.strip():
                print(f"::error::{line.strip()}")
        sys.exit(1)
