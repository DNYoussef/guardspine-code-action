#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 GuardSpine, Inc.
# Licensed under the Business Source License 1.1. See LICENSE for terms.
# Change License: Apache-2.0. Change Date: see LICENSE.
"""
GuardSpine CodeGuard GitHub Action Entrypoint

Analyzes PR diffs, evaluates risk, and generates evidence bundles.
"""

import functools
import json
import os
import re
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
from src.severity import normalize_severity

from src.decision_engine import Finding as AuditFinding, DecisionEngine, render_decision_card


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
        # Set by the WASM client from installed package metadata; "unknown"
        # only when that metadata is unreadable or the engine never ran
        # (passthrough modes). The old schema_version fallback was an
        # HTTP-response field nothing sets any more, so it always fell
        # through and every summary said "unknown" -- a field that is
        # always "unknown" trains people to ignore the summary.
        "engine_version": str(details.get("engine_version") or "unknown"),
        # Constant on purpose: the "provider_native" branch keyed on
        # mode == "remote", which no result can report since the HTTP
        # client was deleted. Redaction is always the engine's
        # deterministic HMAC tokenization now.
        "method": "deterministic_hmac",
        "token_format": "[HIDDEN:<id>]",
        "salt_fingerprint": salt_fingerprint,
        "redaction_count": 0,
        "redactions_by_type": {},
        "input_hash": pii_result.input_hash,
        "output_hash": pii_result.output_hash,
        "applied_to": [],
        "status": "none",
    }


def _record_sanitization_stage(
    summary: dict[str, Any] | None,
    stage: str,
    result: Any,
) -> dict[str, Any] | None:
    if summary is None:
        return None

    if stage not in summary["applied_to"]:
        summary["applied_to"].append(stage)

    summary["redaction_count"] += int(max(result.redaction_count, 0))
    summary["redactions_by_type"] = _merge_redaction_counts(
        summary.get("redactions_by_type", {}),
        result.redactions_by_type,
    )
    if result.changed:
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


class BaseFileAbsentError(RubricUnavailableError):
    """The base commit was read and has no such file."""


class BaseUnreadableError(RubricUnavailableError):
    """Neither git nor the GitHub API could read the base commit.

    The two outcomes are separate types because the table differs by file:
    a configured policy or rubric stops on either; only the implicit
    .guardspine/config.yml continues on this one (see _config_packs).
    """


_PR_EVENTS = {"pull_request", "pull_request_target", "pull_request_review",
              "pull_request_review_comment"}
_COMMIT_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_REPO_NAME = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


def _pr_base() -> Optional[dict]:
    """The commit a pull request is judged against, or None outside one.

    Taken from the event GitHub wrote: pull_request.base.sha and
    base.repo.full_name. Not GITHUB_BASE_REF, which pull_request_review and
    other PR events do not set, and not a branch name, which in the checkout
    can be anything the fork wrote. A commit SHA names its content, so
    whatever remote supplies that object supplies the base itself.
    """
    event_path = get_env("GITHUB_EVENT_PATH")
    if not event_path:
        return None
    try:
        with open(event_path, encoding="utf-8") as f:
            event = json.load(f)
    except (OSError, ValueError) as exc:
        raise RubricUnavailableError(f"Cannot read the event payload {event_path}: {exc}")
    pr = event.get("pull_request") if isinstance(event, dict) else None
    if not pr:
        return None
    base = pr.get("base") or {}
    sha = base.get("sha")
    if not isinstance(sha, str) or not _COMMIT_SHA.fullmatch(sha):
        raise RubricUnavailableError(
            "The pull_request event has no usable base commit SHA "
            f"(pull_request.base.sha = {sha!r}), so the base that governs this "
            "pull request cannot be identified."
        )
    repo = (base.get("repo") or {}).get("full_name")
    if not isinstance(repo, str) or not _REPO_NAME.fullmatch(repo):
        raise RubricUnavailableError(
            "The pull_request event has no usable base repository "
            f"(pull_request.base.repo.full_name = {repo!r})."
        )
    return {"sha": sha, "repo": repo}


def _repo_path(workspace: Path, path) -> Optional[str]:
    """`path` as a repository-relative POSIX path, worked out lexically.

    Never through the filesystem: resolve() would follow a symlink the PR put
    in the checkout. An absolute path counts only when it names a place
    inside the workspace; anything that leaves the repository is None.
    """
    raw = str(path)
    if Path(raw).is_absolute():
        try:
            raw = os.path.relpath(os.path.normpath(raw), os.path.normpath(str(workspace)))
        except ValueError:
            return None  # another drive
    rel = Path(os.path.normpath(raw)).as_posix()
    if rel in (".", "..") or rel.startswith("../") or Path(rel).is_absolute():
        return None
    return rel


def _base_symlink_error(repo_path: str, sha: str) -> RubricUnavailableError:
    return RubricUnavailableError(
        f"{repo_path} at base commit {sha} is a symlink. It is not followed "
        "into anything else, so it cannot govern; commit the file itself."
    )


def _base_file(workspace: Path, base: dict, repo_path: str) -> Optional[str]:
    """repo_path as committed at the base commit, or None if it has none.

    Git only reads, and only objects already in the workspace (ls-tree,
    cat-file; no working tree, no filters). It never fetches, because a fetch
    would write into the user's .git as root: GIT_ALLOW_PROTOCOL names no
    protocol, which outranks every protocol.* setting in any git config and
    stops the lazy fetch a partial clone would start for a missing object
    (protocol.allow=never stays as a second line). GIT_NO_REPLACE_OBJECTS
    keeps a replace ref in the workspace from substituting the content of a
    base object. No other GIT_* variable is passed on, so the environment
    cannot point git at another repository or object store (GIT_DIR,
    GIT_OBJECT_DIRECTORY, ...) or inject config; safe.directory comes in
    through -c. The limit: an earlier workflow step that writes into the
    repository's own .git (alternates, config, objects) is outside what this
    reader defends against. Whenever git cannot produce the entry
    or its blob (shallow or partial clone, no repository) the GitHub API is
    asked instead (_base_file_from_api). A symlink entry is not followed.
    Only when both sources fail does this raise (BaseUnreadableError).
    """
    import subprocess

    sha = base["sha"]

    def git(*args):
        # -c safe.directory: the action runs as root inside its container
        # against a workspace owned by the runner user, so git refuses the
        # repository as "dubious ownership" and every read fails (verified
        # live on v2.4.0, when this read fell back to the default pack).
        return subprocess.run(
            ["git", "-c", f"safe.directory={workspace}", "-c", "protocol.allow=never", *args],
            cwd=str(workspace), capture_output=True, timeout=120,
            text=True, encoding="utf-8", errors="replace",
            # No inherited GIT_* variable; "none" is no protocol (an empty
            # value would unset it on Windows).
            env={**{k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")},
                 "GIT_ALLOW_PROTOCOL": "none", "GIT_NO_REPLACE_OBJECTS": "1"},
        )

    def why(result):
        return result.stderr.strip() or f"exit {result.returncode}"

    try:
        listing = git("ls-tree", "-z", sha, "--", repo_path)
        if listing.returncode != 0:
            return _base_file_from_api(base, repo_path, git_failure=why(listing))
        meta, _, listed = listing.stdout.split("\0")[0].partition("\t")
        if listed != repo_path:
            return None
        mode, kind, oid = meta.split()
        if mode == "120000":
            raise _base_symlink_error(repo_path, sha)
        if kind != "blob":
            return None
        blob = git("cat-file", "blob", oid)
    except (OSError, subprocess.SubprocessError) as exc:
        return _base_file_from_api(base, repo_path, git_failure=str(exc))
    if blob.returncode != 0:  # listed but not local: a partial clone
        return _base_file_from_api(base, repo_path, git_failure=f"cat-file {oid}: {why(blob)}")
    return blob.stdout


@functools.lru_cache(maxsize=None)
def _base_repo_api(token: str, full_name: str):
    """The base repository through the client main() also builds, made
    once per run and only when git could not produce the base file."""
    return Github(auth=Auth.Token(token)).get_repo(full_name)


def _base_file_from_api(base: dict, repo_path: str, git_failure: str) -> Optional[str]:
    """repo_path at the base commit via the contents API, same outcomes as git.

    404 at a commit the API can read is "absent". A symlink is refused as in
    git: type "symlink", or an answer for another path, which is how the
    contents API answers a symlink to a file (it serves the target). A
    directory or submodule is absent. Anything else stops the run, naming
    the git cause and the API cause.
    """
    sha = base["sha"]

    def stop(api_failure):
        return BaseUnreadableError(
            f"The base commit {sha} of {base['repo']} cannot be read, so "
            f"{repo_path}, which governs this pull request, cannot be read "
            "either. Fix: give the "
            "github_token input contents: read on the base repository, or check "
            "out with fetch-depth: 0 so the base commit is already in the "
            f"workspace. Cause (git): {git_failure} | Cause (GitHub "
            f"API): {api_failure}"
        )

    token = get_env("INPUT_GITHUB_TOKEN")
    if not token:
        raise stop("no github_token input")
    try:
        api = _base_repo_api(token, base["repo"])
    except Exception as exc:
        raise stop(exc)
    try:
        entry = api.get_contents(repo_path, ref=sha)
    except Exception as exc:
        if getattr(exc, "status", None) != 404:
            raise stop(exc)
        try:
            api.get_commit(sha)
        except Exception as commit_exc:
            raise stop(commit_exc)
        return None  # the commit is readable and has no such path
    if isinstance(entry, list) or entry.type in ("dir", "submodule"):
        return None
    if entry.type == "symlink" or entry.path != repo_path:
        raise _base_symlink_error(repo_path, sha)
    if entry.type != "file":
        return None
    try:
        return entry.decoded_content.decode("utf-8", "replace")
    except Exception as exc:
        raise stop(f"{repo_path}: {exc}")


def _base_ref_config_packs(workspace: Path) -> list[str]:
    """Read rubric_packs from .guardspine/config.yml AS OF THE BASE COMMIT.

    Governance config must not be PR-controlled. actions/checkout leaves the PR
    head in the workspace, so reading the file from disk would let a PR ship a
    pack that matches nothing, point rubric_packs at it, and be judged by a
    policy it wrote for itself (verified: zero findings on obvious payment code).

    Outside a pull request there is nothing to compare against and this
    returns []. A base with no config returns []; an unreadable base raises
    (see _base_file). main() goes through _config_packs, which owns what an
    unreadable config means.
    """
    base = _pr_base()
    if base is None:
        return []
    config_text = _base_file(workspace, base, ".guardspine/config.yml")
    if config_text is None:
        return []
    packs = RiskClassifier.parse_config_packs(config_text)
    if packs:
        print(f"Rubric packs (from base commit {base['sha']}): {', '.join(packs)}")
    return packs


def _config_packs(workspace: Path, rubric_explicit: bool) -> tuple[list[str], Optional[str]]:
    """(rubric packs, review gate reason) from the implicit .guardspine/config.yml.

    The optional row of the governing-file table: present is used, absent is
    no config (silent), and a base neither git nor the API can read, or a
    config that is a symlink there, is a warning, the default packs, and a gate reason that puts a line on the
    card and keeps the PR from auto-merging. Explicitly configured files have
    the other row: absent or unreadable stops (_base_governing_file).

    With an explicit rubric input the pack list is discarded (RiskClassifier),
    so the file is not read at all.
    """
    base = _pr_base()
    if base is None or rubric_explicit:
        return [], None
    try:
        return _base_ref_config_packs(workspace), None
    except RubricUnavailableError as exc:  # unreadable, or a symlink: never stop
        print(f"::warning::{exc}")
        return [], (
            f"The repository config .guardspine/config.yml could not be read at the "
            f"base commit {base['sha']}, so its rubric_packs did not apply. Human "
            "review required."
        )


def _base_candidates(workspace: Path, raw: str, rubrics_dir: Optional[Path] = None) -> list[str]:
    """Repository paths an input path may name, in order; [] when it leaves the repo."""
    candidate = Path(raw)
    roots = [workspace]
    if rubrics_dir:
        rubrics_dir = Path(rubrics_dir)
        roots.append(rubrics_dir if rubrics_dir.is_absolute() else workspace / rubrics_dir)
    if candidate.is_absolute():
        roots = [Path(".")]
    paths: list[str] = []
    for root in roots:
        joined = candidate if candidate.is_absolute() else root / candidate
        for ext in ("", ".yaml", ".yml"):
            path = joined if (not ext or joined.suffix) else joined.with_suffix(ext)
            repo_path = _repo_path(workspace, path)
            if repo_path is not None and repo_path not in paths:
                paths.append(repo_path)  # external files cannot govern a PR
    return paths


def _base_governing_file(
    workspace: Path, base: dict, repo_paths: list[str], raw: str, label: str,
) -> Path:
    """The explicit row of the governing-file table, for a rubric or a policy.

    The first of repo_paths present at the base commit, copied to a temp
    file. None present stops (BaseFileAbsentError); an unreadable base stops
    (BaseUnreadableError from _base_file). Nothing stands in for a file that
    was configured: not the PR's copy, and not a built-in default.
    """
    if not repo_paths:
        raise RubricUnavailableError(
            f"{label} '{raw}' is outside the repository, so it cannot govern a "
            "pull request: only files committed at the base commit can."
        )
    for repo_path in repo_paths:
        text = _base_file(workspace, base, repo_path)
        if text is None:
            continue

        import atexit
        import tempfile

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=Path(repo_path).suffix or ".yaml", delete=False, encoding="utf-8",
        ) as trusted_file:
            trusted_file.write(text)
        trusted_path = Path(trusted_file.name)
        atexit.register(trusted_path.unlink, missing_ok=True)
        return trusted_path

    raise BaseFileAbsentError(
        f"{label} '{raw}' does not exist at the base commit {base['sha']} of "
        f"{base['repo']}, so it cannot govern this pull request, and the run "
        "stops rather than put another policy in its place. The pull request's "
        "own copy is not trusted: a pull request must not supply the policy "
        "that reviews it. Fix: merge the file to the target branch first; it "
        "then governs every later pull request. Looked for: " + ", ".join(repo_paths)
    )


def _trusted_rubric_path(
    workspace: Path, rubric: str, rubrics_dir: Optional[Path] = None, label: str = "Rubric",
) -> Optional[Path]:
    """Resolve a governing file from the base commit on PRs, otherwise from the workspace."""
    base = _pr_base()
    if base is None:
        bases = [workspace]
        if rubrics_dir:
            bases.append(rubrics_dir)
        return resolve_existing_file(rubric, bases=bases, extensions=("", ".yaml", ".yml"))
    workspace = workspace.resolve()
    return _base_governing_file(
        workspace, base, _base_candidates(workspace, rubric, rubrics_dir), rubric, label,
    )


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

    base = _pr_base()
    if base is not None:
        # A repository rubric NAME means fixed, ordered paths at the base
        # commit (the directories discovery searches, .yaml before .yml).
        # Nothing in the PR checkout takes part: listing it would let a PR
        # delete one copy and be judged by another it chose.
        names = []
        if "/" not in rubric and "\\" not in rubric and rubric not in (".", ".."):
            for directory in RiskClassifier._builtin_dir_candidates(workspace):
                for ext in (".yaml", ".yml"):
                    repo_path = _repo_path(workspace, directory / f"{rubric}{ext}")
                    if repo_path is not None:  # the shipped directory is not repo content
                        names.append(repo_path)
        paths = names + [p for p in _base_candidates(workspace, rubric, rubrics_dir) if p not in names]
        return _base_governing_file(workspace, base, paths, rubric, "Rubric")

    discovered = RiskClassifier.discover_builtin_rubrics(workspace)
    path = discovered.get(rubric)
    if path:
        # Compared as built, not resolve()d: both sides come from
        # Path(rubric_dir()), and resolving would follow a symlink the PR
        # placed in a repo rubric directory onto a shipped file.
        if path in set(shipped.values()):
            return path
        return _trusted_rubric_path(workspace, str(path), rubrics_dir)
    return _trusted_rubric_path(workspace, rubric, rubrics_dir)


def _governing_policy_paths(
    workspace: Path, decision_policy_raw: str, risk_policy_raw: Optional[str],
) -> tuple[str, Optional[Path]]:
    """Return (decision_policy, risk_policy_path) that govern this scan.

    On a pull request both files come from the base commit, as the rubric
    does: the workspace is the PR head, and a PR that empties hard_block_rules
    must not be judged by that copy. A configured file the base commit lacks
    stops the run, as v2.7.4 did ("Decision policy file not found"), and so
    does an unreadable base; nothing stands in for it. Outside a PR the
    workspace is the governed branch and is read as before.
    """
    builtin = decision_policy_raw in {"standard", "strict", "advisory"}
    if _pr_base() is not None:
        decision_policy = decision_policy_raw
        if not builtin:
            decision_policy = str(_trusted_rubric_path(
                workspace, decision_policy_raw, label="decision_policy"))
        risk_policy_path = (
            _trusted_rubric_path(workspace, risk_policy_raw, label="risk_policy")
            if risk_policy_raw else None
        )
        return decision_policy, risk_policy_path

    decision_policy = decision_policy_raw
    risk_policy_path = resolve_path(risk_policy_raw, workspace)

    if not builtin:
        resolved_policy = resolve_existing_file(
            decision_policy_raw,
            bases=[workspace],
            extensions=("", ".yaml", ".yml"),
        )
        if not resolved_policy:
            print(f"::error::Decision policy file not found: {decision_policy_raw}")
            sys.exit(1)
        decision_policy = str(resolved_policy)

    if risk_policy_path and not risk_policy_path.exists():
        print(f"::error::Risk policy file not found: {risk_policy_path}")
        sys.exit(1)
    return decision_policy, risk_policy_path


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
    # The approval record names the bundle; it is posted only once the
    # dashboard holds that bundle.
    bundle_imported = False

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
    bundle_dir = resolve_path(get_env("INPUT_BUNDLE_DIR", ".guardspine/bundles"), workspace) or (workspace / ".guardspine" / "bundles")

    # Load event data
    with open(get_env("GITHUB_EVENT_PATH")) as f:
        event = json.load(f)

    # What governs a pull request is the base commit the event names
    # (_pr_base: pull_request.base.sha and base.repo.full_name) and nothing
    # else: not GITHUB_BASE_REF, not base.ref, not a branch name in the
    # checkout. It is validated here, before any policy or rubric is read, so
    # a run that cannot name its base stops having read none. A PR event type
    # whose payload has no pull request is refused rather than read as a
    # branch run.
    event_name = get_env("GITHUB_EVENT_NAME")
    is_review_event = event_name == "pull_request_review"
    event_pr = event.get("pull_request") or {}
    if event_name in _PR_EVENTS and not event_pr:
        raise RubricUnavailableError(
            f"The {event_name} event has no pull request in its payload, so the "
            "base that governs it cannot be identified."
        )
    _pr_base()

    decision_policy, risk_policy_path = _governing_policy_paths(
        workspace, decision_policy_raw, get_env("INPUT_RISK_POLICY"),
    )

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
            else:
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
    config_packs, config_gate_reason = _config_packs(workspace, rubric_explicit)
    try:
        classifier = RiskClassifier(
            rubric=rubric,
            rubric_path=rubric_path,
            policy_path=risk_policy_path,
            repo_root=workspace,
            rubric_explicit=rubric_explicit,
            config_packs=config_packs,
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
            analysis["sanitization"] = dict(sanitization_summary)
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
    coverage = analysis.get("review_coverage") or {}
    gate_reasons = [config_gate_reason] if config_gate_reason else []
    if decision_packet.decision == "merge":
        if tier_exceeds_threshold:
            gate_reasons.append(
                f"Risk tier {risk_tier} exceeds threshold {risk_threshold}. Human review required."
            )
        elif coverage.get("truncated"):
            # A clean merge (and auto_merge) needs a review of the whole diff.
            gate_reasons.append(
                f"AI review saw only the first {coverage.get('reviewed_chars')} of "
                f"{coverage.get('diff_chars')} characters of the diff. Human review required."
            )
    review_gate_reason = " ".join(gate_reasons) or None
    requires_approval = decision_packet.decision != "merge" or review_gate_reason is not None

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
            analysis["sanitization"] = dict(sanitization_summary)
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

        if sanitization_summary:
            bundle["sanitization"] = dict(sanitization_summary)
            if isinstance(bundle.get("analysis_snapshot"), dict):
                bundle["analysis_snapshot"]["sanitization"] = dict(sanitization_summary)

        if pii_shield_enabled and pii_shield_sanitize_bundle:
            try:
                unsanitized_bundle = bundle
                bundle, bundle_result = pii_client.sanitize_json_document(
                    bundle,
                    purpose="evidence_bundle",
                )
                _restore_approval_records(bundle, unsanitized_bundle)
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

        # The bundle was mutated after create_bundle stamped it (sanitization +
        # optional PII redaction above); re-seal so bundle_hash matches the FINAL
        # saved bytes -- and RE-SIGN with the same key so a signed artifact stays
        # signed (seal_bundle refuses to silently drop a signature).
        generator.seal_bundle(bundle, attestation_key=attestation_key, attestation_key_id=attestation_key_id)

        # Save bundle
        bundle_dir.mkdir(parents=True, exist_ok=True)
        bundle_path = bundle_dir / f"bundle-pr{pr_number}-{github_sha[:7]}.json"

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
                bundle_imported = True
                print(f"Bundle synced to GuardSpine dashboard")
        elif guardspine_api_url or guardspine_api_key:
            # Exactly one of url/key set: sync was intended but cannot happen.
            # A silent skip here would defeat fail_on_dashboard_sync_error.
            dashboard_sync_failed = True
            print("::warning::GuardSpine sync misconfigured: set BOTH guardspine_api_url and guardspine_api_key")

        print("::endgroup::")

        # Upload as artifact
        print(f"::notice::Evidence bundle generated: {relative_bundle}")

    # Upload SARIF if requested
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
                sarif, sarif_result = pii_client.sanitize_json_document(
                    sarif,
                    purpose="sarif",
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
        sarif_path = Path(get_env("GITHUB_WORKSPACE", ".")) / "guardspine-results.sarif"

        with open(sarif_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)
            f.write("\n")

        print(f"SARIF saved: {sarif_path}")
        print("::endgroup::")

    # Sync approval record to GuardSpine backend (triggers Slack + escalation)
    if bundle_imported:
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
