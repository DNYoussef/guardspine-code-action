# SPDX-License-Identifier: BUSL-1.1
# Copyright (c) 2026 GuardSpine, Inc.
# Licensed under the Business Source License 1.1. See LICENSE for terms.
# Change License: Apache-2.0. Change Date: see LICENSE.
"""
Decision Engine - findings in, one decision out.

Canonical home: codeguard-action/src/decision_engine.py
History: originally developed in guardspine-product, moved here 2026-03-08.
guardspine-product was frozen on 2026-04-04 (Phase 1). This is now the
sole canonical copy. There is no upstream to sync from.

No abstractions. No plugin system. Just a pure function that
collapses a pile of findings into: merge, merge-with-conditions, or block.

Provable findings (deterministic detections) can hard-block.
Opinion findings (model-generated) are advisory-only.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

try:
    from .severity import normalize_severity, severity_rank, validate_severity
except ImportError:  # pragma: no cover - supports direct src/ path imports
    from severity import normalize_severity, severity_rank, validate_severity


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    """A single audit finding."""
    severity: str  # critical | high | medium | low | info
    category: str  # security | correctness | performance
    location: str | None = None  # file:line or null
    description: str = ""
    recommendation: str = ""
    provable: bool = False  # True = deterministic detection, False = model opinion

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)


@dataclass
class DecisionPacket:
    """One PR, one decision."""
    decision: str  # "merge" | "merge-with-conditions" | "block"
    hard_blocks: list[Finding] = field(default_factory=list)
    conditions: list[Finding] = field(default_factory=list)  # max 2
    advisory: list[Finding] = field(default_factory=list)
    total_findings: int = 0
    policy_name: str = "standard"
    risk_tier: str = ""
    threshold: str = ""
    requires_approval: bool = False
    review_gate_reason: str | None = None

    @property
    def effective_decision(self) -> str:
        """Fold human-review gating into the rendered merge posture."""
        if self.decision == "merge" and self.requires_approval:
            return "merge-with-conditions"
        return self.decision


# ---------------------------------------------------------------------------
# Policy loader
# ---------------------------------------------------------------------------

_PROFILES_DIR = Path(__file__).parent / "decision_profiles"

_DEFAULT_POLICY = {
    "name": "standard",
    "hard_block_rules": [
        {"severity": "critical", "provable_only": True},
    ],
    "condition_rules": [
        {"severity": "critical", "provable_only": False},
        {"severity": "high", "provable_only": False},
    ],
    "max_conditions": 2,
}


def load_policy(name_or_path: str = "standard") -> dict[str, Any]:
    """Load a policy profile by name or file path."""
    # Shipped profile names first. A container action's working directory is
    # the PR checkout, so a file there named `standard` must not replace the
    # built-in policy that judges the PR. Only an exact shipped name is
    # reserved: "./strict" or "strict.yaml" is a path the caller chose.
    if name_or_path in {p.stem for p in _PROFILES_DIR.glob("*.yaml")}:
        path = _PROFILES_DIR / f"{name_or_path}.yaml"
    else:
        path = Path(name_or_path)
    if not path.exists():
        raise FileNotFoundError(f"Decision policy not found: {name_or_path}")
    with open(path, "r", encoding="utf-8") as f:
        policy = yaml.safe_load(f) or _DEFAULT_POLICY
    _normalize_policy_rules(policy, path)
    return policy


def _normalize_policy_rules(policy: dict[str, Any], path: Path) -> None:
    """Normalize configured severity rules, rejecting invalid policy typos."""
    for section in ("hard_block_rules", "condition_rules"):
        rules = policy.get(section, [])
        if not isinstance(rules, list):
            raise ValueError(f"{section} in decision policy {path} must be a list")
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                raise ValueError(f"{section}[{idx}] in decision policy {path} must be a map")
            if "severity" in rule:
                rule["severity"] = validate_severity(
                    rule["severity"],
                    context=f"{section}[{idx}].severity in decision policy {path}",
                )


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

def _severity_key(f: Finding) -> int:
    return severity_rank(f.severity)


def _matches_rule(finding: Finding, rule: dict[str, Any]) -> bool:
    """Check if a finding matches a policy rule."""
    if rule.get("severity") and finding.severity != rule["severity"]:
        return False
    if rule.get("provable_only") and not finding.provable:
        return False
    if rule.get("category") and finding.category != rule["category"]:
        return False
    return True


class DecisionEngine:
    """Collapse findings into one decision."""

    def __init__(self, policy: str = "standard"):
        self._policy = load_policy(policy)

    def decide(self, findings: list[Finding]) -> DecisionPacket:
        """
        findings in -> one DecisionPacket out.

        Logic:
        1. Any finding matching hard_block_rules -> BLOCK
        2. Top findings matching condition_rules (max N) -> MERGE-WITH-CONDITIONS
        3. Everything else -> MERGE (advisory findings attached for context)
        """
        hard_blocks: list[Finding] = []
        condition_candidates: list[Finding] = []
        advisory: list[Finding] = []

        block_rules = self._policy.get("hard_block_rules", [])
        cond_rules = self._policy.get("condition_rules", [])
        max_cond = self._policy.get("max_conditions", 2)

        for f in findings:
            # Check hard block rules first
            if any(_matches_rule(f, r) for r in block_rules):
                hard_blocks.append(f)
                continue

            # Check condition rules
            if any(_matches_rule(f, r) for r in cond_rules):
                condition_candidates.append(f)
                continue

            # Everything else is advisory
            advisory.append(f)

        # Sort conditions by severity descending, take top N
        condition_candidates.sort(key=_severity_key, reverse=True)
        conditions = condition_candidates[:max_cond]
        # Overflow conditions become advisory
        advisory.extend(condition_candidates[max_cond:])

        # Decide
        if hard_blocks:
            decision = "block"
        elif conditions:
            decision = "merge-with-conditions"
        else:
            decision = "merge"

        return DecisionPacket(
            decision=decision,
            hard_blocks=hard_blocks,
            conditions=conditions,
            advisory=advisory,
            total_findings=len(findings),
            policy_name=self._policy.get("name", "unknown"),
        )


# ---------------------------------------------------------------------------
# Renderer
# ---------------------------------------------------------------------------

_MD_PUNCT = re.compile(r"([!-/:-@\[-`{-~])")  # all ASCII punctuation
_LINE_BREAK = re.compile(r"\r\n|[\r\n]")
# A word that stays text: runs of letters joined by ' or -, with plain
# sentence punctuation at its edges. Group 1 is the word itself; \w also
# admits numeric characters (superscripts, Roman numerals), so _md_text
# additionally requires isalpha() of every character but ' and -.
_PLAIN_WORD = re.compile(r"[(\"']*([^\W\d_]+(?:['-][^\W\d_]+)*)[)\"'.,;:!?]*")
# 7 or more letters a-f could be a commit SHA, unless the run touches another
# ASCII letter ("feedback"). Explicit ASCII classes, not IGNORECASE: case
# folding would let the Kelvin sign and the long s count as k and s.
_HEX_RUN = re.compile(r"(?<![A-Za-z])[a-fA-F]{7,}(?![A-Za-z])")


def _md_code(text: Any) -> str:
    """Untrusted text as one code span, every character kept.

    The fence is one backtick longer than the longest run inside, and a
    space pads content the renderer would otherwise trim. Line breaks
    become spaces, which is what a renderer makes of them in a span."""
    body = _LINE_BREAK.sub(" ", str(text))
    fence = "`" * (max(map(len, re.findall(r"`+", body)), default=0) + 1)
    if body[:1] == "`" or body[-1:] == "`" or (body[:1] == body[-1:] == " " and body.strip()):
        body = f" {body} "
    return f"{fence}{body}{fence}"


def _md_text(text: Any) -> str:
    """Untrusted text (model concerns, finding messages) as literal markdown
    on one line: no headings, links, HTML, mentions or line breaks, and no
    character lost.

    One rule: a word of letters only (_PLAIN_WORD) with no SHA-like run
    stays text, with a backslash before ASCII punctuation, CommonMark's
    lossless escape; so does a token with no letter or digit at all, which
    can form no link. Every other word is a code span, because GitHub links
    URLs, www., @mentions, issue numbers, owner/repo#9, custom references
    and SHAs after rendering, everywhere except code. No word holding a
    digit stays text. Trailing sentence punctuation stays outside the span.

    Residual: a repository's own custom autolink whose identifier is letters
    only cannot be ruled out without that repository's autolink list; it can
    only point at the URL template the repository's admin configured."""
    out = []
    for token in re.split(r"(\s+)", _LINE_BREAK.sub(" ", str(text))):
        plain = _PLAIN_WORD.fullmatch(token)
        letters = plain.group(1) if plain else ""
        word = token.rstrip(".,;:!?")
        if not token or token.isspace():
            out.append(token)
        elif (letters and all(c.isalpha() or c in "'-" for c in letters)
              and not _HEX_RUN.search(letters)) or not any(c.isalnum() for c in token):
            out.append(_MD_PUNCT.sub(r"\\\1", token))
        else:
            out.append(_md_code(word) + _MD_PUNCT.sub(r"\\\1", token[len(word):]))
    return "".join(out)


def render_decision_card(packet: DecisionPacket) -> str:
    """Render a DecisionPacket as a GitHub PR comment (markdown)."""
    icon = {"merge": ">>", "merge-with-conditions": "!!", "block": "XX"}
    label = {
        "merge": "MERGE - Safe to merge",
        "merge-with-conditions": "CONDITIONAL - Reviewer action needed",
        "block": "BLOCKED - Cannot merge",
    }
    decision = packet.effective_decision
    render_conditions = list(packet.conditions)

    if packet.review_gate_reason:
        render_conditions.insert(
            0,
            Finding(
                severity="high",
                category="governance",
                location=None,
                description=packet.review_gate_reason,
                recommendation="Require manual reviewer approval and release gate sign-off",
                provable=False,
            ),
        )

    lines = [
        f"## [{icon.get(decision, '??')}] GuardSpine: {label.get(decision, decision)}",
        "",
        f"**Policy:** {packet.policy_name} | **Findings:** {packet.total_findings}",
        "",
    ]

    if packet.risk_tier:
        approval_state = "required" if packet.requires_approval else "not required"
        lines.extend([
            f"**Risk tier:** {packet.risk_tier} | **Human review:** {approval_state}",
            "",
        ])

    if packet.hard_blocks:
        lines.append("### Hard Blocks (provable failures)")
        lines.append("")
        for f in packet.hard_blocks:
            loc = f" ({_md_code(f.location)})" if f.location else ""
            lines.append(f"- **{f.severity.upper()}** [{f.category}]{loc}: {_md_text(f.description)}")
        lines.append("")

    if render_conditions:
        lines.append("### Reviewer Action Required (max 2)")
        lines.append("")
        for i, f in enumerate(render_conditions, 1):
            loc = f" ({_md_code(f.location)})" if f.location else ""
            lines.append(f"{i}. **{f.severity.upper()}** [{f.category}]{loc}: {_md_text(f.description)}")
            lines.append(f"   > {f.recommendation}")
        lines.append("")

    if packet.advisory:
        lines.append(f"<details><summary>Advisory ({len(packet.advisory)} items)</summary>")
        lines.append("")
        for f in packet.advisory:
            lines.append(f"- [{f.severity}] {_md_text(f.description)}")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if not packet.hard_blocks and not render_conditions and not packet.advisory:
        lines.append("No issues found. Clean merge.")
        lines.append("")

    lines.append("---")
    lines.append("*GuardSpine Decision Engine | Removing reviewer decisions, not just effort*")

    return "\n".join(lines)
