"""AI review sends diff content to model providers, so it must be opt-in.

Both places that set the default have to agree: the action input default in
action.yml, and the fallback entrypoint.py uses when the input is absent.
"""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_action_input_defaults_to_off():
    spec = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert spec["inputs"]["ai_review"]["default"] == "false"


def test_entrypoint_fallback_defaults_to_off():
    src = (ROOT / "entrypoint.py").read_text(encoding="utf-8")
    m = re.search(r'get_env\("INPUT_AI_REVIEW",\s*"(\w+)"\)', src)
    assert m, "entrypoint no longer reads INPUT_AI_REVIEW with a fallback"
    assert m.group(1) == "false"


# A non-L0 change: "billing" in the path sends it to a tier that wants review.
_BILLING_DIFF = (
    "diff --git a/src/billing/charge.py b/src/billing/charge.py\n"
    "index 1111111..2222222 100644\n"
    "--- a/src/billing/charge.py\n"
    "+++ b/src/billing/charge.py\n"
    "@@ -1,2 +1,2 @@\n"
    "-def charge(amount):\n"
    "-    return amount\n"
    "+def charge(amount):\n"
    "+    return round(amount, 2)\n"
)


def test_disabled_review_says_disabled_not_missing_provider():
    from src.analyzer import AI_REVIEW_DISABLED_REASON, DiffAnalyzer

    result = DiffAnalyzer(openrouter_key="configured", ai_review=False).analyze(_BILLING_DIFF)
    mmr = result.multi_model_review
    assert mmr["tier"] != "L0"
    assert mmr["models_attempted"] == 0
    assert mmr["reason"] == AI_REVIEW_DISABLED_REASON


def test_enabled_without_providers_still_says_no_providers():
    from src.analyzer import DiffAnalyzer

    result = DiffAnalyzer(ai_review=True).analyze(_BILLING_DIFF)
    assert result.multi_model_review["reason"] == "No AI providers configured"


# A docs-only change: rules only (L0), no review wanted.
_DOCS_DIFF = (
    "diff --git a/docs/notes.md b/docs/notes.md\n"
    "index 1111111..2222222 100644\n"
    "--- a/docs/notes.md\n"
    "+++ b/docs/notes.md\n"
    "@@ -1 +1 @@\n"
    "-old\n"
    "+new\n"
)
_CONCENTRATE_MODEL = "concentrate/deepinfra/mimo-v2.6-pro"


def _skipped_run(diff, ai_review, tier_override=None):
    from src.analyzer import DiffAnalyzer
    from src.pr_commenter import PRCommenter

    result = DiffAnalyzer(model_1=_CONCENTRATE_MODEL, concentrate_key=None,
                          ai_review=ai_review).analyze(diff, tier_override=tier_override)
    cov = result.review_coverage
    return cov, PRCommenter._coverage_note(cov), result.multi_model_review


def test_review_off_with_a_keyless_concentrate_model_is_not_incomplete():
    cov, note, mmr = _skipped_run(_BILLING_DIFF, ai_review=False)
    assert mmr["tier"] != "L0"
    assert cov["complete"] is True
    assert cov["skipped"] == 1 and mmr["models_skipped"]
    assert note == ""


def test_l0_change_with_a_keyless_concentrate_model_is_not_incomplete():
    cov, note, mmr = _skipped_run(_DOCS_DIFF, ai_review=True)
    assert mmr["tier"] == "L0"
    assert cov["complete"] is True
    assert cov["skipped"] == 1 and mmr["models_skipped"]
    assert note == ""


def test_wanted_review_with_no_key_is_incomplete_and_says_so():
    cov, note, mmr = _skipped_run(_BILLING_DIFF, ai_review=True)
    assert mmr["tier"] != "L0"
    assert cov["complete"] is False
    assert cov["skipped"] == 1
    assert note.startswith("**Model review coverage incomplete:**")
    assert "1 configured model(s) skipped (no provider key in this run)" in note


def test_an_override_into_a_reviewed_tier_wants_review():
    cov, note, mmr = _skipped_run(_DOCS_DIFF, ai_review=True, tier_override="L4")
    assert cov["complete"] is False
    assert "1 configured model(s) skipped (no provider key in this run)" in note


def test_an_override_down_to_l0_does_not_want_review():
    cov, note, mmr = _skipped_run(_BILLING_DIFF, ai_review=True, tier_override="L0")
    assert cov["complete"] is True
    assert cov["skipped"] == 1
    assert note == ""
