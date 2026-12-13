"""Coverage is complete only when every review the run
wanted actually ran. An unparseable diff has no tier: with review on it is
incomplete with no requested count, with review off it is complete.

Driven through analyze(), not the coverage helper: the helper was already
right, and the no-provider branch still reported requested 0, complete True
because the caller passed it zero.
"""
import json

from src.analyzer import DiffAnalyzer
from src.pr_commenter import PRCommenter
from src.risk_classifier import RiskClassifier

BILLING = (
    "diff --git a/src/billing/charge.py b/src/billing/charge.py\n"
    "index 1111111..2222222 100644\n"
    "--- a/src/billing/charge.py\n+++ b/src/billing/charge.py\n"
    "@@ -1,2 +1,2 @@\n-def charge(amount):\n-    return amount\n"
    "+def charge(amount):\n+    return round(amount, 2)\n"
)
DOCS = (
    "diff --git a/docs/notes.md b/docs/notes.md\n"
    "index 1111111..2222222 100644\n"
    "--- a/docs/notes.md\n+++ b/docs/notes.md\n@@ -1 +1 @@\n-old\n+new\n"
)
APP = "diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n@@ -0,0 +1 @@\n+x = 1\n"
GOOD = json.dumps({"codeguard_review": {
    "schema_version": "codeguard.ai_review.v1", "summary": "s", "intent": "test",
    "concerns": [], "risk_assessment": "approve", "confidence": 0.9,
    "rubric_scores": {"security_impact": 4, "code_quality": 4, "test_coverage": 4,
                      "documentation": 4, "rollback_safety": 4}}})


def _run(analyzer, diff, tier_override=None, reply=None):
    def call(provider, model, prompt):
        if reply is None:
            raise RuntimeError("provider unavailable")
        return reply, {"model_id": model}
    analyzer._call_provider = call
    r = analyzer.analyze(diff, tier_override=tier_override)
    ids = [f.get("id") for f in RiskClassifier(rubric="default").classify(r.__dict__)["findings"]]
    return r.review_coverage, PRCommenter._coverage_note(r.review_coverage), "AI-COVERAGE" in ids


def test_review_on_with_no_provider_at_all_is_not_complete():
    cov, note, finding = _run(DiffAnalyzer(ai_review=True), BILLING)
    assert cov["requested"] == 3 and cov["attempted"] == 0
    assert cov["complete"] is False
    assert note == "**Model review coverage incomplete:** 0 of 3 models reviewed"
    assert finding


def test_every_provider_erroring_is_not_complete_and_says_how_many_were_wanted():
    cov, note, finding = _run(
        DiffAnalyzer(ai_review=True, openrouter_key="x", model_1="openai/m1"), BILLING)
    assert cov["requested"] == 3 and cov["failed"] == 1
    assert cov["complete"] is False
    assert note == "**Model review coverage incomplete:** 0 of 3 models reviewed"
    assert finding


def test_an_override_into_a_reviewed_tier_with_no_provider_is_not_complete():
    cov, note, finding = _run(DiffAnalyzer(ai_review=True), DOCS, tier_override="L4")
    assert cov["requested"] == 3 and cov["complete"] is False
    assert finding


def test_an_l0_change_wants_no_review_and_is_complete():
    cov, note, finding = _run(DiffAnalyzer(ai_review=True), DOCS)
    assert cov["requested"] == 0 and cov["complete"] is True
    assert note == "" and not finding


def test_an_override_down_to_l0_wants_no_review_even_with_a_provider():
    cov, note, finding = _run(
        DiffAnalyzer(ai_review=True, openrouter_key="x", model_1="openai/m1"),
        BILLING, tier_override="L0")
    assert cov["requested"] == 0 and cov["complete"] is True
    assert note == "" and not finding


def test_review_off_wants_no_review_and_is_complete():
    cov, note, finding = _run(DiffAnalyzer(ai_review=False), BILLING)
    assert cov["requested"] == 0 and cov["complete"] is True
    assert note == "" and not finding


def test_control_a_successful_review_is_complete():
    a = DiffAnalyzer(ai_review=True, openrouter_key="x", model_1="openai/m1", model_2="openai/m2")
    cov, note, finding = _run(a, APP, reply=GOOD)
    assert cov["requested"] >= 1 and cov["succeeded"] == cov["requested"]
    assert cov["complete"] is True
    assert note == "" and not finding


# The hunk header promises five lines and delivers one: unidiff refuses it,
# so analyze() takes _fallback_analysis and no tier is known.
UNPARSEABLE = "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,5 +1,5 @@\n+x\n"


def test_an_unparseable_diff_with_review_on_is_not_complete_and_claims_no_count():
    r = DiffAnalyzer(ai_review=True).analyze(UNPARSEABLE)
    assert r.parse_error is True
    cov = r.review_coverage
    assert cov["complete"] is False and cov["attempted"] == 0
    assert "requested" not in cov
    assert r.multi_model_review["reason"] == "diff could not be parsed"
    assert PRCommenter._coverage_note(cov) == (
        "**Model review coverage incomplete:** no model review ran")


def test_control_an_unparseable_diff_with_review_off_stays_complete():
    r = DiffAnalyzer(ai_review=False).analyze(UNPARSEABLE)
    assert r.parse_error is True
    assert r.review_coverage["complete"] is True
    assert PRCommenter._coverage_note(r.review_coverage) == ""
