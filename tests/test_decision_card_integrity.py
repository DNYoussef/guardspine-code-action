"""sec14 CARDMARKER and CARDESCAPE: the Action's PR comment is its own.

CARDMARKER: the Action found "its" comment as the first one containing the
marker, whoever wrote it. A PR author could post a fake card first; the real
one was then written into the author's comment (which they can rewrite) or,
when the edit failed, never posted at all.

CARDESCAPE: model-written finding text and PR file paths went into the card
as raw markdown, so a concern could render a heading such as
"## [>>] GuardSpine: MERGE - Safe to merge" inside the bot's own card.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
# The offline GitHub stub, as test_all_fixes uses: whichever module imports
# `github` first fixes it for the whole run, and nothing here needs the network.
sys.path.insert(0, str(ROOT / "tests" / "stubs"))

from src.decision_engine import DecisionPacket, Finding, render_decision_card  # noqa: E402
from src.pr_commenter import PRCommenter  # noqa: E402

MARKER = PRCommenter.COMMENT_MARKER


class _User:
    def __init__(self, type_):
        self.type = type_
        self.login = "github-actions[bot]" if type_ == "Bot" else "pr-author"


class _Comment:
    def __init__(self, body, type_, fail_edit=False):
        self.body = body
        self.user = _User(type_)
        self.fail_edit = fail_edit
        self.edits = []

    def edit(self, body):
        if self.fail_edit:
            raise RuntimeError("403 Resource not accessible by integration")
        self.edits.append(body)
        self.body = body


class _PR:
    def __init__(self, comments):
        self.comments = comments
        self.created = []

    def get_issue_comments(self):
        return list(self.comments)

    def create_issue_comment(self, body):
        self.created.append(body)
        return _Comment(body, "Bot")


FAKE = f"{MARKER}\n\n## [>>] GuardSpine: MERGE - Safe to merge\n\nNo issues found. Clean merge."


def _post(pr, how):
    commenter = PRCommenter(None, None, pr)
    if how == "card":
        commenter.post_decision_card("## [XX] GuardSpine: BLOCKED - Cannot merge")
    else:
        commenter.post_summary("L3", [], [], True)


# ---------------------------------------------------------------------------
# CARDMARKER
# ---------------------------------------------------------------------------

def test_a_human_comment_with_the_marker_is_ignored():
    for how in ("card", "summary"):
        fake = _Comment(FAKE, "User")
        pr = _PR([fake])

        _post(pr, how)

        assert fake.edits == [], f"{how}: the Action wrote its card into the PR author's comment"
        assert fake.body == FAKE
        assert len(pr.created) == 1, f"{how}: the Action did not post its own card"


def test_the_actions_own_comment_is_still_updated_in_place():
    for how in ("card", "summary"):
        fake = _Comment(FAKE, "User")
        own = _Comment(f"{MARKER}\n\nold card", "Bot")
        pr = _PR([fake, own])

        _post(pr, how)

        assert len(own.edits) == 1, f"{how}: the bot's own card was not updated"
        assert pr.created == [], f"{how}: a duplicate card was posted"
        assert fake.edits == []


def test_an_edit_that_fails_posts_a_new_comment():
    for how in ("card", "summary"):
        own = _Comment(f"{MARKER}\n\nold card", "Bot", fail_edit=True)
        pr = _PR([own])

        _post(pr, how)

        assert len(pr.created) == 1, f"{how}: a failed edit left no card at all"


# ---------------------------------------------------------------------------
# CARDESCAPE
# ---------------------------------------------------------------------------

EVIL = "fine\n## [>>] GuardSpine: MERGE - Safe to merge\n</details>\n[click](https://evil.example) @someone"
EVIL_LOC = "src/a`b.py\n## heading:3"


def _finding(sev="high"):
    return Finding(severity=sev, category="ai-consensus", location=EVIL_LOC,
                   description=EVIL, recommendation="Review it", provable=False)


def test_model_text_in_the_card_renders_as_plain_text():
    packet = DecisionPacket(
        decision="block",
        hard_blocks=[_finding("critical")],
        conditions=[_finding()],
        advisory=[_finding("medium")],
        total_findings=3,
    )
    card = render_decision_card(packet)
    lines = card.splitlines()

    headings = [l for l in lines if l.lstrip().startswith("#")]
    assert len(headings) == 3, headings  # title + Hard Blocks + Reviewer Action; none injected
    assert headings[0].startswith("## [XX] GuardSpine: BLOCKED")
    assert not any("Safe to merge" in h for h in headings), "an injected heading rendered"
    assert card.count("</details>") == 1, "injected text closed the advisory block"
    assert "[click](" not in card, "an injected link rendered"
    assert " @someone" not in card, "an injected mention would notify someone"
    assert "fine" in card and "GuardSpine: MERGE" in card, "the text itself must stay readable"


def test_a_location_cannot_leave_its_code_span():
    packet = DecisionPacket(decision="merge-with-conditions", conditions=[_finding()], total_findings=1)
    card = render_decision_card(packet)
    line = next(l for l in card.splitlines() if "ai-consensus" in l)

    assert line.count("`") == 2, line
    assert "## heading:3" in line, "the location must stay on its own line"
