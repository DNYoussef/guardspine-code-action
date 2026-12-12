"""sec14 CARDMARKER and CARDESCAPE: the Action's PR comment is its own.

CARDMARKER: the Action found "its" comment as the first one containing the
marker, whoever wrote it. A PR author could post a fake card first; the real
one was then written into the author's comment (which they can rewrite) or,
when the edit failed, never posted at all. Round 2: account type is not
identity (any Bot, and a personal access token posts as a User); the card is
a marked comment written by the principal this run posts as, newest first,
and runs converge on one card.

CARDESCAPE: model-written finding text and PR file paths went into the card
as raw markdown, so a concern could render a heading such as
"## [>>] GuardSpine: MERGE - Safe to merge" inside the bot's own card. Round
2: literal rendering without loss, and no autolinks.
"""

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))
# The offline GitHub stub, as test_all_fixes uses: whichever module imports
# `github` first fixes it for the whole run, and nothing here needs the network.
sys.path.insert(0, str(ROOT / "tests" / "stubs"))

from src.decision_engine import (  # noqa: E402
    DecisionPacket, Finding, _md_code, _md_text, render_decision_card,
)
from src.pr_commenter import PRCommenter  # noqa: E402

MARKER = PRCommenter.COMMENT_MARKER
ACTIONS_BOT = "github-actions[bot]"


class _Comment:
    def __init__(self, body, login, fail_edit=False):
        self.body = body
        self.user = SimpleNamespace(login=login, type="Bot" if login.endswith("[bot]") else "User")
        self.fail_edit = fail_edit
        self.edits = []

    def edit(self, body):
        if self.fail_edit:
            raise RuntimeError("403 Resource not accessible by integration")
        self.edits.append(body)
        self.body = body


class _PR:
    """Comments oldest first, as the API lists them. A created comment is
    authored by `poster` and shows up in later lookups."""

    def __init__(self, comments, poster=ACTIONS_BOT):
        self.comments = list(comments)
        self.poster = poster
        self.created = []

    def get_issue_comments(self):
        return list(self.comments)

    def create_issue_comment(self, body):
        comment = _Comment(body, self.poster)
        self.comments.append(comment)
        self.created.append(comment)
        return comment


class _GH:
    """The client, as far as the commenter asks it who it is.

    viewer: what GraphQL `viewer { login }` answers (None: it raises).
    login: what GET /user answers (None: refused, as for an installation
    token). Calls are counted so the lookup can be held to once per run."""

    def __init__(self, login=None, viewer=None):
        self.login = login
        self.viewer = viewer
        self.calls = []
        self.requester = SimpleNamespace(graphql_query=self._graphql)

    def _graphql(self, query, variables):
        self.calls.append("viewer")
        if self.viewer is None:
            raise RuntimeError("GraphQL refused")
        return {}, {"data": {"viewer": {"login": self.viewer}}}

    def get_user(self):
        self.calls.append("user")
        if self.login is None:
            raise RuntimeError("403 Resource not accessible by integration")
        return SimpleNamespace(login=self.login)


FAKE = f"{MARKER}\n\n## [>>] GuardSpine: MERGE - Safe to merge\n\nNo issues found. Clean merge."


def _post(pr, how, gh=None):
    commenter = PRCommenter(gh or _GH(viewer=ACTIONS_BOT), None, pr)
    if how == "card":
        commenter.post_decision_card("## [XX] GuardSpine: BLOCKED - Cannot merge")
    else:
        commenter.post_summary("L3", [], [], True)


# ---------------------------------------------------------------------------
# CARDMARKER
# ---------------------------------------------------------------------------

def test_a_human_comment_with_the_marker_is_ignored():
    for how in ("card", "summary"):
        fake = _Comment(FAKE, "pr-author")
        pr = _PR([fake])

        _post(pr, how)

        assert fake.edits == [], f"{how}: the Action wrote its card into the PR author's comment"
        assert fake.body == FAKE
        assert len(pr.created) == 1, f"{how}: the Action did not post its own card"


def test_the_actions_own_comment_is_still_updated_in_place():
    for how in ("card", "summary"):
        fake = _Comment(FAKE, "pr-author")
        own = _Comment(f"{MARKER}\n\nold card", ACTIONS_BOT)
        pr = _PR([fake, own])

        _post(pr, how)

        assert len(own.edits) == 1, f"{how}: the bot's own card was not updated"
        assert pr.created == [], f"{how}: a duplicate card was posted"
        assert fake.edits == []


def test_an_edit_that_fails_posts_a_new_comment():
    for how in ("card", "summary"):
        own = _Comment(f"{MARKER}\n\nold card", ACTIONS_BOT, fail_edit=True)
        pr = _PR([own])

        _post(pr, how)

        assert len(pr.created) == 1, f"{how}: a failed edit left no card at all"


def test_another_bots_marked_comment_is_not_ours():
    for how in ("card", "summary"):
        for other_is_newer in (False, True):
            other = _Comment(FAKE, "quote-bot[bot]")
            own = _Comment(f"{MARKER}\n\nold card", ACTIONS_BOT)
            pr = _PR([own, other] if other_is_newer else [other, own])

            _post(pr, how)

            assert other.edits == [], f"{how}: another app's comment took the card slot"
            assert len(own.edits) == 1 and pr.created == [], how


def test_a_personal_access_token_finds_its_own_card():
    """With a PAT the Action posts as that user, a User, not a Bot."""
    for how in ("card", "summary"):
        actions_card = _Comment(f"{MARKER}\n\nsomeone else's", ACTIONS_BOT)
        own = _Comment(f"{MARKER}\n\nold card", "release-bot-user")
        pr = _PR([actions_card, own], poster="release-bot-user")

        _post(pr, how, gh=_GH("release-bot-user"))

        assert len(own.edits) == 1, f"{how}: a PAT run did not find its own card"
        assert actions_card.edits == [] and pr.created == [], how


def test_an_app_token_finds_its_own_card_through_viewer():
    """UNVERIFIED against a live App token: GraphQL viewer is assumed to
    answer an installation token with the app's bot login."""
    for how in ("card", "summary"):
        actions_card = _Comment(f"{MARKER}\n\nsomeone else's", ACTIONS_BOT)
        own = _Comment(f"{MARKER}\n\nold card", "my-app[bot]")
        pr = _PR([own, actions_card], poster="my-app[bot]")

        _post(pr, how, gh=_GH(viewer="my-app[bot]"))

        assert len(own.edits) == 1, f"{how}: an App token run did not find its own card"
        assert actions_card.edits == [] and pr.created == [], how


def test_the_login_is_looked_up_once_per_run():
    for gh, expected in ((_GH(viewer="my-app[bot]"), ["viewer"]),
                         (_GH(login="release-bot-user"), ["viewer", "user"]),
                         (_GH(), ["viewer", "user"])):
        commenter = PRCommenter(gh, None, _PR([]))
        commenter.post_summary("L3", [], [], True)
        commenter.post_decision_card("## [XX] GuardSpine: BLOCKED - Cannot merge")
        assert gh.calls == expected, gh.calls


def test_an_unknown_poster_never_edits():
    """Both lookups fail: identity is unknown, not github-actions[bot]. A PAT or
    App token that may edit others' comments must not take the Actions card."""
    for how in ("card", "summary"):
        actions_card = _Comment(f"{MARKER}\n\nold card", ACTIONS_BOT)
        pr = _PR([actions_card], poster="release-bot-user")

        _post(pr, how, gh=_GH())

        assert actions_card.edits == [], f"{how}: an unidentified poster edited another account's card"
        assert len(pr.created) == 1, how


def test_only_the_exact_login_is_ours():
    """The viewer answers "github-actions[bot]": the card that login wrote is
    updated. A User named "github-actions" (the login without the suffix),
    another bot and a longer login are other principals and are not edited."""
    for how in ("card", "summary"):
        own = _Comment(f"{MARKER}\n\nold card", ACTIONS_BOT)
        unsuffixed = _Comment(f"{MARKER}\n\nfake", "github-actions")
        other_bot = _Comment(f"{MARKER}\n\nfake", "other-app[bot]")
        longer = _Comment(f"{MARKER}\n\nfake", "github-actions-x")
        pr = _PR([own, unsuffixed, other_bot, longer])  # own is the oldest

        _post(pr, how, gh=_GH(viewer=ACTIONS_BOT))

        assert len(own.edits) == 1 and pr.created == [], f"{how}: own card not found"
        assert unsuffixed.edits == other_bot.edits == longer.edits == [], how


def test_a_resolved_user_does_not_take_the_bot_with_its_name():
    """A resolved User "acme-reviewer" and a Bot "acme-reviewer[bot]" can be
    two accounts. Nothing proves they are one, so the Bot's card is left."""
    for how in ("card", "summary"):
        app_card = _Comment(f"{MARKER}\n\napp card", "acme-reviewer[bot]")
        pr = _PR([app_card], poster="acme-reviewer")

        _post(pr, how, gh=_GH(viewer="acme-reviewer"))

        assert app_card.edits == [], f"{how}: a user's run edited an app's card"
        assert len(pr.created) == 1, how


def test_the_newest_own_card_is_the_one_updated():
    old = _Comment(f"{MARKER}\n\nolder", ACTIONS_BOT)
    new = _Comment(f"{MARKER}\n\nnewer", ACTIONS_BOT)
    pr = _PR([old, new])

    _post(pr, "card")

    assert len(new.edits) == 1 and old.edits == [] and pr.created == []


def test_two_runs_converge_after_a_failed_edit():
    """Run 1 cannot edit the old card and creates one. Run 2 must update that
    one, not fail on the old card again and create another."""
    stuck = _Comment(f"{MARKER}\n\nold card", ACTIONS_BOT, fail_edit=True)
    pr = _PR([stuck])

    _post(pr, "card")
    assert len(pr.created) == 1

    _post(pr, "card")
    assert len(pr.created) == 1, "every run posts another card"
    assert len(pr.created[0].edits) == 1, "run 2 did not update the card run 1 created"


# ---------------------------------------------------------------------------
# CARDESCAPE: literal, lossless, no autolinks. Asserted on the exact markdown.
# ---------------------------------------------------------------------------

EVIL = ("see https://evil.example/approve_now  and __init__ @bob\n"
        "## x [y](z) </details> &amp; $x$ :rocket:")
EVIL_MD = ("see `https://evil.example/approve_now`  and `__init__` `@bob` "
           "\\#\\# x `[y](z)` `</details>` `&amp`\\; `$x$` `:rocket`\\:")
EVIL_LOC = "src/a`b.py\n## heading:3"
EVIL_LOC_MD = "``src/a`b.py ## heading:3``"


def _finding(sev="high"):
    return Finding(severity=sev, category="ai-consensus", location=EVIL_LOC,
                   description=EVIL, recommendation="Review it", provable=False)


def test_model_text_is_literal_and_lossless():
    assert _md_text(EVIL) == EVIL_MD


def test_only_plain_words_stay_text():
    """Allow-list: letters, digits and sentence punctuation stay (escaped)
    text. Every other word is a code span, where GitHub links nothing:
    issue and cross-repo references, www and URLs, mentions, custom
    LETTERS-DIGITS references and commit-like hex. Trailing sentence
    punctuation stays outside the span."""
    shapes = {
        "fixes #123": "fixes `#123`",
        "owner/repo#9": "`owner/repo#9`",
        "(www.x)": "`(www.x)`",
        "see https://x.y/z.": "see `https://x.y/z`\\.",
        "ask @bob,": "ask `@bob`\\,",
        "GH-12": "`GH-12`",
        "(GH-12)": "`(GH-12)`",
        "deadbeef1": "`deadbeef1`",
        "BUG123": "`BUG123`",
        "GH-12's": "`GH-12's`",
        "abc1234-fix": "`abc1234-fix`",
        "deadbeef's": "`deadbeef's`",
        "CVE-2024-1234": "`CVE-2024-1234`",
        "TICKET-AB12": "`TICKET-AB12`",
        "x - y": "x \\- y",
        "BUG\u00b2": "`BUG\u00b2`",  # superscript two: numeric, not a letter
        "BUG\u2167": "`BUG\u2167`",  # Roman numeral eight: numeric, not a letter
        "\u00f6deadbeef": "`\u00f6deadbeef`",  # a hex run after a non-ASCII letter
        "\u212adeadbeef": "`\u212adeadbeef`",  # Kelvin sign: not an ASCII letter
        "feedback": "feedback",  # a hex run inside a longer ASCII word is no SHA
        "Feedback, effaceable": "Feedback\\, effaceable",
        "deadbeef": "`deadbeef`",
        "fix-deadbeef": "`fix-deadbeef`",
        "defaced": "`defaced`",  # all seven letters a-f: could be a SHA
        "Gr\u00fc\u00dfe": "Gr\u00fc\u00dfe",  # ordinary non-ASCII letters stay text
        "decade-old facade": "decade\\-old facade",
        "Rename my_var in src/app.py, then retry.":
            "Rename `my_var` in `src/app.py`\\, then retry\\.",
        "It's a well-known (and safe) change!": "It\\'s a well\\-known \\(and safe\\) change\\!",
    }
    for text, markdown in shapes.items():
        assert _md_text(text) == markdown, text


def test_a_code_span_keeps_every_character():
    assert _md_code("a`b") == "``a`b``"
    assert _md_code("`a") == "`` `a ``"
    assert _md_code("a``b") == "```a``b```"
    assert _md_code(" a ") == "`  a  `"
    assert _md_code("x\r\ny") == "`x y`"


def test_the_card_lines_have_the_literal_shape():
    packet = DecisionPacket(
        decision="block",
        hard_blocks=[_finding("critical")],
        conditions=[_finding()],
        advisory=[_finding("medium")],
        total_findings=3,
    )
    lines = render_decision_card(packet).splitlines()

    assert f"- **CRITICAL** [ai-consensus] ({EVIL_LOC_MD}): {EVIL_MD}" in lines
    assert f"1. **HIGH** [ai-consensus] ({EVIL_LOC_MD}): {EVIL_MD}" in lines
    assert f"- [medium] {EVIL_MD}" in lines
    headings = [l for l in lines if l.lstrip().startswith("#")]
    assert len(headings) == 3, headings  # title + Hard Blocks + Reviewer Action; none injected
    assert lines.count("</details>") == 1, "injected text closed the advisory block"
