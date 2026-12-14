from datetime import datetime, timezone
import os


class _Actor:
    def __init__(self, login: str, type_: str = "User"):
        self.login = login
        self.type = type_


class _Branch:
    def __init__(self, ref: str, sha: str):
        self.ref = ref
        self.sha = sha


class Comment:
    def __init__(self, body: str):
        self.body = body
        # Only the Action creates comments here, and on GitHub its comments
        # are authored by github-actions[bot], a Bot (see PRCommenter).
        self.user = _Actor("github-actions[bot]", "Bot")

    def edit(self, body: str):
        self.body = body


class PullRequest:
    """Stub pull request with minimal surface."""

    def __init__(self, number: int, diff_url: str | None = None):
        self.number = number
        self.diff_url = diff_url or os.environ.get("STUB_DIFF_URL", "")
        self.title = "Stub PR"
        self.base = _Branch("main", "0" * 40)
        self.head = _Branch("feature", os.environ.get("GITHUB_SHA") or "0" * 40)
        self.user = _Actor("stub-user")
        self.created_at = datetime.now(timezone.utc)
        self._comments: list[Comment] = []

    def get_issue_comments(self):
        return self._comments

    def get_reviews(self):
        # No human reviews on a stub pull request.
        return []

    def create_issue_comment(self, body: str):
        self._comments.append(Comment(body))
        return self._comments[-1]
