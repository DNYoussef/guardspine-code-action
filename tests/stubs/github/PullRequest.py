from datetime import datetime, timezone
from pathlib import Path
import hashlib
import os


class _Actor:
    def __init__(self, login: str):
        self.login = login


class _Branch:
    def __init__(self, ref: str, sha: str | None = None):
        self.ref = ref
        self.sha = sha


def _served_diff() -> str:
    """The diff entrypoint.fetch_pr_diff serves under STUB_DIFF_PATH, found
    and read the same way; empty when there is none."""
    stub = os.environ.get("STUB_DIFF_PATH")
    if not stub:
        return ""
    path = Path(stub)
    if not path.is_absolute():
        path = Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve() / path
    return path.read_text(encoding="utf-8") if path.exists() else ""


class Comment:
    def __init__(self, body: str):
        self.body = body

    def edit(self, body: str):
        self.body = body


class PullRequest:
    """Stub pull request with minimal surface."""

    def __init__(self, number: int, diff_url: str | None = None):
        self.number = number
        self.diff_url = diff_url or os.environ.get("STUB_DIFF_URL", "")
        self.title = "Stub PR"
        self.base = _Branch("main")
        # A stub PR has no real commits. Its head SHA is the SHA-1 of the diff
        # it serves, so it is stable within a run (main() reads it again after
        # the reviews) and changes whenever that diff changes.
        self.head = _Branch("feature", hashlib.sha1(_served_diff().encode("utf-8")).hexdigest())
        self.user = _Actor("stub-user")
        self.created_at = datetime.now(timezone.utc)
        self._comments: list[Comment] = []

    def get_reviews(self):
        """No one has reviewed a stub PR."""
        return []

    def get_issue_comments(self):
        return self._comments

    def create_issue_comment(self, body: str):
        self._comments.append(Comment(body))
        return self._comments[-1]
