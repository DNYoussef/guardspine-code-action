from .Repository import Repository


class _Requester:
    """GraphQL `viewer`, answered as the stub's comments are authored: by the
    Actions bot, with the login those comments carry."""

    def graphql_query(self, query, variables):
        return {}, {"data": {"viewer": {"login": "github-actions[bot]"}}}


class Github:
    """Minimal stub of PyGithub.Github used for offline testing."""

    def __init__(self, token: str | None = None, *args, **kwargs):
        self.token = token
        self.requester = _Requester()

    def get_repo(self, full_name: str):
        return Repository(full_name)
