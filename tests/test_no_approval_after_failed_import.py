"""The approval record names a bundle. It is posted only when that bundle
reached the dashboard, so the dashboard never lists an approval for evidence
it does not hold. Runs main() end to end with the offline harness."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

# The harness module puts the offline GitHub stub on sys.path; import it first.
from test_truncated_review_is_not_complete import _diff, _run_main  # noqa: E402
import entrypoint  # noqa: E402

ENV = {
    "INPUT_GENERATE_BUNDLE": "true",
    "INPUT_GUARDSPINE_API_URL": "https://dashboard.example.test",
    "INPUT_GUARDSPINE_API_KEY": "gsk_test",
}


def _posts(monkeypatch, import_reply):
    calls = []

    def fake_post(url, key, path, payload):
        calls.append(path)
        return import_reply if path == "/bundles/import" else {}

    monkeypatch.setattr(entrypoint, "_post_to_backend", fake_post)
    return calls


@pytest.mark.parametrize("reply", [None, {"verified": False}])
def test_no_approval_is_posted_when_the_import_failed(tmp_path, monkeypatch, reply):
    calls = _posts(monkeypatch, reply)
    _run_main(tmp_path, monkeypatch, _diff(100), env=ENV)

    assert calls == ["/bundles/import"], calls


def test_control_the_approval_is_posted_after_a_good_import(tmp_path, monkeypatch):
    calls = _posts(monkeypatch, {"verified": True})
    _run_main(tmp_path, monkeypatch, _diff(100), env=ENV)

    assert calls == ["/bundles/import", "/approvals"], calls
