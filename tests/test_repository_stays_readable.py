"""A redacted evidence bundle keeps the repository name readable.

The backend files a bundle under a project only when context.repository names
that project's repository. The PII engine hides most owner/name strings, so
without this a shield-on bundle verified but could not be filed anywhere.

These drive main() with the REAL engine (pii-shield-wasi, nothing patched in
PIIShieldClient) and the real BundleGenerator, and check the saved, signed
bundle with the Action's verifier and the kernel's.
"""
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from guardspine_kernel.verify import verify_bundle

from entrypoint import main
from src.bundle_generator import verify_bundle_chain
from src.pii_shield import PIIShieldClient
from tests.test_entrypoint_pii_shield import _make_env, _make_stubs

REPO = "acme/payments-api"
EMAIL = "jane.doe@example.com"
LOGIN = "stub-user"  # the PR author; the engine does not hide this one
TITLE = f"Move {REPO} billing for {EMAIL}"


def _engine_hides(document):
    client = PIIShieldClient(enabled=True, mode="auto")
    out, _ = client.sanitize_json_document(document, purpose="evidence_bundle")
    return out


def _run():
    """Run main() once with the shield on; return (exit code, bundle, AI input)."""
    StubAnalyzer, StubClassifier, packet, _ = _make_stubs()
    # A real string: left a MagicMock, its repr (with a random id) lands in the
    # bundle's summary, and the real engine sometimes returns that as non-JSON.
    packet.effective_decision = "merge"
    raw_diff = (
        "diff --git a/billing.py b/billing.py\n+++ b/billing.py\n@@ -1,0 +1,2 @@\n"
        f"+UPSTREAM = \"{REPO}\"\n+CONTACT = \"{EMAIL}\"\n"
    )
    seen = {}

    class CapturingAnalyzer(StubAnalyzer):
        def analyze(self, diff_content, **kw):
            seen["ai"] = kw.get("ai_diff_content")
            return super().analyze(diff_content, **kw)

    key = ed25519.Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        event_path = workspace / "event.json"
        event_path.write_text(json.dumps({"pull_request": {"number": 2}}), encoding="utf-8")
        pr = MagicMock(number=2, title=TITLE, state="open", mergeable=True, created_at=None)
        pr.user.login = LOGIN
        pr.base.ref, pr.head.ref = "main", "feature"
        pr.base.sha, pr.head.sha = "b" * 40, "abc1234"
        gh = MagicMock()
        gh.get_repo.return_value.get_pull.return_value = pr
        env = _make_env(workspace, event_path, **{
            "GITHUB_REPOSITORY": REPO,
            "INPUT_GENERATE_BUNDLE": "true",
            "INPUT_PII_SHIELD_MODE": "auto",
            "INPUT_PII_SHIELD_ENDPOINT": "",
            "INPUT_PII_SHIELD_FAIL_CLOSED": "true",
            "INPUT_PII_SHIELD_SANITIZE_SARIF": "false",
            "INPUT_ATTESTATION_KEY": private_pem,
            "INPUT_ATTESTATION_KEY_ID": "test-key",
        })
        with patch.dict(os.environ, env, clear=False), \
             patch("entrypoint.Github", return_value=gh), \
             patch("entrypoint.fetch_pr_diff", return_value=raw_diff), \
             patch("entrypoint.DiffAnalyzer", CapturingAnalyzer), \
             patch("entrypoint.RiskClassifier", StubClassifier), \
             patch("entrypoint.DecisionEngine") as mock_engine, \
             patch("entrypoint.render_decision_card", return_value="card"), \
             patch("entrypoint.collect_human_approvals", return_value=([], "none")):
            mock_engine.return_value.decide.return_value = packet
            with pytest.raises(SystemExit) as ctx:
                main()
        saved = list((workspace / ".guardspine" / "bundles").glob("*.json"))
        assert saved, "no bundle was saved"
        bundle = json.loads(saved[0].read_text(encoding="utf-8"))
    ok, message = verify_bundle_chain(bundle)
    assert ok, message
    kernel = verify_bundle(bundle, public_keys={"test-key": public_pem})
    assert kernel["valid"], kernel["errors"][:3]
    return ctx.value.code, bundle, seen.get("ai")


def test_the_author_login_goes_to_the_engine_and_the_actions_actor_does_not():
    """The Action's own actor name is one of its own strings; the PR
    author's login is not, so the engine still sees it."""
    real = PIIShieldClient._engine_redact
    sent = []

    def spy(self, line):
        sent.append(line)
        return real(self, line)
    with patch.object(PIIShieldClient, "_engine_redact", spy):
        _run()
    assert LOGIN in sent
    assert "guardspine-codeguard" not in sent


def test_the_engine_hides_this_repository_name_on_its_own():
    """The control: without this the tests below would prove nothing."""
    hidden = _engine_hides({"context": {"repository": REPO}})
    assert hidden["context"]["repository"] != REPO
    assert "[HIDDEN:" in hidden["context"]["repository"]


def test_the_repository_name_stays_readable_and_the_bundle_verifies():
    code, bundle, _ = _run()
    assert code == 0
    assert bundle["signatures"], "the bundle should be signed"
    assert bundle["sanitization"]["status"] == "sanitized"
    assert bundle["context"]["repository"] == REPO


def test_only_context_repository_is_put_back():
    """The same string anywhere else (title, diff) stays hidden, and so do the
    actor and the email. The readable value comes from GITHUB_REPOSITORY via
    BundleGenerator, not from the title or the diff."""
    _, bundle, ai_input = _run()
    text = json.dumps(bundle)
    assert text.count(REPO) == 1, "the repository name must appear once, in context.repository"
    assert EMAIL not in text
    title = bundle["events"][0]["data"]["title"]
    assert REPO not in title and EMAIL not in title and "[HIDDEN:" in title
    # The Action's own actor name is one of its own strings and skips the
    # engine; the PR author's login still goes to it. Actors are not put back.
    actors = [e["actor"] for e in bundle["events"]]
    assert actors[1:] == ["guardspine-codeguard"] * (len(actors) - 1), actors
    assert ai_input is not None and REPO not in ai_input and EMAIL not in ai_input
