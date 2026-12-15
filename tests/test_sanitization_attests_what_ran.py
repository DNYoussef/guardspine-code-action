"""The bundle's sanitization block says what ran, per stage, for each mode.

These drive main() with the real PIIShieldClient built from the action
inputs, the real BundleGenerator, and check every saved bundle with both
the Action's verifier and the kernel's. Only the engine call itself
(_redact) is replaced, so each case is deterministic; everything between
the inputs and the saved bundle is the shipped code.
"""
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from guardspine_kernel.verify import verify_bundle

from entrypoint import main
from src.bundle_generator import verify_bundle_chain
from src.pii_shield import PIIShieldClient
from tests.test_entrypoint_pii_shield import _make_env, _make_stubs

TOKEN = "[HIDDEN:abc123]"
EMAIL = "jane.doe@example.com"


def _engine_hides(word):
    def redact(self, text):
        return text.replace(word, TOKEN)
    return redact


def _engine_fails(self, text):
    raise RuntimeError("engine down")


def _fails_for(purpose):
    """sanitize_json_document that raises for one stage, runs for the rest."""
    real = PIIShieldClient.sanitize_json_document

    def sanitize(self, document, **kw):
        if kw.get("purpose") == purpose:
            raise RuntimeError("engine down")
        return real(self, document, **kw)
    return patch.object(PIIShieldClient, "sanitize_json_document", sanitize)


def _run(engine, findings=(), extra=(), public_keys=None, **inputs):
    """Run main() once; return (exit code, saved bundle or None).

    A saved bundle must verify, with the Action's verifier and the kernel's
    (given public_keys when the bundle is signed).
    """
    StubAnalyzer, StubClassifier, packet, raw_diff = _make_stubs()
    if findings:
        StubClassifier.classify = lambda self, analysis: {
            "risk_tier": "L0", "risk_drivers": [], "findings": list(findings),
            "scores": {}, "rationale": "ok"}
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        event_path = workspace / "event.json"
        event_path.write_text(json.dumps({"pull_request": {"number": 2}}), encoding="utf-8")
        pr = MagicMock(number=2, title=f"Fix login for {EMAIL}", state="open",
                       mergeable=True, created_at=None)
        pr.user.login = "alice"
        pr.base.ref, pr.head.ref = "main", "feature"
        pr.base.sha, pr.head.sha = "b" * 40, "abc1234"
        gh = MagicMock()
        gh.get_repo.return_value.get_pull.return_value = pr
        env = _make_env(workspace, event_path, **{
            "INPUT_GENERATE_BUNDLE": "true",
            "INPUT_PII_SHIELD_SANITIZE_SARIF": "false",
            # No endpoint anywhere: the case the inputs documentation is about.
            "INPUT_PII_SHIELD_ENDPOINT": "",
            **inputs,
        })
        with patch.dict(os.environ, env, clear=False), \
             patch.object(PIIShieldClient, "_redact", engine), \
             patch("entrypoint.Github", return_value=gh), \
             patch("entrypoint.fetch_pr_diff", return_value=raw_diff), \
             patch("entrypoint.DiffAnalyzer", StubAnalyzer), \
             patch("entrypoint.RiskClassifier", StubClassifier), \
             patch("entrypoint.DecisionEngine") as mock_engine, \
             patch("entrypoint.render_decision_card", return_value="card"), \
             patch("entrypoint.collect_human_approvals", return_value=([], "none")):
            mock_engine.return_value.decide.return_value = packet
            for p in extra:
                p.start()
            try:
                with pytest.raises(SystemExit) as ctx:
                    main()
            finally:
                for p in extra:
                    p.stop()
        saved = list((workspace / ".guardspine" / "bundles").glob("*.json"))
        bundle = json.loads(saved[0].read_text(encoding="utf-8")) if saved else None
        if bundle is not None:
            ok, message = verify_bundle_chain(bundle)
            assert ok, message
            kernel = verify_bundle(bundle, public_keys=public_keys)
            assert kernel["valid"], kernel["errors"][:3]
        return ctx.value.code, bundle


def test_auto_mode_without_an_endpoint_attests_the_engine_that_changed_the_text():
    code, bundle = _run(_engine_hides("x = 1"), INPUT_PII_SHIELD_MODE="auto")
    assert code == 0
    block = bundle["sanitization"]
    assert block["stages"]["ai_prompt"] == {
        "mode": "wasm-local", "provider": "pii-shield-wasi", "text_changed": True}
    assert block["method"] == "deterministic_hmac"
    assert block["status"] == "sanitized"


def test_the_bundle_stage_does_not_redact_the_attestation_itself():
    """The real engine has been seen hiding "pii-shield-wasi" inside the
    block when it sanitizes the bundle. The saved block must be the summary
    as recorded, and it must include the bundle stage."""
    def engine(self, text):
        return text.replace("x = 1", TOKEN).replace("pii-shield-wasi", TOKEN)
    code, bundle = _run(engine, INPUT_PII_SHIELD_MODE="auto",
                        INPUT_PII_SHIELD_SANITIZE_BUNDLE="true")
    assert code == 0
    for block in (bundle["sanitization"], bundle["analysis_snapshot"]["sanitization"]):
        assert block["stages"]["ai_prompt"]["provider"] == "pii-shield-wasi"
        assert block["stages"]["evidence_bundle"]["provider"] == "pii-shield-wasi"
        assert block["token_format"] == "[HIDDEN:<id>]"


def test_auto_mode_that_found_nothing_says_the_engine_ran_and_changed_nothing():
    code, bundle = _run(_engine_hides("not in the diff"), INPUT_PII_SHIELD_MODE="auto")
    assert code == 0
    block = bundle["sanitization"]
    assert block["stages"]["ai_prompt"] == {
        "mode": "wasm-local", "provider": "pii-shield-wasi", "text_changed": False}
    assert block["status"] == "none"


def test_auto_mode_engine_failure_fail_open_attests_that_nothing_ran():
    code, bundle = _run(_engine_fails, INPUT_PII_SHIELD_MODE="auto",
                        INPUT_PII_SHIELD_FAIL_CLOSED="false")
    assert code == 0
    block = bundle["sanitization"]
    assert block["stages"]["ai_prompt"]["provider"] == "passthrough"
    assert block["stages"]["ai_prompt"]["text_changed"] is False
    assert block["method"] == "none"
    assert block["status"] == "failed_open"


def test_auto_mode_engine_failure_fail_closed_stops_before_any_bundle():
    code, bundle = _run(_engine_fails, INPUT_PII_SHIELD_MODE="auto",
                        INPUT_PII_SHIELD_FAIL_CLOSED="true")
    assert code == 1
    assert bundle is None


def test_a_bundle_the_engine_redacted_still_verifies():
    """Redacting the finished bundle changes event content; the saved chain
    must cover the redacted content. The real engine has also been seen
    hiding an event_type, which is structure, not diff content."""
    hid = []

    def engine(self, text):
        # The engine is handed one string value at a time, so a timestamp
        # arrives as the bare value.
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\S+", text) or text == "pr_submitted":
            hid.append(text)
            return TOKEN
        return text.replace(EMAIL, TOKEN)
    code, bundle = _run(engine, INPUT_PII_SHIELD_MODE="auto")
    assert code == 0
    # Hidden by the engine, then put back.
    assert bundle["created_at"] in hid and "pr_submitted" in hid
    first = bundle["events"][0]
    assert first["data"]["title"] == f"Fix login for {TOKEN}"
    assert first["event_type"] == "pr_submitted"
    assert EMAIL not in json.dumps(bundle)
    assert bundle["sanitization"]["stages"]["evidence_bundle"]["text_changed"] is True


def test_an_engine_error_message_is_not_put_back_after_bundle_redaction():
    """The diff stage fails open with an exception whose text carries a
    marker; the bundle stage redacts it. Restoring the Action's own records
    must keep the exception type and leave the message as redacted."""
    marker = "MARKER-7f3a"

    def engine(self, text):
        if text == "x = 1":  # the diff's one content line
            raise RuntimeError(f"engine down near {marker}")
        return text.replace(marker, TOKEN)
    code, bundle = _run(engine, INPUT_PII_SHIELD_MODE="auto",
                        INPUT_PII_SHIELD_FAIL_CLOSED="false")
    assert code == 0
    assert marker not in json.dumps(bundle)
    for block in (bundle["analysis_snapshot"]["pii_shield"],
                  bundle["events"][1]["data"]["pii_shield"]):
        assert block["details"]["engine_error_type"] == "RuntimeError"
        assert block["provider"] == "passthrough"


def test_a_signed_redacted_bundle_verifies_with_the_public_key_only():
    """README: a signed bundle passes the kernel's verify_bundle only when the
    caller supplies the matching public key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    code, bundle = _run(_engine_hides(EMAIL), public_keys={"test-key": public_pem},
                        INPUT_PII_SHIELD_MODE="auto", INPUT_ATTESTATION_KEY=private_pem,
                        INPUT_ATTESTATION_KEY_ID="test-key")
    assert code == 0
    assert bundle["signatures"] and EMAIL not in json.dumps(bundle)
    assert not verify_bundle(bundle)["valid"]
    ok, message = verify_bundle_chain(bundle, trusted_keys={"test-key": public_pem},
                                      require_signature=True)
    assert ok, message


def test_a_bundle_stage_failure_fail_open_still_verifies():
    """The analysis event hashes a snapshot of the summary; marking the bundle
    stage failed afterwards must not change what was hashed."""
    code, bundle = _run(_engine_hides(EMAIL), extra=[_fails_for("evidence_bundle")],
                        INPUT_PII_SHIELD_MODE="auto", INPUT_PII_SHIELD_FAIL_CLOSED="false")
    assert code == 0
    block = bundle["sanitization"]
    assert block["status"] == "failed_open"
    assert block["stages"]["evidence_bundle"] == {
        "mode": "none", "provider": "none", "text_changed": False}
    analysis_event = bundle["events"][1]["data"]["sanitization"]
    assert "evidence_bundle" not in analysis_event["stages"]


def _sarif_run(extra=(), **inputs):
    doc = {"runs": [{"results": [{"message": {"text": f"owner {EMAIL}"}}]}]}
    return _run(
        _engine_hides(EMAIL),
        findings=[{"rule_id": "r1", "severity": "high", "message": "m"}],
        extra=[patch("entrypoint.SARIFExporter", **{"return_value.export.return_value": doc}),
               patch("entrypoint.is_policy_finding", return_value=True), *extra],
        INPUT_PII_SHIELD_MODE="auto", INPUT_UPLOAD_SARIF="true",
        INPUT_PII_SHIELD_SANITIZE_SARIF="true", **inputs)


def test_the_sarif_stage_is_in_the_saved_bundle():
    code, bundle = _sarif_run()
    assert code == 0
    assert bundle["sanitization"]["stages"]["sarif"] == {
        "mode": "wasm-local", "provider": "pii-shield-wasi", "text_changed": True}
    assert bundle["analysis_snapshot"]["sanitization"]["stages"]["sarif"]["text_changed"] is True


def test_a_sarif_failure_fail_open_is_in_the_saved_bundle():
    code, bundle = _sarif_run(extra=[_fails_for("sarif")], INPUT_PII_SHIELD_FAIL_CLOSED="false")
    assert code == 0
    block = bundle["sanitization"]
    assert block["stages"]["sarif"] == {"mode": "none", "provider": "none", "text_changed": False}
    assert block["method"] == "none"
    assert block["status"] == "failed_open"


@pytest.mark.parametrize("fail_closed", ["true", "false"])
def test_local_mode_with_the_shield_on_stops_before_any_bundle(fail_closed):
    """local performs no redaction, so it must never reach a bundle that
    carries a sanitization block -- whatever fail_closed says."""
    code, bundle = _run(_engine_hides("x = 1"), INPUT_PII_SHIELD_MODE="local",
                        INPUT_PII_SHIELD_FAIL_CLOSED=fail_closed)
    assert code == 1
    assert bundle is None
