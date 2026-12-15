"""The redaction engine is handed one line at a time, never a serialized
JSON document.

The engine (pii-shield-wasi 2.1.1) splits tokens on spaces only. Handed a
whole text, a hit at the end of one line swallowed the first word of the
next, and an email followed by a line starting "Tag:" was not recognised at
all. Handed a serialized JSON document, an email in single quotes came back
wrapped in raw double quotes, so the bundle or SARIF no longer parsed and a
fail-closed run stopped; a fail-open run wrote the unredacted file.

Everything here runs the REAL engine. Only main()'s GitHub, analyzer,
classifier and decision seams are stubbed, as in the other main() tests.
"""
import json
import os
import random
import re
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
from src.pii_shield import PIIShieldClient, PIIShieldError, _load_wasm_engine
from tests.test_entrypoint_pii_shield import _make_env, _make_stubs

EMAIL = "jane.roe@example.com"
QUOTED = f"'{EMAIL}'"
TOKEN = re.compile(r"\[HIDDEN:[0-9a-f]+\]")
SENTINEL = "[PII_SHIELD_DROP: FATAL_ERROR]"
LINE_BREAKS = re.compile(r"\r\n|\r|\n")
FAULT = "ZZENGINEFAULTZZ"


def _failing_loader(marker=FAULT):
    """A stand-in for _load_wasm_engine: the REAL wrapper, built with
    whatever config the client asks for, whose WASM export raises on any
    text holding *marker*. The wrapper's own except-path then answers, as in
    an outage: the drop sentinel under fail_policy "closed", the input
    unchanged under "open"."""
    shield_cls, config_cls = _load_wasm_engine()

    class FailingShield(shield_cls):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            real_fn = self.redact_fn

            def fn(store, ptr, length):
                if marker.encode() in bytes(self.memory.read(store, ptr, ptr + length)):
                    raise RuntimeError("engine fault")
                return real_fn(store, ptr, length)
            self.redact_fn = fn

    return lambda: (FailingShield, config_cls)


def _token_for(text):
    """The token the engine gives EMAIL in this text."""
    out = PIIShieldClient(enabled=True).sanitize_text(text).sanitized_text
    tokens = TOKEN.findall(out)
    assert len(tokens) == 1, out
    return tokens[0]


def _run(*, title, finding_msg=None, card="card", diff_lines=(), fail_closed=True, engine_fails=False):
    """Run main() once with the shield on and every output enabled.

    Returns a dict: exit code, saved bundle (verified with the Action's
    verifier and the kernel's), SARIF, posted comment, AI input, raw diff,
    the log and the results each sanitize call returned.
    """
    StubAnalyzer, StubClassifier, packet, _ = _make_stubs()
    packet.effective_decision = "merge"
    raw_diff = ("diff --git a/app/contact.py b/app/contact.py\n--- a/app/contact.py\n"
                "+++ b/app/contact.py\n@@ -1,1 +1,%d @@\n x = 1\n" % (len(diff_lines) + 1)
                + "".join(f"+{line}\n" for line in diff_lines))
    seen = {"results": []}

    class CapturingAnalyzer(StubAnalyzer):
        def analyze(self, diff_content, **kw):
            seen["ai"] = kw.get("ai_diff_content")
            return super().analyze(diff_content, **kw)

    class Classifier(StubClassifier):
        def classify(self, analysis):
            result = super().classify(analysis)
            if finding_msg:
                result["findings"] = [{"rule_id": "pii-literal", "severity": "high", "zone": "pii",
                                       "file": "app/contact.py", "line": 2, "message": finding_msg}]
            return result

    class Commenter:
        def __init__(self, *a):
            pass

        def post_decision_card(self, body, *_a):
            seen["comment"] = body

    real_text, real_json = PIIShieldClient.sanitize_text, PIIShieldClient.sanitize_json_document

    def spy_text(self, text, **kw):
        result = real_text(self, text, **kw)
        seen["results"].append((text, result))
        return result

    def spy_json(self, document, **kw):
        out, result = real_json(self, document, **kw)
        seen["results"].append((None, result))
        return out, result

    key = ed25519.Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()
    public_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp)
        event_path = workspace / "event.json"
        event_path.write_text(json.dumps({"pull_request": {"number": 2}}), encoding="utf-8")
        pr = MagicMock(number=2, title=title, state="open", mergeable=True, created_at=None)
        pr.user.login = "stub-user"
        pr.base.ref, pr.head.ref = "main", "feature"
        pr.base.sha, pr.head.sha = "b" * 40, "abc1234"
        gh = MagicMock()
        gh.get_repo.return_value.get_pull.return_value = pr
        env = _make_env(workspace, event_path, **{
            "GITHUB_REPOSITORY": "acme/payments-api",
            "INPUT_GENERATE_BUNDLE": "true",
            "INPUT_UPLOAD_SARIF": "true",
            "INPUT_POST_COMMENT": "true",
            "INPUT_PII_SHIELD_MODE": "auto",
            "INPUT_PII_SHIELD_ENDPOINT": "",
            "INPUT_PII_SHIELD_FAIL_CLOSED": "true" if fail_closed else "false",
            "INPUT_PII_SHIELD_SANITIZE_SARIF": "true",
            "INPUT_ATTESTATION_KEY": private_pem,
            "INPUT_ATTESTATION_KEY_ID": "test-key",
        })
        patches = [patch.dict(os.environ, env, clear=False),
                   patch("entrypoint.Github", return_value=gh),
                   patch("entrypoint.fetch_pr_diff", return_value=raw_diff),
                   patch("entrypoint.DiffAnalyzer", CapturingAnalyzer),
                   patch("entrypoint.RiskClassifier", Classifier),
                   patch("entrypoint.DecisionEngine"),
                   patch("entrypoint.PRCommenter", Commenter),
                   patch("entrypoint.render_decision_card", return_value=card),
                   patch("entrypoint.collect_human_approvals", return_value=([], "none")),
                   patch.object(PIIShieldClient, "sanitize_text", spy_text),
                   patch.object(PIIShieldClient, "sanitize_json_document", spy_json)]
        if engine_fails:
            patches.append(patch("src.pii_shield._load_wasm_engine", _failing_loader()))
        mocks = [p.start() for p in patches]
        try:
            mocks[5].return_value.decide.return_value = packet
            with pytest.raises(SystemExit) as ctx:
                main()
        finally:
            for p in reversed(patches):
                p.stop()
        saved = list((workspace / ".guardspine" / "bundles").glob("*.json"))
        sarif_path = workspace / "guardspine-results.sarif"
        bundle = json.loads(saved[0].read_text(encoding="utf-8")) if saved else None
        sarif = sarif_path.read_text(encoding="utf-8") if sarif_path.exists() else None
    if bundle is not None:
        ok, message = verify_bundle_chain(bundle)
        assert ok, message
        kernel = verify_bundle(bundle, public_keys={"test-key": public_pem})
        assert kernel["valid"], kernel["errors"][:3]
    seen.update(code=ctx.value.code, bundle=bundle, sarif=sarif, raw_diff=raw_diff)
    return seen


# ------------------------------------------------ main(): the reported cases

def test_a_single_quoted_email_in_a_title_and_a_finding_no_longer_stops_the_run():
    """Was: exit 1, "returned non-JSON sanitized content", no bundle."""
    title = f"Update contact {QUOTED}"
    run = _run(title=title, finding_msg=f"literal {QUOTED} in source", card=f"Card: {title}",
               diff_lines=[f"CONTACT = {QUOTED}"])
    assert run["code"] == 0
    assert run["bundle"] is not None and run["sarif"] is not None
    outputs = {"bundle": json.dumps(run["bundle"]), "sarif": run["sarif"],
               "comment": run["comment"], "prompt": run["ai"]}
    for name, text in outputs.items():
        assert EMAIL not in text, name
    # One value, one token, in every place it was hidden.
    token = _token_for(f"x = {QUOTED}")
    for name, text in outputs.items():
        assert token in text, (name, token)


def test_counts_hashes_stages_and_status_match_what_ran():
    title = f"Update contact {QUOTED}"
    run = _run(title=title, finding_msg=f"literal {QUOTED} in source", card=f"Card: {title}",
               diff_lines=[f"CONTACT = {QUOTED}"])
    block = run["bundle"]["sanitization"]
    assert block["status"] == "sanitized" and block["method"] == "deterministic_hmac"
    assert set(block["stages"]) == {"ai_prompt", "pr_comment", "sarif", "evidence_bundle"}
    for stage, record in block["stages"].items():
        assert record == {"mode": "wasm-local", "provider": "pii-shield-wasi", "text_changed": True}, stage
    # The diff stage's hashes are of the raw diff and of the text the AI got.
    assert block["input_hash"] == PIIShieldClient._sha256(run["raw_diff"])
    assert block["output_hash"] == PIIShieldClient._sha256(run["ai"])
    # Each stage counts the tokens it added; the block is their sum.
    for text, result in run["results"]:
        if text is not None:
            added = len(TOKEN.findall(result.sanitized_text)) - len(TOKEN.findall(text))
            assert result.redaction_count == added
    assert block["redaction_count"] == sum(r.redaction_count for _, r in run["results"])


def test_a_fail_open_stage_is_recorded_and_the_rest_still_redact():
    """The engine fails on the comment only. fail_closed false: the run goes
    on, the comment stage is recorded as passthrough and the whole run as
    failed_open, and the other stages still hide the email.

    Was: with fail_closed false the engine was built with fail_policy
    "open", so the wrapper handed the comment back as written and the stage
    and the run were recorded as redacted."""
    title = f"Update contact {QUOTED}"
    run = _run(title=title, finding_msg=f"literal {QUOTED} in source", card=f"{FAULT} {title}",
               diff_lines=[f"CONTACT = {QUOTED}"], fail_closed=False, engine_fails=True)
    assert run["code"] == 0
    block = run["bundle"]["sanitization"]
    assert block["status"] == "failed_open" and block["method"] == "none"
    assert block["stages"]["pr_comment"]["provider"] == "passthrough"
    assert block["stages"]["evidence_bundle"]["provider"] == "pii-shield-wasi"
    assert EMAIL in run["comment"]  # fail-open: sent as written, and recorded so
    for text in (json.dumps(run["bundle"]), run["sarif"], run["ai"]):
        assert EMAIL not in text


def test_the_same_engine_failure_fails_a_fail_closed_run():
    run = _run(title="t", card=f"{FAULT} t", engine_fails=True)
    assert run["code"] == 1


def test_an_email_at_the_end_of_a_comment_line_is_hidden():
    """Was: the email's token ran on into "Tag:" on the next line and the
    engine did not recognise it, so the comment was posted with it."""
    card = f"Decision card for PR titled: Update contact {EMAIL}\nTag: x\n"
    run = _run(title="Update contact", card=card)
    assert EMAIL not in run["comment"]
    assert run["comment"].startswith("Decision card for PR titled: Update contact [HIDDEN:")
    assert "\nTag: x\n" in run["comment"]


def test_the_ai_reads_a_diff_with_every_line_and_its_prefix():
    """Was: "+CONTACT = '<email>'" and the next line merged into one, and a
    line holding only an email lost its "+"."""
    run = _run(title="t", diff_lines=[f"CONTACT = {QUOTED}", "TAG = 2", EMAIL])
    raw, ai = run["raw_diff"].split("\n"), run["ai"].split("\n")
    assert len(ai) == len(raw)
    for before, after in zip(raw, ai):
        assert after[:1] == before[:1], (before, after)
    assert ai[:4] == raw[:4]  # file and hunk headers
    assert ai[6] == "+TAG = 2"
    assert EMAIL not in run["ai"]


def test_lines_past_a_malformed_hunk_are_still_redacted():
    """The hunk header promises one added line and no others; four follow.
    The lines past the counts are redacted whole, tag included, so their
    tag is not promised, but their content is still redacted and no line
    is lost."""
    diff = f"@@ -0,0 +1 @@\n+a {EMAIL}\n+b {EMAIL}\n+{EMAIL}\n-x {QUOTED}\n"
    out = PIIShieldClient(enabled=True).sanitize_diff(diff).sanitized_text
    assert LINE_BREAKS.findall(out) == LINE_BREAKS.findall(diff)
    assert EMAIL not in out
    assert out.split("\n")[:2] == ["@@ -0,0 +1 @@", f"+a {_token_for(f'x {EMAIL}')}"]


# ------------------------------------------ item 1: one line at a time, exactly

def test_line_breaks_are_kept_exactly():
    client = PIIShieldClient(enabled=True)
    text = f"a {EMAIL}\r\nb {EMAIL}\rc\n\nd {EMAIL}"  # CRLF, lone CR, blank line, no final newline
    out = client.sanitize_text(text).sanitized_text
    assert LINE_BREAKS.findall(out) == LINE_BREAKS.findall(text)
    assert EMAIL not in out
    assert out.startswith("a [HIDDEN:") and "\r\nb [HIDDEN:" in out and "\rc\n\nd [HIDDEN:" in out


def test_a_json_document_keeps_its_shape_and_the_engine_never_sees_json():
    seen = []
    client = PIIShieldClient(enabled=True)
    real = client._redact

    def capture(text):
        seen.append(text)
        return real(text)
    client._redact = capture
    document = {"title": f"Update contact {QUOTED}", "quoted": f'say "{EMAIL}"',
                "lines": [f"one {EMAIL}\nTag: x", 4539148803436467, 1.5, True, None],
                "content_hash": "sha256:" + "ab" * 32, "z": {"b": 1, "a": [EMAIL]}}
    out, result = client.sanitize_json_document(document, purpose="evidence_bundle")
    assert list(out) == list(document) and list(out["z"]) == ["b", "a"]
    assert out["lines"][1:] == [4539148803436467, 1.5, True, None]
    assert out["content_hash"] == document["content_hash"]
    assert EMAIL not in json.dumps(out)
    assert LINE_BREAKS.findall(out["lines"][0]) == ["\n"]
    assert result.changed and result.redaction_count == 4
    assert not [t for t in seen if t.lstrip().startswith(("{", "["))]


# ------------------------------------- item 2: a line that is not one is refused

@pytest.mark.parametrize("fail_closed", [True, False])
def test_an_engine_answer_with_a_new_line_break_is_an_engine_failure(fail_closed):
    client = PIIShieldClient(enabled=True, fail_closed=fail_closed)
    client._engine_redact = lambda line: line.replace(EMAIL, "[HIDDEN:aa]\n[HIDDEN:bb]")
    text, document = f"to {EMAIL}\nnext", {"m": f"to {EMAIL}"}
    if fail_closed:
        with pytest.raises(PIIShieldError):
            client.sanitize_text(text)
        with pytest.raises(PIIShieldError):
            client.sanitize_json_document(document, purpose="evidence_bundle")
        with pytest.raises(PIIShieldError):
            client.sanitize_diff(f"@@ -1 +1 @@\n+{text.splitlines()[0]}\n")
    else:
        assert client.sanitize_text(text).provider == "passthrough"
        out, result = client.sanitize_json_document(document, purpose="evidence_bundle")
        assert out == document and result.provider == "passthrough"


# ------------------------------------------------- item 3: the drop sentinel

@pytest.mark.parametrize("text", [f"ok\n{FAULT} {EMAIL}", f"ok\n{SENTINEL} {FAULT} {EMAIL}"])
def test_a_line_the_engine_dropped_is_a_failure_even_if_it_held_the_sentinel_text(text):
    with patch("src.pii_shield._load_wasm_engine", _failing_loader()):
        closed = PIIShieldClient(enabled=True, fail_closed=True)
        with pytest.raises(PIIShieldError):
            closed.sanitize_text(text)
        with pytest.raises(PIIShieldError):
            closed.sanitize_json_document({"m": text}, purpose="evidence_bundle")
        # fail_closed false must still see the failure: the engine is not
        # allowed to hand the text back as if nothing needed redacting.
        opened = PIIShieldClient(enabled=True, fail_closed=False)
        result = opened.sanitize_text(text)
        assert result.provider == "passthrough" and "engine_error" in result.metadata
        out, result = opened.sanitize_json_document({"m": text}, purpose="evidence_bundle")
        assert result.provider == "passthrough" and "engine_error" in result.metadata


def test_a_drop_marker_inside_a_longer_answer_is_a_failure():
    client = PIIShieldClient(enabled=True, fail_closed=True)
    client._engine_redact = lambda line: line + " [PII_SHIELD_DROP: partial]"
    with pytest.raises(PIIShieldError):
        client.sanitize_text(f"to {EMAIL}")


@pytest.mark.parametrize("text", [SENTINEL, f"{SENTINEL} {EMAIL}", f"x {SENTINEL}\n{EMAIL}"])
def test_sentinel_text_in_the_input_does_not_stop_a_run(text):
    client = PIIShieldClient(enabled=True, fail_closed=True)
    out = client.sanitize_text(text).sanitized_text
    assert out.count("[PII_SHIELD_DROP") == text.count("[PII_SHIELD_DROP")
    assert EMAIL not in out
    doc, _ = client.sanitize_json_document({"m": text}, purpose="evidence_bundle")
    assert EMAIL not in doc["m"]


# ------------------------------------------------- item 4: one engine, no state

def test_one_engine_per_client_and_it_carries_no_state():
    calls = []

    def counting_load():
        calls.append(1)
        return _load_wasm_engine()
    texts = [f"x = {QUOTED} {i}" if i % 2 else f"plain {i}\nnext {EMAIL}" for i in range(12)]
    with patch("src.pii_shield._load_wasm_engine", counting_load):
        client = PIIShieldClient(enabled=True)
        forward = [client.sanitize_text(t).sanitized_text for t in texts]
        client.sanitize_json_document({"t": texts}, purpose="sarif")
        client.sanitize_diff(f"@@ -1 +1 @@\n+{texts[1]}\n")
    assert len(calls) == 1
    backward = PIIShieldClient(enabled=True)
    assert [backward.sanitize_text(t).sanitized_text for t in reversed(texts)][::-1] == forward
    for i in (0, 1):
        assert PIIShieldClient(enabled=True).sanitize_text(texts[i]).sanitized_text == forward[i]


# ------------------------------------------- a fixed-seed fuzz small enough for CI

def _fuzz_value(r):
    word = lambda: r.choice(["fix", "cache", "token", "user", "session", "billing", "queue"])
    return r.choice([
        lambda: f"src/{word()}/{word()}_{word()}.py",
        lambda: f"Use of eval() on '{word()}' input",
        lambda: f"Don't {word()} when it's {word()}",
        lambda: "\n".join(f"- {word()} {word()} {word()}." for _ in range(r.randint(2, 4))),
        lambda: f"Verdict: block\nReason: {word()}\n{{\"risk\": \"L2\"}}",
        lambda: "".join(r.choice("0123456789abcdef") for _ in range(40)),
        lambda: r.randrange(10 ** 12, 2 * 10 ** 12),
        lambda: f"C:\\temp\\{word()} and a < b && c > d",
        lambda: f"name='{word()}' id='{r.randrange(10 ** 12, 2 * 10 ** 12)}'",
        lambda: f"caf{chr(0xE9)} {word()} {chr(0x6587)}",
        lambda: f"contact {EMAIL}",
        lambda: f"email = {QUOTED}",
        lambda: f'"{EMAIL}"',
        lambda: f"{QUOTED}\r\nnext: {word()}",
    ])()


def _leaves(node):
    if isinstance(node, dict):
        for value in node.values():
            yield from _leaves(value)
    elif isinstance(node, list):
        for value in node:
            yield from _leaves(value)
    else:
        yield node


def test_fixed_seed_fuzz_of_bundle_shaped_documents():
    r = random.Random(20261215)
    client = PIIShieldClient(enabled=True, fail_closed=True)
    for _ in range(120):
        document = {"events": [{"actor": _fuzz_value(r), "data": {"title": _fuzz_value(r),
                                                                    "files": [_fuzz_value(r)]}}
                               for _ in range(r.randint(1, 3))],
                    "summary": {"rationale": _fuzz_value(r),
                                "findings": [{"message": _fuzz_value(r), "line": _fuzz_value(r)}]},
                    "chain_hash": "sha256:" + "cd" * 32}
        out, result = client.sanitize_json_document(document, purpose="evidence_bundle")
        before, after = list(_leaves(document)), list(_leaves(out))
        assert len(before) == len(after)
        for a, b in zip(before, after):
            if isinstance(a, str):
                assert isinstance(b, str) and LINE_BREAKS.findall(a) == LINE_BREAKS.findall(b), (a, b)
                assert EMAIL not in b, (a, b)
            else:
                assert a == b
        assert out["chain_hash"] == document["chain_hash"]
        added = sum(len(TOKEN.findall(b)) - len(TOKEN.findall(a))
                    for a, b in zip(before, after) if isinstance(a, str))
        assert result.redaction_count == added
