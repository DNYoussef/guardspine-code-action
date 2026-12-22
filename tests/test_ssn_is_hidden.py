"""US Social Security numbers are hidden whenever the shield is on.

pii-shield-wasi 2.1.1 hides almost none of them on a diff line, so the
client checks every line before the engine sees it: three, two and four
digits joined by a dash or a space, and nine digits written together when
the same line names them. Ordinary numbers in a diff are kept. Every value
here is synthetic and built at run time.

The main() cases run the REAL engine through the harness of
test_redaction_line_by_line; the record cases use the stub engine of
test_sanitization_attests_what_ran.
"""
import json
import os
import random
import re
import sys
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.pii_shield import PIIShieldClient, _hide_ssn
from tests.test_redaction_line_by_line import _run as run_real
from tests.test_sanitization_attests_what_ran import TOKEN, _engine_fails, _run as run_stub

SSN_TOKEN = "[HIDDEN:ssn]"
_rng = random.Random(20261215)


def _ssn(sep="-", area=None):
    area = _rng.randint(0, 999) if area is None else area
    return sep.join([f"{area:03d}", f"{_rng.randint(0, 99):02d}", f"{_rng.randint(0, 9999):04d}"])


# Random areas, plus the ones an issuable-only rule would skip: 000, 666
# and the 9xx (ITIN) range.
DASHED = [_ssn() for _ in range(12)] + [_ssn(area=a) for a in (0, 666, 912, 987)]
SPACED = [_ssn(" ") for _ in range(6)]
FORMS = ["{v}", "x = {v}", "x = '{v}'", 'x = "{v}"', "# contact {v}", "ssn: {v},", "({v})",
         "<{v}>", "{v}.", "a {v} b {v}", "file-{v}.pdf", "SSN-{v}"]


@pytest.fixture(scope="module")
def client():
    return PIIShieldClient(enabled=True)


@pytest.mark.parametrize("value", DASHED + SPACED)
def test_an_ssn_is_hidden_in_every_form_and_as_a_diff_line(client, value):
    for form in FORMS:
        line = form.format(v=value)
        out = client.sanitize_text(line).sanitized_text
        # Hidden by the check, or, glued to a word, by the engine.
        assert value not in out and "[HIDDEN:" in out, (line, out)
    # The case the engine missed most: the value right after the + tag.
    diff = f"diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,2 @@\n x = 1\n+{value}\n"
    out = client.sanitize_diff(diff).sanitized_text
    assert value not in out and f"\n+{SSN_TOKEN}\n" in out, out


def test_nine_digits_together_are_hidden_when_the_line_names_them(client):
    digits = _ssn("")
    for line in (f"ssn = {digits}", f"user_ssn: '{digits}'", f"SSN#{digits}", f"ITIN {digits}",
                 f"social_security_number = {digits}", f"tax-id: {digits}", f"taxpayer {digits}", f"SSN-{digits}",
                 f"Social Security {digits}"):
        out = client.sanitize_text(line).sanitized_text
        assert digits not in out and "[HIDDEN:" in out, (line, out)


@pytest.mark.parametrize("line", [
    # Nine digits with no name on the line: an id, a size, a time, a phone.
    "x = {nine}", "MAX_UPLOAD = 104857600", "id: {nine}", "+34 9{eight}",
    # A name on a line without nine digits together.
    "ssn = None", "assn = {nine}", "lessons: {nine}",
    # Hashes, versions, dates, phone numbers, line numbers, hunk headers.
    "commit {sha}", "digest sha256:{sha}", "uuid = 1b4e28ba-2fa1-11d2-883f-0016d3cca427",
    "v1.123.4567", "version = '2026.12.15'", "2026-12-15", "12-15-2026", "12/15/2026", "1765800000",
    "555-123-4567", "(555) 123-4567", "1-555-123-4567", "+44 20 7946 0958", "03-1234-5678",
    "0123-45-6789", "123-45-67890", "1123-45-6789", "1-123-45-6789", "123-45-6789-1", "12 123 45 6789 3",
    "src/app.py:123:45", "#L123-L4567", "lines 123-45", "@@ -123,45 +123,46 @@ def f():",
    "12345-6789", "123-456-789", "12-3456789", "4111 1111 1111 1111", "123 456 7890",
])
def test_ordinary_numbers_are_kept(client, line):
    line = line.format(nine=str(_rng.randint(10 ** 8, 10 ** 9 - 1)), eight=f"{_rng.randint(0, 10 ** 8 - 1):08d}",
                       sha="0123456789abcdef0123456789abcdef01234567")
    # The engine may still hide some of these (a hash, say); the SSN check
    # must not touch any of them.
    out = client.sanitize_text(line).sanitized_text
    assert SSN_TOKEN not in out, (line, out)


@pytest.mark.parametrize("line", ["1-123-45-6789", "123-45-6789-1", "12 123 45 6789 3", "2026-123-45-6789",
                                  "0123-45-6789", "123-45-67890", "x123-45-6789", "ssn 1234567890"])
def test_a_link_in_a_longer_chain_of_digits_is_not_an_ssn(line):
    """On the rule itself: the engine hides some of these lines whole, which
    would hide what the rule did."""
    assert _hide_ssn(line) == line


def test_the_shield_off_changes_nothing():
    value = DASHED[0]
    text = f"ssn = {value}\nssn = {_ssn('')}\n"
    for mode in ("auto", "remote", "local"):
        off = PIIShieldClient(enabled=False, mode=mode) if mode != "local" else None
        if off is None:
            with pytest.warns(DeprecationWarning):
                off = PIIShieldClient(enabled=False, mode=mode)
        assert off.sanitize_text(text).sanitized_text == text
        assert off.sanitize_diff(text).sanitized_text == text
        document = {"t": text, "n": [value]}
        assert off.sanitize_json_document(document)[0] is document


def test_main_hides_an_ssn_in_the_prompt_comment_sarif_and_bundle():
    """The real engine, every output on. The bundle verifies (checked in the
    harness), keeps the repository name and records the check."""
    value = DASHED[1]
    bare = value.replace("-", "")
    title = f"Update record {value}, ssn {bare}"
    run = run_real(title=title, finding_msg=f"literal {value} in source, ssn {bare}", card=f"Card: {title}",
                   diff_lines=[f"SSN = '{value}'", f"ssn_raw = {bare}"])
    assert run["code"] == 0
    outputs = {"bundle": json.dumps(run["bundle"]), "sarif": run["sarif"],
               "comment": run["comment"], "prompt": run["ai"]}
    for name, text in outputs.items():
        assert value not in text and bare not in text, name
        assert SSN_TOKEN in text, name
    bundle = run["bundle"]
    assert bundle["context"]["repository"] == "acme/payments-api"
    for block in (bundle["sanitization"], bundle["analysis_snapshot"]["sanitization"]):
        assert block["local_checks"] == ["us_ssn"]
        assert block["engine_name"] == "pii-shield"
        assert set(block["stages"]) == {"ai_prompt", "pr_comment", "sarif", "evidence_bundle"}


def test_the_record_keeps_the_check_when_the_engine_hides_its_name():
    real = PIIShieldClient._engine_redact

    def engine(self, line):
        return real(self, line).replace("us_ssn", TOKEN)
    hides_name = patch.object(PIIShieldClient, "_engine_redact", engine)
    code, bundle = run_stub(PIIShieldClient._redact, extra=[hides_name], INPUT_PII_SHIELD_MODE="auto")
    assert code == 0
    assert bundle["sanitization"]["local_checks"] == ["us_ssn"]
    assert bundle["analysis_snapshot"]["pii_shield"]["details"]["local_checks"] == ["us_ssn"]
    # The analysis event's copies went through the bundle stage too.
    events = [e["data"] for e in bundle["events"] if (e.get("data") or {}).get("sanitization")]
    assert events and all(d["sanitization"]["local_checks"] == ["us_ssn"] for d in events)
    assert all(d["pii_shield"]["details"]["local_checks"] == ["us_ssn"] for d in events)


def test_a_run_where_the_engine_never_ran_records_no_check():
    code, bundle = run_stub(_engine_fails, INPUT_PII_SHIELD_MODE="auto",
                            INPUT_PII_SHIELD_FAIL_CLOSED="false")
    assert code == 0
    assert bundle["sanitization"]["status"] == "failed_open"
    assert bundle["sanitization"]["local_checks"] == []


# Diff headers: the path is checked whole, before it is split on spaces and
# slashes for the engine. Every header kind that carries a path.
HEADERS = ["diff --git a/records/{v}/a.py b/records/{v}/a.py", "--- a/records/{v}/a.py",
           "+++ b/records/{v}/a.py", "rename from records/{v}/a.py", "rename to records/{v}/b.py",
           "copy from records/{v}/a.py", "copy to records/{v}/b.py",
           "Binary files a/records/{v}/x.png and b/records/{v}/x.png differ"]


@pytest.mark.parametrize("value", [SPACED[0], DASHED[2]])
@pytest.mark.parametrize("header", HEADERS)
def test_an_ssn_in_a_diff_header_path_is_hidden(client, header, value):
    line = header.format(v=value)
    out = client.sanitize_diff(line + "\n").sanitized_text
    keyword = line.split("records/")[0]
    assert out.startswith(keyword), out
    assert out.count(SSN_TOKEN) == line.count(value), out
    for group in value.replace("-", " ").split():
        assert group not in out, (group, out)


def test_a_header_path_the_engine_partly_hides_still_loses_the_whole_number(client):
    """Split first, the engine hid the email segment and left the first two
    groups of the number in the path."""
    value = SPACED[1]
    out = client.sanitize_diff(f"--- a/{value}.jane@example.com/a.py\n").sanitized_text
    for group in value.split():
        assert group not in out, (group, out)


def test_a_named_bare_number_in_a_header_path_is_hidden(client):
    bare = _ssn("")
    out = client.sanitize_diff(f"+++ b/ssn/{bare}/a.py\n").sanitized_text
    assert bare not in out and SSN_TOKEN in out, out


@pytest.mark.parametrize("line", [
    "--- a/docs/2026 12 15 notes/a.md", "+++ b/data/12 123 45 6789 3/x.csv", "--- a/v1 2 3/a.py",
    "+++ b/photos/IMG 1234 5678/a.jpg", "diff --git a/q3 2026 report 1 2/x b/q3 2026 report 1 2/x",
    "rename from page 12 of 345/a", "copy to 2026-12-15 run 42/b",
])
def test_ordinary_header_paths_are_the_same_with_and_without_the_check(client, line):
    with_check = client.sanitize_diff(line + "\n").sanitized_text
    with patch("src.pii_shield._hide_ssn", lambda line: line):
        without = client.sanitize_diff(line + "\n").sanitized_text
    assert with_check == without and SSN_TOKEN not in with_check, (with_check, without)


@pytest.mark.parametrize("call", [
    lambda c: c.sanitize_text(""), lambda c: c.sanitize_text("  \n\t "),
    lambda c: c.sanitize_diff("index 1111111..2222222 100644\n@@ -1,0 +1,0 @@\n"),
    lambda c: c.sanitize_json_document({})[1], lambda c: c.sanitize_json_document({"a": "", "b": 1})[1],
], ids=["empty", "blank", "structure-only diff", "empty JSON", "JSON without text"])
def test_the_record_names_the_check_only_when_text_reached_it(client, call):
    result = call(client)
    assert result.provider == "pii-shield-wasi"
    assert result.metadata["local_checks"] == []
    # The same client, given text, says the check ran.
    assert client.sanitize_text("x").metadata["local_checks"] == ["us_ssn"]
    assert client.sanitize_json_document({"a": "x"})[1].metadata["local_checks"] == ["us_ssn"]


def test_a_header_whose_only_path_is_a_number_records_the_check(client):
    result = client.sanitize_diff(f"rename from {DASHED[3]}\n")
    assert result.sanitized_text == f"rename from {SSN_TOKEN}\n"
    assert result.metadata["local_checks"] == ["us_ssn"]


# The check runs before the engine. Run after it, the engine could take the
# last group of a number into its token for an email touching it, and the
# first two groups stayed. Each input kind, the email touching the number
# before and after it.
_TOKEN_TEXT = re.compile(r"\[HIDDEN:[^\]]*\]")
_EMAIL = "jane" + "@" + "example.com"
TOUCHING = ["{v}." + _EMAIL, _EMAIL + ".{v}", "contact {v}." + _EMAIL + " today"]


def _groups_left(value, out):
    """Digit groups of *value* still in *out*, outside any token."""
    rest = _TOKEN_TEXT.sub("", out)
    return [g for g in value.replace("-", " ").split() if g in rest]


@pytest.mark.parametrize("value", [SPACED[2], DASHED[3]])
@pytest.mark.parametrize("kind", ["plain", "diff content", "JSON string"])
def test_a_number_touching_an_email_loses_every_group(client, kind, value):
    for form in TOUCHING:
        line = form.format(v=value)
        if kind == "plain":
            out = client.sanitize_text(line).sanitized_text
        elif kind == "diff content":
            diff = f"--- a/a.txt\n+++ b/a.txt\n@@ -1,1 +1,2 @@\n x\n+{line}\n"
            out = client.sanitize_diff(diff).sanitized_text
        else:
            doc, _ = client.sanitize_json_document({"note": line})
            out = doc["note"]
        assert not _groups_left(value, out), (kind, line, out)
        assert SSN_TOKEN in out, (kind, line, out)


@pytest.mark.parametrize("form", ['contact "{v}.{e}" today', '"{v}.{e}'], ids=["quoted", "quote-left-open"])
def test_no_group_survives_when_the_engine_token_covers_or_cuts_into_ours(client, form):
    """Here the engine's token for the email can swallow [HIDDEN:ssn] or
    split it; the token text is not pinned, only that no digit group is left."""
    value = " ".join(["271", "86", "8908"])
    line = form.format(v=value, e=_EMAIL)
    out = client.sanitize_text(line).sanitized_text
    assert not _groups_left(value, out) and "[HIDDEN" in out, (line, out)


def test_a_number_touching_an_email_in_the_pr_comment_loses_every_group():
    value = SPACED[3]
    lines = [form.format(v=value) for form in TOUCHING]
    run = run_real(title=lines[0], finding_msg=lines[1], card=lines[2], diff_lines=[f"note = '{lines[0]}'"])
    assert run["code"] == 0
    assert not _groups_left(value, run["comment"]), run["comment"]
    assert SSN_TOKEN in run["comment"]


@pytest.mark.parametrize("kind", ["text", "diff", "json"])
def test_an_engine_failure_after_the_check_returns_the_original_unchanged(kind):
    """The check changes the line the engine is given, never the result on
    its own: when the engine fails on a later line, fail-open returns the
    original input, recorded as a passthrough with no check named."""
    value = DASHED[4]
    text = f"a {value}\nb {value}\n"
    sent = []

    def engine(self, line):
        sent.append(line)
        if line == f"b {SSN_TOKEN}":  # the second line
            raise RuntimeError("engine down")
        return line
    client = PIIShieldClient(enabled=True, fail_closed=False)
    with patch.object(PIIShieldClient, "_engine_redact", engine):
        if kind == "json":
            doc = {"note": text}
            out_doc, result = client.sanitize_json_document(doc)
            assert out_doc == {"note": text}
        else:
            result = (client.sanitize_text if kind == "text" else client.sanitize_diff)(text)
            assert result.sanitized_text == text
    assert sent[0] == f"a {SSN_TOKEN}"  # the check ran, on the engine's input
    assert sent[-1] == f"b {SSN_TOKEN}" and not any(value in s for s in sent)
    assert result.provider == "passthrough" and not result.changed
    assert "local_checks" not in result.metadata


def test_the_token_does_not_name_the_line():
    """On the rule itself: the name is looked for in the text as given. The
    token the check writes holds "ssn", which must not turn other nine-digit
    numbers on the line into named ones."""
    value, nine = DASHED[5], "987654321"
    assert _hide_ssn(f"{value} order {nine}") == f"{SSN_TOKEN} order {nine}"
    assert _hide_ssn(f"ssn {value} order {nine}") == f"ssn {SSN_TOKEN} order {SSN_TOKEN}"
