"""README and action.yml say what the redaction engine does, and no more.

The engine table in the README was measured with pii-shield-wasi 2.1.1.
These checks keep the user-facing claims tied to that table and to the
inputs action.yml actually has.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
ACTION = (ROOT / "action.yml").read_text(encoding="utf-8")


def _section(text, heading):
    """From heading to the next heading of the same or a higher level."""
    level = len(heading) - len(heading.lstrip("#"))
    start = text.index(heading)
    nxt = re.search(rf"(?m)^#{{1,{level}}} ", text[start + len(heading):])
    return text[start: start + len(heading) + (nxt.start() if nxt else len(text))]


def _columns(table):
    rows = [line.split("|")[1:3] for line in table.splitlines()
            if line.startswith("| ") and not line.startswith("| Sample")]
    return " ".join(r[0] for r in rows), " ".join(r[1] for r in rows)


def test_readme_lists_what_the_engine_does_not_redact():
    """Each row sits in the column the measurement put it in."""
    table = _section(README, "### What It Redacts")
    assert "| Sample redacted | Sample not redacted |" in table
    assert "samples, not a guarantee of coverage" in table
    redacted, missed = _columns(table)
    for name in ("Personal names", "Phone numbers", "IPv4 addresses", "inside a URL"):
        assert name in missed and name not in redacted, name
    for name in ("Email addresses", "JWTs", "Payment card numbers"):
        assert name in redacted and name not in missed, name
    # SSNs are hidden by the Action's own check, not the engine: kept out of
    # the engine table, and described with what it leaves as written.
    assert "Social Security" not in redacted + missed
    ssn = next(p for p in table.split("\n\n") if p.startswith("US Social Security numbers"))
    for phrase in ("not by the engine", "`123-45-6789`, `123 45 6789`", "`[HIDDEN:ssn]`",
                   "`local_checks`", "does not name them are sent as written",
                   "separators must match", "different lines are not linked", "longer chain of digit groups"):
        assert phrase in ssn, phrase


def test_readme_does_not_promise_blanket_secret_or_pii_removal():
    for claim in (
        "strip secrets and PII",
        "prevents secrets in diffs from reaching",
        "prevent secrets and personally identifiable information from leaking",
        "strip secrets from AI prompts",
    ):
        assert claim not in README, claim


def test_no_secret_salt_instruction_without_a_secret_salt_input():
    """The engine is keyed by pii_shield_salt_fingerprint. Until action.yml
    has a separate secret salt input, the README must not tell users to keep
    a salt in a secret manager: there is nowhere to pass it."""
    inputs = set(re.findall(r"(?m)^  (pii_shield_[a-z_]+):\s*$", ACTION))
    assert "pii_shield_salt_fingerprint" in inputs
    if "pii_shield_salt" not in inputs:
        assert "secret manager" not in _section(README, "## PII-Shield Integration")


def test_salt_fingerprint_input_says_it_keys_the_tokens():
    match = re.search(r"pii_shield_salt_fingerprint:\s*\n\s*description:\s*'([^']*)'", ACTION)
    assert match
    assert match.group(1).startswith("Key for the deterministic")


def test_fail_open_is_documented_as_unredacted_and_recorded():
    row = re.search(r"(?m)^\| `pii_shield_fail_closed` .*$", README)
    assert row and "unredacted" in row.group(0) and "failed_open" in row.group(0)
    match = re.search(r"pii_shield_fail_closed:\s*\n\s*description:\s*'([^']*)'", ACTION)
    assert match and "failed_open" in match.group(1) and "unredacted" in match.group(1)


def test_fail_open_wording_says_remote_mode_still_fails():
    """sanitize_text raises in remote mode whatever fail_closed says."""
    row = re.search(r"(?m)^\| `pii_shield_fail_closed` .*$", README).group(0)
    assert "remote" in row and "fails the run" in row
    match = re.search(r"pii_shield_fail_closed:\s*\n\s*description:\s*'([^']*)'", ACTION)
    assert "remote" in match.group(1) and "fails the run" in match.group(1)


def test_every_field_the_readme_says_is_preserved_is_preserved():
    from src.pii_shield import _is_hash_field

    section = _section(README, "### Hash Field Preservation")
    bullets = [line for line in section.splitlines() if line.startswith("- ")]
    names = [n for line in bullets for n in re.findall(r"`([^`]+)`", line)]
    assert names, "no preserved fields listed"
    for name in names:
        assert _is_hash_field(name.replace("*", "x")), name


_SIGNED_NEEDS_KEY = re.compile(
    r"signed bundle passes the kernel's `verify_bundle` only when the caller "
    r"supplies the matching public key")


def test_verification_note_says_signed_bundles_need_the_public_key():
    """The direction matters: verified only WITH the key, never without."""
    note = next(line for line in README.splitlines() if "verify_bundle_chain" in line
                and "rebuilds" in line)
    assert _SIGNED_NEEDS_KEY.search(note), note
    reversed_note = note.replace(
        "only when the caller supplies the matching public key",
        "without the caller supplying a public key")
    assert not _SIGNED_NEEDS_KEY.search(reversed_note)
