"""
PII-Shield integration. IN-PROCESS ONLY -- there is no HTTP client.

Redaction runs locally through the published `pii-shield-wasi` package.
Nothing in this module makes a network request, and that is the point:
three rounds of hardening once went into defending an outbound call --
SSRF validation, cloud-metadata blocking, connect-time DNS-rebind pinning
-- and removing the call removes that entire class. A request that is
never made has no SSRF surface, no rebinding surface, and no API key to
leak in a header.

How the old shape hid the safe path, recorded because it is the reason
this change was needed rather than merely nice. `_sanitize_remote`
dispatched on `endpoint.lower().startswith("http")`: HTTP when the value
looked like a URL, WASM otherwise -- and action.yml documents that field
as "Optional PII-Shield HTTP endpoint". So the in-process path was
reachable only by putting a non-http value into a field documented as
http. Worse, sanitization ran only when an endpoint was set, so with the
field empty PII-Shield did nothing at all.

Now: no endpoint is required or used, and sanitization happens whenever
the shield is enabled.

WHAT THE ENGINE DOES NOT PROVIDE, and how that gap is closed. The old
HTTP API returned structured findings and metadata; the package exposes
`redact(str) -> str`. An earlier version of this docstring claimed the
richer fields had no consumer ("analyzer.py builds sensitive_zones from
its own analysis"). That claim was checked and found WRONG: entrypoint.py
merges `to_sensitive_zones()` into the analysis and the RiskClassifier
scores those zones into the risk tier, so shipping empty signals silently
removed PII from risk scoring while the pipeline still appeared to score
it. The fix is local reconstruction: input and redacted output are
compared line by line, and each changed line becomes a zone carrying a
line number and a count -- never the matched text. What this does NOT
recover is categories: the engine reports none, so every reconstructed
zone is the single constant "pii" and `redactions_by_type` stays empty.
If per-category findings are wanted later they come from upstream, not
from re-adding a network call.

ONE LINE AT A TIME. The engine splits tokens on spaces only: not on line
breaks, not on JSON punctuation. Handed a whole text, a hit at the end of
one line swallowed the first word of the next line (diff lines merged in
the AI prompt; an email followed by "\nTag:" was not recognised at all).
Handed a serialized JSON document, a hit next to a quote character came
back wrapped in raw quote characters, so the document no longer parsed or,
worse, parsed with two list items merged. So every unit of text reaches
the engine one line at a time, line breaks are put back exactly as they
were, and a JSON document is never serialized for the engine: each string
value is redacted on its own. A line that comes back with a line break in
it, or with the wrapper's drop sentinel, is an engine failure.
"""


import hashlib
import json
import os
import re
import sys
import threading
from dataclasses import dataclass, field
from typing import Any


def _engine_version() -> str | None:
    """Installed pii-shield-wasi version, or None when unreadable.

    Read from package metadata, never hardcoded: a pinned string here would
    keep reporting the old version after a dependency bump, and the evidence
    summary would then attest to an engine that did not run. None (not a
    guess) when metadata is unavailable, so the summary says "unknown"
    instead of something plausible and wrong.
    """
    try:
        from importlib import metadata
        return metadata.version("pii-shield-wasi")
    except Exception:
        return None


def _load_wasm_engine():
    """Import the installed pii-shield-wasi package, not ourselves.

    THIS FILE IS ALSO CALLED pii_shield.py. Whenever src/ is on sys.path
    -- which it is in several entrypoint layouts, and in the existing test
    suite -- a bare `import pii_shield` binds to THIS module. A plain
    import therefore either explodes with "not a package" or, in a
    slightly different layout, silently returns the wrong thing, which is
    far worse: sanitization would appear configured and do nothing.

    So the directory containing this file is removed from sys.path for the
    duration of the import and restored immediately after. Deterministic,
    and it cannot resolve to us.
    """
    import importlib
    import sys as _sys

    here = os.path.dirname(os.path.abspath(__file__))
    saved_path = list(_sys.path)
    saved_module = _sys.modules.pop("pii_shield", None)
    try:
        _sys.path = [p for p in _sys.path
                     if os.path.abspath(p or os.getcwd()) != here]
        scanner = importlib.import_module("pii_shield.scanner")
        return scanner.PiiShield, scanner.PiiShieldConfig
    finally:
        _sys.path = saved_path
        # Put our own module back exactly as it was: leaving the package
        # bound under this name would shadow US for every later import.
        if saved_module is not None:
            _sys.modules["pii_shield"] = saved_module
        else:
            _sys.modules.pop("pii_shield", None)


_ENGINE_BUILD_LOCK = threading.Lock()


def _build_engine(shield_cls, config):
    """Build the engine with an empty environment.

    The engine takes its settings from `config`. The installed wrapper would
    also hand it every variable of this process (WasiConfig.inherit_env), so
    while the engine is built the wrapper module's WasiConfig is swapped for
    one whose inherit_env does nothing. os.environ is never touched; the swap
    is held under a lock and undone on every path. A wrapper without that
    module or name makes this raise, an engine failure like any other, rather
    than build an engine with the environment.
    """
    module = sys.modules["pii_shield.scanner"]  # loaded by _load_wasm_engine
    with _ENGINE_BUILD_LOCK:
        saved = module.WasiConfig

        class _NoEnvironment(saved):
            def inherit_env(self) -> None:
                """The engine is given no variables from the runner."""

        module.WasiConfig = _NoEnvironment
        try:
            return shield_cls(config)
        finally:
            module.WasiConfig = saved


# Retained from the pre-WASM module: these are the hash-field whitelist
# and the safe-regex default, neither of which had anything to do with
# the deleted HTTP transport. They were caught in the same block only
# because they sat next to the endpoint helpers.
_HASH_FIELD_SUFFIXES = ("_hash",)

_HASH_FIELD_EXACT = frozenset({
    "signature_value", "public_key_id", "root_hash",
    "chain_hash", "previous_hash", "final_hash",
})

_DEFAULT_SAFE_REGEX_LIST = [
    {
        "pattern": "\\w+_hash[\"']?\\s*[:=]\\s*[\"']?(?:sha256:)?[0-9a-fA-F]{64}",
        "name": "HashFieldSHA256",
    },
    {
        "pattern": "^[0-9a-fA-F]{64}$",
        "name": "BareHexSHA256",
    },
]


def _is_hash_field(key: str) -> bool:
    return any(key.endswith(s) for s in _HASH_FIELD_SUFFIXES) or key in _HASH_FIELD_EXACT


# Every line break is kept exactly as it was (LF, CRLF, a lone CR), and the
# engine never sees one.
_LINE_BREAK = re.compile(r"\r\n|\r|\n")

# What the pii-shield-wasi wrapper returns, as its WHOLE output, when the
# engine raises or cannot allocate under fail_policy="closed". The WASM
# binary itself never emits it (2.1.1 contains no such string), so a line
# that comes back as exactly this, when the line was something else, is a
# failure. A line that WAS exactly this comes back unchanged either way.
_DROP_MARK = "[PII_SHIELD_DROP"
_DROP_SENTINEL = "[PII_SHIELD_DROP: FATAL_ERROR]"
_TOKEN_MARK = "[HIDDEN"
# The exact tokens the engine and the SSN check write, and the drop sentinel.
# They are kept whole: never cut into pieces or sent on their own. Any other
# bracketed text is ordinary text.
_TOKEN = re.compile(r"\[HIDDEN:(?:[0-9a-f]{6}|ssn)\]|" + re.escape(_DROP_SENTINEL))
# The pieces of a line that are also sent to the engine on their own: runs
# without whitespace, ":", "=" or quotes, leading "/" and "." taken off.
_PIECE = re.compile(r"[^\s:=\"']+")

# File paths and setting names are pieces too, and a reader needs them. A
# piece made only of plain words (_plain_words) is not sent on its own; the
# engine still judges it in the whole line. The limits are set so that
# generated values (keys, tokens, card numbers, email addresses) do not pass.
_NOT_NAME = re.compile(r"[^A-Za-z0-9_\-./`()\[\]{},;*<>|!?#$&\\~]")
# Openings of well-known credential formats: never a name.
_KEY_OPENING = re.compile(
    r"gh[pousr]_|github_pat_|glpat-|xox[a-z]-|hooks\.slack|AIza|A[KS]IA|eyJ|[sr]k_(?:live|test)_"
    r"|(?<![A-Za-z0-9])sk-|npm_[A-Za-z0-9]{30}|pypi-AgE")
_RUN = re.compile(r"[A-Za-z0-9]+")
_WORDS_THEN_NUMBER = re.compile(r"([A-Za-z]*)[0-9]{0,5}")
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_VOWEL = re.compile(r"(?i)[aeiouy]")
# Letter runs English words and code names hardly ever hold.
_UNLIKELY = re.compile(
    r"(?i)[^aeiouy]{5}|q[^ul]|[jvz][bcdfghjklmnpqrstvwx]|x[bdghjklmnqrsvwxz]"
    r"|[cfghjklmpqrstvwxz]j|[bcdfghjklmpqrstvwxz]x|[bcdfghjklmpqrsvwx]z"
    r"|[bdfghjklmpqrtvwxz]q")


_MAX_REMEMBERED = 100_000  # piece answers kept per client


def _plain_words(piece: str) -> bool:
    """True when *piece* is a path or name made of plain words, such as
    src/pii_shield.py or fail_closed: words of up to 16 letters, each with
    at most a short number after it, and at most one short mixed part (e2e).
    A name of three or more joined words (RiskPolicyLoader) has no number,
    and each of its words reads as a word. A leading "+" (an added line) is
    ignored."""
    if (_NOT_NAME.search(piece.lstrip("+")) or _KEY_OPENING.search(piece)
            or sum(c.isdigit() for c in piece) > 9):
        return False
    mixed, named = 0, False
    for run in _RUN.findall(piece):
        shape = _WORDS_THEN_NUMBER.fullmatch(run)
        if not shape:
            mixed += 1
            if len(run) > 4 or mixed > 1:
                return False
            continue
        words = _WORD.findall(shape.group(1))
        joined = len(words) > 2
        if len(run) > 12 and run[-3:].isdigit():
            return False
        if sum(len(w) < 3 for w in words) > 1 or (joined and run[-1].isdigit()):
            return False
        for w in words:
            if len(w) > 16:
                return False
            if (joined or len(w) > 3) and _UNLIKELY.search(w):
                return False
            if (joined or len(w) > 4) and not _VOWEL.search(w):
                return False
            named = named or len(w) > 2
    return named

# US Social Security numbers, which pii-shield-wasi 2.1.1 almost never
# hides on a diff line. This module hides them itself, in every line before
# the engine sees it (the engine could take part of a number into one of
# its own tokens and leave the rest), so only while the shield is on:
# - three, two and four digits joined by one separator used twice, a dash
#   or a space ("123-45-6789", "123 45 6789"), not touching a letter or
#   digit, and not one link of a longer chain of digit groups ("1-123-45-
#   6789", "12 123 45 6789 3"). Every area number counts (000, 666 and
#   9xx too): 9xx is the ITIN range, and hiding only issuable numbers kept
#   no ordinary value that this rule hides.
# - nine digits written together only when the same line names them (ssn,
#   ITIN, social security, tax id, taxpayer). Without a name on the line,
#   nine digits are as often an id, a time, a phone number or a size.
# Each number found is replaced by the fixed token [HIDDEN:ssn]: every
# number gets the same one, so it carries nothing about the value. The
# number is always hidden, but when it touches something the engine hides
# too (an email address, say), the engine's token can cover ours or cut
# into it.
_START, _END = r"(?<!\w)(?<!\d[- ])", r"(?![- ]\d)(?!\w)"
_SSN = re.compile(_START + r"\d{3}([- ])\d{2}\1\d{4}" + _END)
_SSN_NAMED = re.compile(r"(?i)(?<![a-z])(?:ssn|itin|social.?security|tax.?id|taxpayer)(?![a-z])")
_NINE_DIGITS = re.compile(_START + r"\d{9}" + _END)
_SSN_TOKEN = "[HIDDEN:ssn]"


def _hide_ssn(line: str) -> str:
    """*line* with SSNs hidden. The name is looked for in *line* as given,
    not in the result, which holds the token's own "ssn"."""
    out = _SSN.sub(_SSN_TOKEN, line)
    return _NINE_DIGITS.sub(_SSN_TOKEN, out) if _SSN_NAMED.search(line) else out


# Unified-diff structure that must reach the reader intact. Only lines that
# match these exactly (digits, hex, fixed words) skip the engine.
_HUNK_HEADER = re.compile(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
_DIFF_VERBATIM = re.compile(
    r"index [0-9a-f]+\.\.[0-9a-f]+(?: [0-7]{6})?"
    r"|(?:old|new|deleted file|new file) mode [0-7]{6}"
    r"|(?:dis)?similarity index \d{1,3}%"
    r"|\\ No newline at end of file"
)
# Header lines that carry paths: the keyword stays, each path segment goes
# to the engine on its own, so a/ and b/ and the directories that are not
# personal data stay readable.
_DIFF_PATH_LINE = re.compile(
    r"(diff --git |--- |\+\+\+ |rename from |rename to |copy from |copy to |Binary files )(.*)"
)
_PATH_SEPARATOR = re.compile(r"([/ \t])")


def _new_tokens(before: str, after: str) -> int:
    """[HIDDEN markers the engine added, line by line. Text that already
    contained the marker does not count as a redaction."""
    return sum(
        max(0, b.count(_TOKEN_MARK) - a.count(_TOKEN_MARK))
        for a, b in zip(_LINE_BREAK.split(before), _LINE_BREAK.split(after))
    )


class PIIShieldError(RuntimeError):
    """Raised when PII-Shield processing fails in fail-closed mode."""


@dataclass(frozen=True)
class PIIShieldResult:
    sanitized_text: str
    changed: bool
    redaction_count: int
    redactions_by_type: dict[str, int]
    mode: str
    provider: str
    input_hash: str
    output_hash: str
    signals: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_metadata(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "mode": self.mode,
            "provider": self.provider,
            "changed": self.changed,
            "redaction_count": self.redaction_count,
            "redactions_by_type": dict(self.redactions_by_type),
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
            "signal_count": len(self.signals),
            "details": dict(self.metadata),
        }

    def to_sensitive_zones(self) -> list[dict[str, Any]]:
        """Convert provider signals to RiskClassifier-sensitive zones."""
        zones: list[dict[str, Any]] = []
        for signal in self.signals:
            zones.append(
                {
                    "zone": signal.get("zone"),
                    "file": signal.get("file") or "__pii_shield__",
                    "line": signal.get("line"),
                    "content_preview": signal.get("content_preview", ""),
                    "detector": signal.get("detector", "pii_shield"),
                    "category": signal.get("category"),
                    "confidence": signal.get("confidence"),
                    "count": signal.get("count"),
                }
            )
        return zones


class PIIShieldClient:
    """PII-Shield integration client (provider-first)."""

    _VALID_MODES = {"auto", "local", "remote"}

    def __init__(
        self,
        enabled: bool = False,
        mode: str = "auto",
        endpoint: str | None = None,
        api_key: str | None = None,
        timeout_seconds: float = 5.0,
        fail_closed: bool = True,
        salt_fingerprint: str = "sha256:00000000",
        safe_regex_list: str | None = None,
    ):
        self.enabled = enabled
        self.mode = (mode or "auto").strip().lower()
        self.endpoint = endpoint.strip() if endpoint else None
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds
        self.fail_closed = fail_closed
        self.salt_fingerprint = salt_fingerprint
        self._shield = None  # one engine per client, built on first use
        self._ssn_ran = False  # the SSN check saw text in this call
        self._piece_error: Exception | None = None  # first failed piece in this call
        # The engine's answer for each piece sent alone, for this client.
        self._piece_answers: dict[str, str] = {}
        # PII-Shield v1.2.0+: JSON array of {"pattern": ..., "name": ...} objects
        # that bypass entropy detection entirely (replaces entropy threshold tuning).
        # Default: whitelist SHA-256 hex strings in _hash fields so that
        # content-addressable identifiers in evidence bundles are not flagged.
        self.safe_regex_list = safe_regex_list or json.dumps(
            _DEFAULT_SAFE_REGEX_LIST
        )

        # Accepted and IGNORED. Workflows in the wild still pass
        # pii_shield_endpoint, and breaking them would be a worse outcome
        # than carrying a dead input -- but it must never route anything
        # off-box again, so it is not stored and not dialled.
        if self.endpoint:
            print(
                "::warning::pii_shield_endpoint is ignored. PII-Shield now "
                "runs in-process via WASM and makes no network requests.",
                file=sys.stderr,
            )
        self.endpoint = None

        # Also inert, and deliberately so. In pii-shield-wasi 2.1.1 the
        # engine's PII_SAFE_REGEX_LIST variable cannot help and can hurt
        # (measured, both halves): a well-formed [{"pattern","name"}] list
        # is accepted and IGNORED -- output is identical even with a ".*"
        # wildcard -- while anything else terminates the WASM runtime with
        # exit 1 from loadConfig. The old vendored binary honoured the list,
        # which is how a wildcard once switched redaction off entirely; now
        # the knob is a no-op at best and an outage at worst, so it is
        # never forwarded. Warn only when the CALLER passed one -- the
        # default above fills self.safe_regex_list on every run, and
        # warning on our own default would train users to ignore warnings.
        if safe_regex_list:
            print(
                "::warning::pii_shield_safe_regex_list is ignored. The "
                "in-process engine does not accept a caller-supplied "
                "safe-regex list.",
                file=sys.stderr,
            )

        if self.mode not in self._VALID_MODES:
            raise ValueError(
                f"Unsupported PII-Shield mode: {self.mode!r}. "
                f"Expected one of: {sorted(self._VALID_MODES)}"
            )

        if self.mode == "local":
            import warnings
            warnings.warn(
                "PII-Shield mode='local' is deprecated. With the shield "
                "enabled it is REJECTED at sanitize time (it would pass raw "
                "text through unredacted); with enabled=False it does "
                "nothing. Use mode='auto', or set enabled=False to opt out.",
                DeprecationWarning,
                stacklevel=2,
            )

    @staticmethod
    def _sha256(value: str) -> str:
        return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()

    def sanitize_text(
        self,
        text: str,
        input_format: str = "text",
        include_findings: bool = False,
        purpose: str | None = None,
    ) -> PIIShieldResult:
        """Sanitize text through PII-Shield according to configured mode."""
        input_hash = self._sha256(text)
        if not self.enabled:
            return PIIShieldResult(
                sanitized_text=text,
                changed=False,
                redaction_count=0,
                redactions_by_type={},
                mode="disabled",
                provider="none",
                input_hash=input_hash,
                output_hash=input_hash,
                signals=[],
                metadata={},
            )

        # No endpoint condition. Requiring one is what made PII-Shield a
        # no-op in production: the field is documented as an HTTP endpoint,
        # nobody set it, so nothing ever ran.
        if self.mode in {"auto", "remote"}:
            try:
                return self._sanitize_remote(
                    text=text,
                    input_format=input_format,
                    include_findings=include_findings,
                    purpose=purpose,
                )
            except Exception as exc:
                engine_error = str(exc)
                if self.mode == "remote" or self.fail_closed:
                    raise PIIShieldError(f"PII-Shield engine failed: {exc}") from exc
                return PIIShieldResult(
                    sanitized_text=text,
                    changed=False,
                    redaction_count=0,
                    redactions_by_type={},
                    mode="auto",
                    provider="passthrough",
                    input_hash=input_hash,
                    output_hash=input_hash,
                    signals=[],
                    # "remote_error" was the HTTP-era key name; renamed so an
                    # auditor reading a bundle is not sent hunting for a
                    # network hop that does not exist.
                    # engine_error is free text; engine_error_type is the
                    # bounded part, the one the bundle keeps verbatim.
                    metadata={
                        "warning": "PII-Shield engine failed; running fail-open passthrough",
                        "engine_error": engine_error,
                        "engine_error_type": type(exc).__name__,
                    },
                )

        # mode == "local" -- the only value left after auto/remote above,
        # guaranteed by the _VALID_MODES check in __init__. This used to be
        # a warned passthrough that RETURNED THE RAW TEXT with the shield
        # enabled -- a second non-WASM path, and one that shipped every byte
        # unredacted while the workflow said PII-Shield was on. Worse after
        # the migration than before it: the old warning's remedy ("configure
        # a remote endpoint") now does nothing, so a local-mode user had no
        # route to protection at all. Refuse loudly instead. enabled=False
        # (handled at the top of this function) stays a clean passthrough:
        # "off" is a choice; "on but silently doing nothing" is a leak.
        raise PIIShieldError(
            "PII-Shield mode='local' is rejected while the shield is "
            "enabled: it performs no redaction, so raw text would pass "
            "through as if sanitized. Set pii_shield_mode: auto for "
            "in-process WASM redaction (no endpoint needed), or opt out "
            "explicitly with pii_shield_enabled: false."
        )

    def sanitize_diff(self, diff_content: str) -> PIIShieldResult:
        """Sanitize diff content and return redaction metadata + signals."""
        return self.sanitize_text(
            diff_content,
            input_format="diff",
            include_findings=True,
            purpose="diff",
        )

    def sanitize_json_document(
        self,
        document: Any,
        purpose: str = "json_document",
        keep: frozenset[str] = frozenset(),
    ) -> tuple[Any, PIIShieldResult]:
        """
        Sanitize a JSON-like structure: every string value is redacted on its
        own, through the same line-at-a-time path as plain text. The engine
        never sees JSON syntax, so it cannot break it: keys, numbers,
        booleans and null are not sent at all. The walk rebuilds every dict
        with the same keys in the same order and every list at the same
        length, so the shape cannot change; a string that comes back with a
        different number of lines is an engine failure, handled under the
        fail_closed rules like any other.

        Hash and signature fields are not sent to the engine: it redacts
        bare SHA-256 hex on sight, and a redacted chain hash is unverifiable
        evidence. Neither is a string value equal, as a whole, to one in
        *keep*, wherever in the document it appears: the caller's public
        strings, which the engine would otherwise hide for looking random.

        The input is first normalised the way json.dumps(default=str) would
        write it (tuples become lists, other objects their str()), which is
        what the saved artifact holds.
        """
        work = json.loads(json.dumps(document, ensure_ascii=False, default=str))
        input_text = self._serialize(work)
        if not self.enabled or self.mode == "local":
            # The same answers as for text: a disabled passthrough, or the
            # local-mode refusal (PIIShieldError).
            return document, self.sanitize_text(input_text, input_format="json", purpose=purpose)

        added = 0

        def walk(node: Any) -> Any:
            nonlocal added
            if isinstance(node, dict):
                return {k: v if isinstance(v, str) and _is_hash_field(k) else walk(v)
                        for k, v in node.items()}
            if isinstance(node, list):
                return [walk(v) for v in node]
            if isinstance(node, str):
                if node in keep:
                    return node
                out = self._redact_checked(node)
                added += _new_tokens(node, out)
                return out
            return node

        self._ssn_ran, self._piece_error = False, None
        try:
            sanitized = walk(work)
        except Exception as exc:
            if self.mode == "remote" or self.fail_closed:
                raise PIIShieldError(f"PII-Shield engine failed for {purpose}: {exc}") from exc
            input_hash = self._sha256(input_text)
            # The raw document goes back, so it is reported as a passthrough.
            return document, PIIShieldResult(
                sanitized_text=input_text,
                changed=False,
                redaction_count=0,
                redactions_by_type={},
                mode="auto",
                provider="passthrough",
                input_hash=input_hash,
                output_hash=input_hash,
                signals=[],
                metadata={
                    "warning": f"PII-Shield engine failed for {purpose}; fail-open passthrough",
                    "engine_error": str(exc),
                    "engine_error_type": type(exc).__name__,
                },
            )

        output_text = self._serialize(sanitized)
        changed = output_text != input_text
        return (sanitized if changed else document), PIIShieldResult(
            sanitized_text=output_text,
            changed=changed,
            redaction_count=added,
            redactions_by_type={},
            mode="wasm-local",
            provider="pii-shield-wasi",
            input_hash=self._sha256(input_text),
            output_hash=self._sha256(output_text),
            signals=self._signals_from_line_diff(input_text, output_text) if changed else [],
            metadata=self._engine_metadata("json"),
        )

    @staticmethod
    def _serialize(document: Any) -> str:
        """The stable text a JSON stage's hashes are taken over."""
        return json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ": "))

    def _sanitize_remote(
        self,
        text: str,
        input_format: str,
        include_findings: bool,
        purpose: str | None,
    ) -> PIIShieldResult:
        """Kept as the single entry point so callers are unchanged. The
        name is now a misnomer -- nothing is remote -- but renaming it is
        churn in every call site for no behavioural gain."""
        return self._sanitize_via_wasm(text, input_format, include_findings, purpose)

    def _engine_redact(self, line: str) -> str:
        """The single call into the engine, for one line. One engine per
        client: building one costs about 0.6 s, and it carries no state from
        one call to the next (checked against a fresh engine, in any order).

        fail_policy is always "closed" here, whatever the client's
        fail_closed says: the wrapper then reports a failure as its drop
        sentinel, which _redact_line turns into an error that the caller
        handles under fail_closed. Under "open" the wrapper returns the
        input unchanged on failure, which no caller could tell apart from
        "nothing to redact".
        """
        if self._shield is None:
            shield_cls, config_cls = _load_wasm_engine()
            self._shield = _build_engine(shield_cls, config_cls(
                salt=self.salt_fingerprint or None,
                fail_policy="closed",
            ))
        return self._shield.redact(line)

    def _engine_checked(self, sent: str) -> str:
        """The engine's answer for *sent*, refused if it came back as the
        drop sentinel. Checked here, against the text the engine was given,
        because only here can a dropped text be told from one that held the
        sentinel text to begin with."""
        out = self._engine_redact(sent)
        if not isinstance(out, str):
            raise RuntimeError("the engine returned no text")
        if _LINE_BREAK.search(out) and not _LINE_BREAK.search(sent):
            raise RuntimeError("the line breaks changed")
        if ((out == _DROP_SENTINEL and sent != _DROP_SENTINEL)
                or out.count(_DROP_MARK) > sent.count(_DROP_MARK)):
            raise RuntimeError("the engine dropped a line (PII_SHIELD_DROP)")
        return out

    def _hide_pieces(self, line: str) -> str:
        """Each piece of *line* (see _PIECE) sent to the engine on its own,
        and replaced by the engine's answer when that differs. Paths and
        names made of plain words (_plain_words) are left to the whole-line
        pass, which has already run on *line*. Tokens in the line are kept
        whole."""
        out, pos, start = [], 0, 0
        bounds = [(t.start(), t.end()) for t in _TOKEN.finditer(line)] + [(len(line), len(line))]
        for token_start, token_end in bounds:
            for m in _PIECE.finditer(line, start, token_start):
                piece = m.group().lstrip("/.")
                if not piece or piece == line or _plain_words(piece):
                    continue
                answer = None
                if piece not in self._piece_answers:
                    try:
                        answer = self._engine_checked(piece)
                    except Exception as exc:
                        if self.mode == "remote" or self.fail_closed:
                            raise
                        # Fail-open: what the whole-line pass hid stays hidden,
                        # and _engine_metadata reports the failure.
                        self._piece_error = self._piece_error or exc
                        continue
                    if len(self._piece_answers) < _MAX_REMEMBERED:
                        self._piece_answers[piece] = answer
                hidden = self._piece_answers.get(piece, answer)
                if hidden != piece:
                    out.append(line[pos:m.end() - len(piece)])
                    out.append(hidden)
                    pos = m.end()
            start = token_end
        out.append(line[pos:])
        return "".join(out)

    def _redact_line(self, line: str) -> str:
        """One line through the SSN check (_hide_ssn), then the whole line
        through the engine, then what is left of it piece by piece
        (_hide_pieces). A line break in an answer is refused."""
        if not line.strip():
            return line
        out = self._hide_pieces(self._engine_checked(_hide_ssn(line)))
        self._ssn_ran = True
        return out

    def _redact(self, text: str) -> str:
        """Redact one unit of text (a value, a diff line's content, a comment)
        ONE LINE AT A TIME, putting every line break back as it was. The
        seam tests use to inject engine behaviour; _redact_checked holds
        whatever comes back to the line-break rule."""
        out, pos = [], 0
        for brk in _LINE_BREAK.finditer(text):
            out.append(self._redact_line(text[pos:brk.start()]))
            out.append(brk.group())
            pos = brk.end()
        out.append(self._redact_line(text[pos:]))
        return "".join(out)

    def _redact_checked(self, text: str) -> str:
        """_redact, refused unless the text kept its line breaks, in order:
        the same number of lines out as in."""
        out = self._redact(text)
        if not isinstance(out, str):
            raise RuntimeError("the engine returned no text")
        if _LINE_BREAK.findall(out) != _LINE_BREAK.findall(text):
            raise RuntimeError("the line breaks changed")
        return out

    def _redact_diff(self, diff: str) -> str:
        """A unified diff, line by line, keeping what the reader needs to
        follow it: hunk headers (ranges verbatim, the trailing context
        redacted), the leading +, - or space of every line within a hunk's
        line counts, index and mode lines, and the keywords and a/ b/
        prefixes of file headers, whose path segments go to the engine one
        at a time. Inside a hunk the old and new line counts decide what is
        content, so a content line that happens to start with "+++ " is
        still treated as content. A line past the counts of a malformed
        hunk is redacted whole, tag included: its content is still
        redacted, but the engine may take the tag into a token."""
        old = new = 0

        def one(line: str) -> str:
            nonlocal old, new
            if line[:1] not in ("+", "-", " ", "\\", ""):
                # No hunk line starts with anything else: the counts in the
                # hunk header were wrong, and this line is a header again.
                old = new = 0
            if old > 0 or new > 0:
                tag = line[:1]
                if tag == "\\":
                    return line if _DIFF_VERBATIM.fullmatch(line) else self._redact_checked(line)
                if tag == "-":
                    old -= 1
                elif tag == "+":
                    new -= 1
                else:  # " ", or an empty context line
                    old -= 1
                    new -= 1
                if tag in ("+", "-", " "):
                    return tag + self._redact_checked(line[1:])
                return self._redact_checked(line)
            hunk = _HUNK_HEADER.match(line)
            if hunk:
                old = int(hunk.group(1)) if hunk.group(1) is not None else 1
                new = int(hunk.group(2)) if hunk.group(2) is not None else 1
                return hunk.group(0) + self._redact_checked(line[hunk.end():])
            if _DIFF_VERBATIM.fullmatch(line):
                return line
            header = _DIFF_PATH_LINE.match(line)
            if header:
                # The SSN check sees the whole path before it is split:
                # split on spaces, a spaced number would reach it in pieces.
                paths = _hide_ssn(header.group(2))
                return header.group(1) + "".join(
                    part if not part or _PATH_SEPARATOR.fullmatch(part)
                    else self._redact_checked(part)
                    for part in _PATH_SEPARATOR.split(paths)
                )
            return self._redact_checked(line)

        out, pos = [], 0
        for brk in _LINE_BREAK.finditer(diff):
            out.append(one(diff[pos:brk.start()]))
            out.append(brk.group())
            pos = brk.end()
        out.append(one(diff[pos:]))
        return "".join(out)

    def _engine_metadata(self, input_format: str) -> dict[str, Any]:
        return {
            "input_format": input_format,
            "engine": "wasm",
            # Omitted (not guessed) when package metadata is unreadable;
            # the sanitization summary then reports "unknown".
            **({"engine_version": v} if (v := _engine_version()) else {}),
            "transport": "in-process",
            # Checks this module ran besides the engine, on this call: none
            # when no text reached them (empty, blank or structure only).
            "local_checks": ["us_ssn"] if self._ssn_ran else [],
            # Fail-open only: the engine failed on part of a line. The
            # caller records the stage as failed_open.
            **({
                "warning": "PII-Shield engine failed on part of the text; that part was not checked on its own",
                "engine_error": str(self._piece_error),
                "engine_error_type": type(self._piece_error).__name__,
            } if self._piece_error else {}),
        }

    def _sanitize_via_wasm(
        self,
        text: str,
        input_format: str,
        include_findings: bool,
        purpose: str | None,
    ) -> PIIShieldResult:
        """In-process redaction via the published pii-shield-wasi package,
        one line at a time (see the module docstring); a diff keeps its
        structure (_redact_diff).

        Previously this drove wasmtime directly against a 4 MB
        `lib/pii-shield.wasm` vendored into the repo. Using the package
        means upstream fixes arrive by version bump instead of by copying a
        binary.
        """
        self._ssn_ran, self._piece_error = False, None
        try:
            if input_format == "diff":
                sanitized = self._redact_diff(text)
                if _LINE_BREAK.findall(sanitized) != _LINE_BREAK.findall(text):
                    raise RuntimeError("the line breaks changed")
            else:
                sanitized = self._redact_checked(text)
        except Exception as exc:
            raise RuntimeError(f"WASM PII-Shield failed: {exc}") from exc

        changed = sanitized != text
        # The engine returns text, not a count. Counting the markers it
        # added is the honest approximation available, and it is reported as
        # a count rather than as findings so nobody mistakes it for
        # structured detection the package does not provide.
        redaction_count = _new_tokens(text, sanitized) if changed else 0

        # Reconstruct zones from the text the engine DID give us. When this
        # was signals=[], entrypoint.py still merged to_sensitive_zones()
        # and the RiskClassifier still scored the result -- so PII silently
        # contributed zero risk while the pipeline looked like it was
        # scoring it. Line-diffing input against output recovers real line
        # numbers with no network call.
        signals = self._signals_from_line_diff(text, sanitized) if changed else []

        return PIIShieldResult(
            sanitized_text=sanitized,
            changed=changed,
            redaction_count=redaction_count,
            # Still empty, and honestly so: redact(str) -> str reports no
            # categories, and inventing per-type counts here would be
            # fabricated detection detail. Zone-level signal now comes from
            # the line diff above instead.
            redactions_by_type={},
            mode="wasm-local",
            provider="pii-shield-wasi",
            input_hash=self._sha256(text),
            output_hash=self._sha256(sanitized),
            signals=signals,
            metadata=self._engine_metadata(input_format),
        )

    @staticmethod
    def _signals_from_line_diff(
        original: str,
        sanitized: str,
    ) -> list[dict[str, Any]]:
        """Recover line-level PII zones by diffing input against output.

        The engine changes only lines that contained PII, so a changed
        line IS a finding. Each signal is a location and a count, never
        content: putting the matched value (or even the [HIDDEN:...]
        token) into a zone would turn risk metadata into a PII sink, the
        exact failure this module exists to prevent. The zone/category is
        the constant "pii" because the engine reports no categories --
        redact(str) -> str -- and inventing one would be false precision;
        "pii" is also a key the RiskClassifier's zone_severity map scores.
        """
        in_lines = original.splitlines()
        out_lines = sanitized.splitlines()

        def _signal(line: int | None, count: int) -> dict[str, Any]:
            return {
                "zone": "pii",
                "file": "__pii_shield__",
                "line": line,
                "detector": "pii_shield",
                # Engine does not report categories; single honest constant.
                "category": "pii",
                "count": count,
                "content_preview": "",
            }

        if len(in_lines) == len(out_lines):
            signals = [
                # A changed line with no [HIDDEN marker still counts as 1:
                # the line demonstrably held something the engine removed.
                _signal(idx, max(1, out.count(_TOKEN_MARK) - src.count(_TOKEN_MARK)))
                for idx, (src, out) in enumerate(zip(in_lines, out_lines), start=1)
                if src != out
            ]
            if signals:
                return signals

        # Line counts differ (engine reflowed) or the only change was
        # outside splitlines' view (e.g. a trailing newline): zipping would
        # attribute PII to the wrong lines, so degrade to one coarse
        # whole-document zone. Coarse beats silent -- returning [] here is
        # the exact regression the caller's test suite pins.
        return [_signal(None, max(1, sanitized.count("[HIDDEN")))]

    # The HTTP-era response parsers (_extract_redactions_by_type,
    # _extract_signals, _map_label_to_zone, _as_int) were deleted with the
    # transport: they parsed a response BODY that no longer exists. The
    # label-to-zone mapping they carried (email->pii, card->payment,
    # secret->entropy_secret) is not wired into the line-diff reconstruction
    # above because the engine's redact(str) -> str reports no labels to
    # map -- there is no input for it. If upstream ever returns structured
    # findings, that mapping lives in git history at the pre-WASM revision.
