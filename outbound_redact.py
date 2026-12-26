#!/usr/bin/env python3
"""R1: outbound redaction for DM text, with A2A parity.

The rule is data, not prose: ``redact_rule.py`` (vendored verbatim from
the schema repository's ``redact_rule.py``, corpus schema
v2) is the single spec that this module,
the shared corpus and the TypeScript port (R3) have to agree on. The vendored
file's sha256 is pinned by ``tests/test_outbound_redact.py`` so a silent local
edit fails a test instead of shipping a private dialect.

Composition (corpus schema v2; this is the contract, and R3 must reproduce it
in this order — the corpus generator composes the same way, as
``_reference_pass(ref, fleet_apply(line))``):

1. The fleet layer on the RAW message: ``R.fleet_apply``, the function the
   vendored rule itself ships. This module does not re-derive fleet patterns;
   its ``fleet_pass`` is a counted MIRROR of the rule (same order, same emit
   kinds) that exists only to put an honest lower bound on the notification,
   and ``redact()`` compares it against the rule's own output byte for byte —
   any divergence refuses the message instead of shipping text neither the
   fleet nor the corpus produced.

2. ``agent.redact.redact_for_egress(text)`` on the fleet layer's output — the
   same scrub Hermes applies to text leaving the process for a remote reader,
   and still the only layer for the families it owns (``origin: hermes``).
   Imported LAZILY: the plugin's own CI (a flat copy of the repo, no Hermes
   tree) has no ``agent`` package, so a module-level import would make every
   test exercise an import guard instead of the behaviour, and a stale vendored
   copy of ``agent/redact.py`` beside the plugin would certify bytes nobody
   runs. Tests inject a scrubber.

3. The sentinel guard on the reference's output (see ``_resolve``).

Fail-closed, per the lane's refusal semantics: if the scrubber cannot be
imported, if the mirror diverges, or the reference returns its own
``REDACTION_UNAVAILABLE`` sentinel (meaning *its* internals threw), we raise
:class:`RedactorUnavailable` with reason code ``redactor_unavailable``. The
caller refuses the send - nothing on the wire, no plaintext fallback, a
counter bumped. "Redaction unavailable" is not a licence to leak.

The count is a LOWER BOUND and says so: fleet substitutions counted by the
mirror, reference-owned families counted from the POST-fleet text (so a token
the fleet layer erased is never counted twice), plus one when the reference
changed text that no pattern explains. Model-facing wording is "at least N".
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Optional, Tuple

# Relative first: Hermes loads plugins as `hermes_plugins.<slug>` packages and
# does NOT put the plugin directory on sys.path, so a bare `import redact_rule`
# raised ImportError in production and the adapter fell back to its refuse-
# everything stub - every outbound DM refused. The flat import
# is for CI's flat layout, where there is no parent package.
try:
    from . import redact_rule as R
except ImportError:
    import redact_rule as R  # type: ignore[no-redef]

REDACTOR_UNAVAILABLE = "redactor_unavailable"
# The host's own fail-closed marker, imported at resolve time. Copying its text is
# what made this guard inert: Hermes emits "[redaction-unavailable]" and a copied
# literal of a different shape can never match, so a host-side failure shipped as
# message content and was counted as a successful masked send.

#: Scrubber shape: text in, text out. ``agent.redact.redact_for_egress`` fits.
Scrubber = Callable[[str], str]

# Only a LOWER BOUND for the notification line; the masking itself is done by
# the vendored rule and the host reference, not by these. Fleet-owned families
# are deliberately NOT here — the counted fleet mirror already counts them,
# and counting them twice would overstate the notice. These mirror the
# `origin: hermes` corpus families and are evaluated against the POST-fleet
# text, so a secret the fleet layer erased is seen exactly once.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("github_pat", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9_\-]{20,}")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "jwt",
        re.compile(r"eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}"),
    ),
    (
        "authorization_bearer",
        re.compile(r"(?i)\bauthorization\b\s*[:=]\s*bearer\s+[A-Za-z0-9._~+/=\-]{12,}"),
    ),
    (
        "label_assignment",
        re.compile(
            r"(?i)\b(password|token|secret|api_?key|access_token|refresh_token)\b"
            r"(?!(?:\s*\[[^\]]*\]| redacted))(\s*[:=]\s*)\S{12,}",
        ),
    ),
]

# Probe strings used by the notification's minimum-count test. They must be
# credential-shaped WITHOUT matching any corpus family pattern, or importing
# this list would leak a real family's shape into logs; the rule's fixture
# generator is used by tests where real shapes are needed.
SECRET_SHAPES = [
    "password=hunter2hunter2",
    "secret: hunter2hunter2",
]


class RedactorUnavailable(RuntimeError):
    """Outbound text cannot be scrubbed. The send is refused, never downgraded."""

    def __init__(self, detail: str = "") -> None:
        super().__init__(f"{REDACTOR_UNAVAILABLE}: {detail}" if detail else REDACTOR_UNAVAILABLE)
        self.reason_code = REDACTOR_UNAVAILABLE


def _fleet_replacement(family: str) -> str:
    """The literal replacement the vendored rule's ``emit_kind`` asks for."""
    kind = R.emit_kind(family)
    if kind == "pem":
        return R.MASK_PEM_TEXT
    if kind == "template":
        repl = R.FAMILIES[family].get("replace")
        if repl is None:
            raise ValueError(f"{family}: emit_kind says template, family has no replace")
        return repl
    if kind == "stars":
        # The same literal fleet_apply substitutes; MASK_STARS is the REGEX form.
        return "***"
    raise ValueError(f"{family}: no emit shape to apply")


def fleet_pass(text: str) -> Tuple[str, int]:
    """The counted mirror of ``R.fleet_apply``.

    Returns ``(masked_text, substitutions_made)``, applying exactly the
    families ``fleet_apply`` applies, in ``FLEET_ORDER``, with the emit shape
    ``emit_kind`` derives. ``redact()`` refuses any message where this
    function's text differs from the rule's own ``fleet_apply`` — drift fails
    closed instead of shipping, so the mirror never becomes a private dialect.
    """
    hits = 0
    for family in R.FLEET_ORDER:
        spec = R.FAMILIES[family]
        if spec["coverage"] != "scrubbed" or spec["origin"] not in ("fleet", "spec"):
            continue
        text, n = re.subn(spec["pattern"], _fleet_replacement(family), text)
        hits += n
    return text, hits


class OutboundRedactor:
    """Scrub outbound DM text, or refuse to.

    ``scrubber`` is injectable for tests and for hosts that want a different
    reference; when it is None the Hermes egress scrub is resolved on first use
    and cached (including the failure, so a broken host does not retry an
    import on every message).
    """

    def __init__(self, scrubber: Optional[Scrubber] = None) -> None:
        self._injected: Optional[Scrubber] = scrubber
        self._resolved: Optional[Scrubber] = None
        self._failure: Optional[str] = None
        self._reference_sentinel: Optional[str] = None

    def _resolve(self) -> Scrubber:
        if self._injected is not None:
            return self._injected
        if self._resolved is not None:
            return self._resolved
        if self._failure is not None:
            raise RedactorUnavailable(self._failure)
        try:
            from agent import redact as _redact  # provided by the Hermes host

            redact_for_egress = _redact.redact_for_egress
            sentinel = getattr(_redact, "REDACTION_UNAVAILABLE", None)
        except Exception as exc:  # ImportError, or anything a host throws on import
            self._failure = f"agent.redact.redact_for_egress unavailable ({type(exc).__name__})"
            raise RedactorUnavailable(self._failure) from exc
        if not isinstance(sentinel, str) or not sentinel:
            # The marker is part of the host contract. If it moved, the comparison in
            # redact() would stop firing while looking healthy, so refuse the whole
            # redactor instead of masking behind a dead check.
            self._failure = "agent.redact exposes no REDACTION_UNAVAILABLE sentinel"
            raise RedactorUnavailable(self._failure)
        self._reference_sentinel = sentinel
        self._resolved = redact_for_egress
        return redact_for_egress

    @property
    def source(self) -> str:
        """Where the reference scrub came from - for `status`, never for content."""
        if self._injected is not None:
            return "injected"
        if self._resolved is not None:
            return getattr(self._resolved, "__module__", "agent.redact")
        return "unresolved" if self._failure is None else "unavailable"

    def redact(self, text: str) -> Tuple[str, int]:
        """Return ``(safe_text, items)``; ``items`` is a lower bound.

        Raises :class:`RedactorUnavailable` rather than returning unsafened
        text. Order is the corpus contract: fleet first on the raw message,
        reference second on the fleet's output, sentinel guard on the
        reference's output.
        """
        scrub = self._resolve()
        # Every failure on this path is a refusal with the reason code, never a
        # bare exception: a `__str__` that raises, or a fleet
        # rule that throws, must count as `redactor_unavailable` like any other.
        try:
            original = str(text or "")
        except Exception as exc:
            raise RedactorUnavailable(f"outbound text not stringifiable: {type(exc).__name__}") from exc
        if not original:
            return original, 0
        try:
            masked, fleet_hits = fleet_pass(original)
            authoritative = R.fleet_apply(original)
        except Exception as exc:
            raise RedactorUnavailable(f"fleet pass threw {type(exc).__name__}") from exc
        if masked != authoritative:
            # The counted mirror and the vendored rule disagreed — a rule bump
            # without a mirror bump (or a rule bug). Safe move: refuse.
            raise RedactorUnavailable("fleet-layer mirror diverged from the vendored rule")
        if masked == original:
            # The URL pattern re-matches its own `***:***@` mask (`*` is in the
            # user class) and re-submits identical bytes. A no-op substitution
            # is not a secret: counting it would break the contract that a
            # mask is never re-masked, and make the notice lie on second pass.
            fleet_hits = 0
        try:
            out = str(scrub(masked) or "")
        except Exception as exc:
            raise RedactorUnavailable(f"reference scrub threw {type(exc).__name__}") from exc
        if self._reference_sentinel and out.strip() == self._reference_sentinel:
            # The reference failed internally and said so. Its sentinel is not
            # message content: sending it would put a fake "success" on the wire.
            raise RedactorUnavailable("reference scrub reported its own unavailable marker")
        ref_hits = 0
        if out != masked:
            for _name, pattern in _PATTERNS:
                ref_hits += max(0, len(pattern.findall(masked)) - len(pattern.findall(out)))
            if ref_hits == 0:
                ref_hits = 1
        return out, fleet_hits + ref_hits

    def redact_tree(self, obj: Any) -> Tuple[Any, int]:
        """Redact every string inside a JSON-shaped value (dict/list/str).

         Envelope metadata (`needs`, `handoff`, `links`, kanban `data`) is free
         text a model writes, so it gets the same pass as the message body
        . Keys are left alone: they are schema names. Anything
         that is not a str/dict/list/scalar is refused rather than passed.
        """
        if isinstance(obj, str):
            return self.redact(obj)
        if isinstance(obj, dict):
            out: Dict[Any, Any] = {}
            total = 0
            for k, v in obj.items():
                out[k], n = self.redact_tree(v)
                total += n
            return out, total
        if isinstance(obj, list):
            items = []
            total = 0
            for v in obj:
                rv, n = self.redact_tree(v)
                items.append(rv)
                total += n
            return items, total
        if obj is None or isinstance(obj, (bool, int, float)):
            return obj, 0
        raise RedactorUnavailable(f"metadata value of type {type(obj).__name__} cannot be redacted")

    def notice(self, items: int) -> str:
        return f"redacted at least {items} secret-shaped item(s) before send"
