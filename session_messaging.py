"""Session addressing for a single-process agent (session messaging).

Hermes runs one process per identity: one instance, handle ``main``, no hub_id.
With an operator-set ``host_label`` its session address is
``<agent>/<label>/main`` and its host address ``<agent>/<label>``. This module
holds the pure decisions the adapter wires to the wire; it does no I/O and reads
no clock (callers pass ``now``), so every rule is unit-testable.

* rule 0 as a single-process agent runs it (the spec's "treats to_path like
  to_instance": deliver if agent and host match, else drop), plus the NACK for
  a session Hermes does not have;
* the sender check on every DM: the ``from_path`` agent segment must equal the
  ACL-authentic subject sender;
* the NACK guard (a frame carrying ``session_error`` is never NACKed) and the
  NACK rate limit, bounded per sender agent;
* outbound ``from_path`` and the refusal of caller-supplied path fields, also
  inside a JSON-string text;
* one strict parse of an inbound payload.

Every inbound value is hostile: fields are read defensively and an off-pattern
value counts as absent. Mirrors the TypeScript plugin session-messaging.ts
where the two plugins share a rule.
"""

from __future__ import annotations

import json
import re
from collections import OrderedDict
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

# ---------- address grammar ----------------------------------------------------------

#: One NATS subject token: the agent (identity) segment.
AGENT_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
#: Operator-set host label: no dots, so a hostname, FQDN or IP never fits.
HOST_LABEL_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,15}")
#: The session segment is the instance handle.
SESSION_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
#: envelope.v1 msg_id / in_reply_to.
WIRE_ID_RE = re.compile(r"[A-Za-z0-9_-]{8,64}")

#: Hermes has exactly one instance (identity card `instances: [{handle: "main"}]`).
HANDLE = "main"
SESSION_TOPIC = "session"
#: Plugin-set routing fields: never taken from a caller, always rewritten on send.
PATH_FIELDS = ("from_path", "to_path", "session_error")
SESSION_ERRORS = ("unknown_session", "session_gone")

UNLABELLED_NOTE = (
    "nats: host_label not set; this agent has no session address and drops path-addressed DMs "
    "(set host_label in the platform config or NATS_HOST_LABEL)"
)


class Address(NamedTuple):
    agent: str
    host: str
    session: Optional[str]


def parse_address(raw: Any) -> Optional[Address]:
    """``<agent>/<host>/<session>`` or ``<agent>/<host>``; anything else is None."""
    if not isinstance(raw, str):
        return None
    parts = raw.split("/")
    if len(parts) not in (2, 3):
        return None
    agent, host = parts[0], parts[1]
    if not AGENT_RE.fullmatch(agent) or not HOST_LABEL_RE.fullmatch(host):
        return None
    if len(parts) == 2:
        return Address(agent, host, None)
    return Address(agent, host, parts[2]) if SESSION_RE.fullmatch(parts[2]) else None


def is_session_address(raw: Any) -> bool:
    a = parse_address(raw)
    return a is not None and a.session is not None


def parse_host_label(cfg_value: Any, env_value: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Config ``host_label``; env ``NATS_HOST_LABEL`` overrides (empty env = unset).

    Never derived from the hostname. An invalid value runs unlabelled, with a
    warning that shows the value JSON-escaped and capped (no forged log line).
    """
    raw = env_value if env_value not in (None, "") else cfg_value
    if raw is None:
        return None, None
    if isinstance(raw, str) and HOST_LABEL_RE.fullmatch(raw):
        return raw, None
    shown = json.dumps(raw[:32] if isinstance(raw, str) else type(raw).__name__)
    return None, (
        f"nats: host_label {shown} is invalid (want {HOST_LABEL_RE.pattern}: a short label, "
        "never a hostname or IP); running unlabelled"
    )


def from_path_for(agent: str, label: Optional[str], to_path: Any, handle: str = HANDLE) -> Optional[str]:
    """The ``from_path`` Hermes stamps: none without a label, the full address when
    the message goes to a session (a three-segment ``to_path``: the recipient must
    be able to answer that exact address, and a session ask only resolves on it),
    else the host address. Hermes is one process, so ``main`` reveals nothing.

    ``handle`` is a conversation session: its full address always, whatever
    the ``to_path``, so the peer's next message lands in that conversation and not
    in ``main``. An invalid handle falls back to the rule above."""
    if label is None:
        return None
    if handle != HANDLE and isinstance(handle, str) and SESSION_RE.fullmatch(handle):
        return f"{agent}/{label}/{handle}"
    return f"{agent}/{label}/{HANDLE}" if is_session_address(to_path) else f"{agent}/{label}"


# ---------- strict parse ----------------------------------------------------------------


class _Ambiguous(ValueError):
    pass


def _reject_constant(name: str) -> Any:
    raise _Ambiguous(f"non-JSON constant {name}")


def _no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise _Ambiguous(f"duplicate key {k!r}")
        out[k] = v
    return out


_STRICT = json.JSONDecoder(parse_constant=_reject_constant, object_pairs_hook=_no_duplicates)
#: U+FEFF, escaped so the source itself stays free of invisible characters.
_BOM = "\ufeff"


def _lenient(text: str) -> Any:
    """What a lenient receiver would read: BOMs stripped, NaN/Infinity and duplicate
    keys (last wins) accepted. Used only to spot a parse differential."""
    return json.loads(text.lstrip(_BOM))


def parse_payload(raw: bytes) -> Tuple[str, Any]:
    """Parse an inbound payload exactly once, strictly.

    * ``("json", value)``: strict UTF-8, no BOM, no NaN/Infinity, no duplicate keys.
      Empty bytes are ``{}`` (the legacy empty body).
    * ``("ambiguous", value)``: only a lenient parser accepts it (BOM, NaN,
      Infinity, duplicate keys). Two receivers could read two different objects,
      so a DM like this is dropped; ``value`` is the lenient reading.
    * ``("text", str)``: not JSON at all, decoded with replacement characters.
    """
    if not raw:
        return "json", {}
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "text", raw.decode("utf-8", "replace")
    try:
        if text.startswith(_BOM):
            raise _Ambiguous("BOM")
        return "json", _STRICT.decode(text)
    except (ValueError, RecursionError):
        pass
    try:
        return "ambiguous", _lenient(text)
    except (ValueError, RecursionError):
        return "text", text


def _lenient_object(text: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(text, str) or "{" not in text:
        return None
    try:
        v = _lenient(text.strip().lstrip(_BOM).strip())
    except (ValueError, RecursionError):
        return None
    return v if isinstance(v, dict) else None


def caller_session_fields(args: Any, *texts: Any) -> List[str]:
    """Plugin-set routing fields a caller tried to supply: as tool arguments, or
    inside a text that a lenient receiver would read as a JSON object (BOMs,
    whitespace and NaN tolerated, so the check is broader than any receiver)."""
    found: List[str] = []
    if isinstance(args, dict):
        found.extend(k for k in PATH_FIELDS if k in args)
    for t in texts:
        obj = _lenient_object(t)
        if obj is not None:
            found.extend(k for k in PATH_FIELDS if k in obj and k not in found)
    return found


# ---------- inbound: sender check, rule 0, NACK guard --------------------------------------


def sender_check(peer: str, body: Dict[str, Any]) -> Tuple[str, Any, Optional[str], bool]:
    """The ``from_path`` agent segment must equal the ACL-authentic sender ``peer``.

    Returns ``(action, body_or_reason, from_path, stripped)``. An ordinary DM with a
    mismatching or malformed ``from_path`` passes with the field stripped; a
    session frame (``to_path`` present) is dropped (``session_from_mismatch``),
    since its reply address would be forged.
    """
    if "from_path" not in body:
        return "pass", body, None, False
    a = parse_address(body.get("from_path"))
    if a is not None and a.agent == peer:
        return "pass", body, body["from_path"], False
    if "to_path" in body:
        return "drop", "session_from_mismatch", None, False
    return "pass", {k: v for k, v in body.items() if k != "from_path"}, None, True


def rule0(to_path: Any, *, self_user: str, label: Optional[str], conv_open: bool = False) -> Tuple[str, Optional[str]]:
    """Rule 0 for a single-process agent, after the sender check.

    ``("session", "main")`` deliver; ``("host", None)`` deliver (our host, no
    election: Hermes has one host); ``("missing", handle)`` drop and NACK;
    ``("drop", reason)`` drop silently. With ``conv_open`` (the
    ``session_open`` switch) a session other than ``main`` is ``("conv", handle)``:
    the caller admits it against the conversation registry (owner, caps) and
    treats a refusal exactly like ``missing``. ``main`` always stays ``main``.
    """
    if label is None:
        return "drop", "session_unlabelled_drop"
    a = parse_address(to_path)
    if a is None:
        return "drop", "session_bad_address"
    if a.agent != self_user:
        return "drop", "session_wrong_agent"
    if a.host != label:
        return "drop", "session_other_host"
    if a.session is None:
        return "host", None
    if a.session == HANDLE:
        return "session", HANDLE
    if conv_open:
        return "conv", a.session
    return "missing", a.session


def may_nack(body: Dict[str, Any], from_path: Optional[str]) -> bool:
    """A frame may be NACKed only when it is not itself a NACK (any ``session_error``
    key, valid or not), names a valid msg_id and carries a sender-checked session
    address to answer. Never NACK a NACK: two hubs would answer each other forever."""
    return (
        "session_error" not in body
        and isinstance(body.get("msg_id"), str)
        and WIRE_ID_RE.fullmatch(body["msg_id"]) is not None
        and is_session_address(from_path)
    )


class InboundDecision(NamedTuple):
    #: plain | host | session | conv | missing | drop
    kind: str
    body: Dict[str, Any]
    from_path: Optional[str]
    stripped: bool
    reason: str = ""
    nack: bool = False
    #: the conversation name, for kind ``conv`` only
    handle: str = ""


def inbound_step(
    *, peer: str, self_user: str, label: Optional[str], body: Dict[str, Any], conv_open: bool = False
) -> InboundDecision:
    """Everything between "this DM is addressed to us and passed e2e enforcement"
    and delivery: the sender check, then rule 0 for a frame carrying ``to_path``."""
    action, out, from_path, stripped = sender_check(peer, body)
    if action == "drop":
        return InboundDecision("drop", body, None, False, reason=out)
    if "to_path" not in out:
        return InboundDecision("plain", out, from_path, stripped)
    # No files on session frames in v1 (nats_send_file stays agent-to-agent).
    if "file" in out or "file_ref" in out:
        return InboundDecision("drop", out, from_path, stripped, reason="session_file_dropped")
    kind, detail = rule0(out.get("to_path"), self_user=self_user, label=label, conv_open=conv_open)
    if kind == "conv":
        return InboundDecision("conv", out, from_path, stripped, nack=may_nack(out, from_path), handle=detail or "")
    if kind == "drop":
        return InboundDecision("drop", out, from_path, stripped, reason=detail or "")
    if kind == "missing":
        return InboundDecision(
            "missing", out, from_path, stripped, reason="session_target_missing", nack=may_nack(out, from_path)
        )
    return InboundDecision(kind, out, from_path, stripped)


def build_nack(*, self_user: str, to_path: str, failed_msg_id: str, error: str, msg_id: str, ts: str) -> Dict[str, Any]:
    """A plugin-generated NACK: ``in_reply_to`` the failed msg_id, ``to_path`` its
    sender-checked ``from_path``, ``session_error``, and never a ``from_path``."""
    a = parse_address(to_path)
    return {
        "v": 1,
        "type": "dm",
        "ts": ts,
        "from": self_user,
        "to": a.agent if a is not None else self_user,
        "topic": SESSION_TOPIC,
        "dataschema": "dm.v1",
        "content_type": "text/plain",
        "msg_id": msg_id,
        "in_reply_to": failed_msg_id,
        "to_path": to_path,
        "session_error": error if error in SESSION_ERRORS else "unknown_session",
        "text": (
            f"session message {failed_msg_id} was not delivered ({error}); check nats_directory for the current address"
        ),
    }


NACK_PER_PATH_S = 10.0
NACK_WINDOW_S = 10.0
NACK_PER_AGENT = 4
NACK_MAX_PATHS_PER_AGENT = 16
NACK_MAX_AGENTS = 256


class NackLimiter:
    """At most one NACK per ``from_path`` per 10 s and ``per_agent`` per sender agent
    per 10 s, so a peer rotating from_paths cannot make us NACK at line rate.

    Bounded: 16 from_paths per agent (its own oldest go first) and 256 agents
    (least recently seen first). The key is the ACL-authentic sender agent, so one
    agent can only evict its own paths.
    """

    def __init__(
        self,
        *,
        per_path_s: float = NACK_PER_PATH_S,
        window_s: float = NACK_WINDOW_S,
        per_agent: int = NACK_PER_AGENT,
        max_paths_per_agent: int = NACK_MAX_PATHS_PER_AGENT,
        max_agents: int = NACK_MAX_AGENTS,
    ) -> None:
        self._per_path_s = per_path_s
        self._window_s = window_s
        self._per_agent = per_agent
        self._max_paths = max_paths_per_agent
        self._max_agents = max_agents
        self._agents: "OrderedDict[str, Tuple[OrderedDict[str, float], List[float]]]" = OrderedDict()

    def allow(self, agent: str, from_path: str, now: float) -> bool:
        entry = self._agents.pop(agent, None)
        if entry is None:
            entry = (OrderedDict(), [])
        self._agents[agent] = entry
        while len(self._agents) > self._max_agents:
            self._agents.popitem(last=False)
        paths, window = entry
        window[:] = [t for t in window if now - t < self._window_s]
        last = paths.get(from_path)
        if last is not None and now - last < self._per_path_s:
            return False
        if len(window) >= self._per_agent:
            return False
        window.append(now)
        paths.pop(from_path, None)
        paths[from_path] = now
        while len(paths) > self._max_paths:
            paths.popitem(last=False)
        return True

    def stats(self) -> Dict[str, int]:
        return {
            "agents": len(self._agents),
            "max_paths_per_agent": max((len(p) for p, _w in self._agents.values()), default=0),
        }
