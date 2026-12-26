"""Mirror of Hermes core's authorization of a keyed plugin injection.

    gateway/run_plugin_injection.py  _dispatch_plugin_message_injection
      -> _plugin_injection_authorized(source)
      -> _is_user_authorized_for_source(source, allow_adapter_delegation=False)
    gateway/authz_mixin.py  _principal_authorized
      local platform        -> its own authority (not here)
      webhook / trusted_inbound platform -> True
      _chat_scoped_grant    -> relay (delegation only, so never here), group chat
                               allowlists, allow_bots for a bot sender
      ``if not user_id: return False``   <- before pairing and every allowlist

This module answers only that definite case. Every other shape (a group chat, a bot, a
plugin platform that may be ``trusted_inbound``, a relay-delivered source that core
re-pins, an unreadable store) is "cannot tell" and the plugin attempts injection as
before: a false refusal would mass-fallback healthy live delivery. Stdlib only.

Known residual: with ``multiplex_profiles`` on and a relay fronting the
platform, core's ``_restored_source`` may rebuild the source from the verified relay
payload instead of the stored origin (session_native_recovery_routes), which can carry
a user_id the stored origin lacks. This module cannot see that, so such a route would
be refused here although core admits it. The failure is visible, not silent: the DM
takes fallback_mode and notice fires. No fleet gateway runs a relay today.
``is_bot`` and ``delivered_via_upstream_relay`` are not persisted by
SessionSource.to_dict today; their exclusions only guard a future shape.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Optional

# Core-shipped messaging platforms whose senders are humans identified by user_id. A
# non-bundled plugin cannot register one of these with trusted_inbound
# (hermes_cli/plugins_context.py refuses it), so none of them waives the user_id check.
CORE_USER_ID_PLATFORMS = frozenset({"telegram", "discord", "slack", "whatsapp", "signal", "matrix"})
# authz_mixin._GROUP_CHAT_TYPES: chat-scoped grants that admit a source with no user_id.
GROUP_CHAT_TYPES = frozenset({"group", "forum", "channel"})
# _durable_origin: state.db holds no routing index for this home; consult sessions.json.
_NO_INDEX = object()


def origin_denied_by_core_authz(origin: Any) -> bool:
    """True only when core's ``_principal_authorized`` definitely denies ``origin``."""
    if not isinstance(origin, dict):
        return False
    if str(origin.get("platform") or "").strip().lower() not in CORE_USER_ID_PLATFORMS:
        return False
    if str(origin.get("chat_type") or "").strip().lower() in GROUP_CHAT_TYPES:
        return False
    if origin.get("is_bot") or origin.get("delivered_via_upstream_relay"):
        return False
    return not origin.get("user_id")


def owner_origin(origin: Any) -> Optional[Dict[str, Any]]:
    """For a stored Telegram private-chat route that core would deny for an empty user_id: the
    origin to inject through core's plugin-origin path instead, else None.

    A Telegram private chat's id IS its user's id, so the owner is the chat id. Core authorizes a
    plugin-supplied origin against today's allowlists (never the stored route), targets the same
    session key, and refuses a chat with no committed human message synchronously, so this can
    only continue a chat an authorized human already uses; it widens nothing. ``profile`` is
    dropped: core accepts only the plugin's own profile and fills it in.
    """
    if not origin_denied_by_core_authz(origin):
        return None
    if str(origin.get("platform") or "").strip().lower() != "telegram":
        return None
    chat = str(origin.get("chat_id") or "").strip()
    if not (chat.isascii() and chat.isdigit()) or chat.startswith("0"):
        return None  # negative = group/channel, anything else is not a private chat id
    repaired = {k: v for k, v in origin.items() if k != "profile"}
    repaired["user_id"] = chat
    return repaired


def _durable_origin(home: Path, session_key: str, timeout_s: float) -> Any:
    """The stored origin from state.db: a dict, None (no entry / cannot tell), or
    ``_NO_INDEX`` when state.db holds no routing rows for this home (consult the mirror).
    Same scope rule as the adapter's ``_authority_verdict`` (core _routing_scope)."""
    state_db = home / "state.db"
    if not state_db.exists():
        return _NO_INDEX
    try:
        con = sqlite3.connect(f"file:{state_db}?mode=ro", uri=True, timeout=timeout_s)
    except Exception:
        return None
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "gateway_routing" not in tables:
            return _NO_INDEX
        try:
            scope = str((home / "sessions").resolve())
        except OSError:
            scope = str(home / "sessions")
        if con.execute("SELECT 1 FROM gateway_routing WHERE scope = ? LIMIT 1", (scope,)).fetchone() is None:
            return _NO_INDEX
        row = con.execute(
            "SELECT entry_json FROM gateway_routing WHERE scope = ? AND session_key = ?", (scope, session_key)
        ).fetchone()
        if row is None:
            return None
        entry = json.loads(row[0])
        return entry.get("origin") if isinstance(entry, dict) else None
    except Exception:
        return None
    finally:
        con.close()


def _mirror_origin(home: Path, session_key: str) -> Optional[Dict[str, Any]]:
    try:
        entry = json.loads((home / "sessions" / "sessions.json").read_text(encoding="utf-8")).get(session_key)
    except (OSError, ValueError, AttributeError):
        return None
    origin = entry.get("origin") if isinstance(entry, dict) else None
    return origin if isinstance(origin, dict) else None


def live_route_origin(home: Path, session_key: str, timeout_s: float) -> Optional[Dict[str, Any]]:
    """The origin core will rebuild the injected turn's source from, or None (cannot tell)."""
    if not session_key:
        return None
    origin = _durable_origin(home, session_key, timeout_s)
    if origin is _NO_INDEX:
        return _mirror_origin(home, session_key)
    return origin if isinstance(origin, dict) else None
