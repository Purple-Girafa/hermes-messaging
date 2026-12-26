"""Every open local chat in this profile gets a short opaque handle at open and keeps
it until it closes. Handles are the session segment of the chat's NATS address:
`<agent>/<label>/<handle>`, with `main` reserved for the owner's Telegram chat.

Once a chat has a Hermes title it is also listed under a READABLE handle made from
that title; the opaque handle and every earlier name stay addresses (aliases) of the
same chat until it closes, so a sender holding an old address is never broken.

This module holds no messages. A peer frame addressed to a handle is delivered as
an ordinary input turn in that chat by the adapter, wrapped in a NATS envelope so
the model can tell NATS input from the human.

The adapter may call this from the event loop and from the lifecycle hooks, which
core runs on executor threads, so every mutation is under one lock.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import threading
import time
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

HANDLE_PREFIX = "chat-"
#: Reserved for the owner's live chat: never a local chat's name, not even with a suffix.
RESERVED_HANDLE = "main"
#: Longest session segment the address grammar allows (session_messaging.SESSION_RE).
MAX_HANDLE = 32
#: Title sources that name a chat: a model-written title or one the user set. A
#: "derived" title is inherited from a parent chat and names that one, not this.
TITLE_SOURCES = ("llm", "user")
MAX_OPEN = 32
#: A digest that is already taken is redrawn this many times before the chat is left unlisted.
MAX_MINT_TRIES = 8
#: Names tried for one title before the chat keeps the handle it has.
MAX_NAME_TRIES = 1000
#: Names of closed chats are kept out of circulation for the life of the process,
#: bounded: the oldest released names go first past this cap (and with them the
#: guarantee — see ``LocalSessions``).
MAX_CLOSED_NAMES = 4096

_SEP = re.compile(r"[^a-z0-9]+")
_RESERVED = object()  # a name held by something that is not a chat (a live conversation)


class HandleUnavailable(LookupError):
    """The handle is unknown or its chat is closed: refuse, never fall back."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def display_title(title: Any) -> str:
    """A title as the list shows it: one line, whitespace collapsed, empty when there is none."""
    if not isinstance(title, str):
        return ""
    return " ".join(title.split())


def readable_handle(title: str, taken: Mapping[str, Any], owner: Any = None) -> str:
    """The session name a title gives a chat, or ``""`` when it gives none.

    Lowercase letters, digits and hyphens, at most ``MAX_HANDLE`` characters, always
    matching the session name grammar. A name that is taken by any other live chat
    (its handle or one of its aliases) takes a short numeric suffix. ``main`` is
    treated as taken. ``taken`` may also hold names this chat must not shadow
    (live peer-opened conversations, passed in by the adapter, which is the only
    side that can see them). A title that leaves nothing but the reserved ``chat-``
    prefix (kept for chats without a title) or nothing at all gives no readable
    handle: the chat keeps its opaque one.
    """
    text = unicodedata.normalize("NFKD", title)
    text = "".join(ch for ch in text if not unicodedata.combining(ch)).lower()
    slug = "-".join(part for part in _SEP.split(text) if part)[:MAX_HANDLE].rstrip("-")
    if not slug or slug.startswith(HANDLE_PREFIX):
        return ""
    for n in range(1, MAX_NAME_TRIES):  # the bare slug first; a clash takes -2, -3, ...
        suffix = "" if n == 1 else "-%d" % n
        name = slug[: MAX_HANDLE - len(suffix)].rstrip("-") + suffix
        if name != RESERVED_HANDLE and not name.startswith(HANDLE_PREFIX):
            if name not in taken or taken[name] is owner:
                return name
    return ""


@dataclass(eq=False)
class Chat:
    handle: str  # the chat's address today: readable once it has a title, else opaque
    session_id: str
    session_key: str
    opened: float
    title: str = ""
    opaque: str = ""  # the chat- handle minted at open: an address for as long as the chat is open
    aliases: List[str] = field(default_factory=list)  # every earlier address of this chat

    def __post_init__(self) -> None:
        if not self.opaque:
            self.opaque = self.handle

    def names(self) -> List[str]:
        return [self.handle, self.opaque, *self.aliases]


class LocalSessions:
    """Open chats of this profile: name -> chat, minted at open.

    Every live name of a chat (its handle, its opaque handle, its aliases) is a key,
    so lookup by any of them resolves to that one chat. A chat is also found by its
    session key or its session id. The session id is what the close hooks carry; they
    do not promise a bound session key.
    """

    def __init__(
        self, max_open: int = MAX_OPEN, secret: Optional[bytes] = None, max_closed: int = MAX_CLOSED_NAMES
    ) -> None:
        self._max = max_open
        self._max_closed = max_closed
        self._secret = secret or os.urandom(32)
        self._lock = threading.RLock()
        self._by_handle: Dict[str, Chat] = {}
        self._by_key: Dict[str, Chat] = {}
        self._by_sid: Dict[str, Chat] = {}
        #: Names of closed chats, oldest released first: never reissued to another
        # chat while kept here (oldest go first past ``MAX_CLOSED_NAMES``).
        self._closed: "OrderedDict[str, None]" = OrderedDict()

    def mint(self, session_key: str, session_id: str = "", now: Optional[float] = None) -> str:
        """The chat's handle for this incarnation (memoized while it is open)."""
        if not session_key:
            raise HandleUnavailable("no_session_key")
        with self._lock:
            existing = self._by_key.get(session_key)
            if existing is not None:
                if session_id:
                    self._remember_id(existing, session_id)
                return existing.handle
            if len(self._by_key) >= self._max:
                raise HandleUnavailable("registry_full")
            handle = self._free_handle(session_key)
            chat = Chat(handle=handle, session_id=session_id or "", session_key=session_key, opened=now or time.time())
            self._by_handle[handle] = chat
            self._by_key[session_key] = chat
            if session_id:
                self._by_sid[session_id] = chat
            return handle

    def close(self, session_key: str) -> Optional[str]:
        """Drop the chat's names by its session key: its old addresses stop resolving at once."""
        with self._lock:
            chat = self._by_key.pop(session_key or "", None)
            if chat is None:
                return None
            self._drop(chat)
            return chat.handle

    def close_id(self, session_id: str) -> Optional[str]:
        """Drop the chat's names by its session id (what the close hooks carry)."""
        with self._lock:
            chat = self._by_sid.pop(session_id or "", None)
            if chat is None:
                return None
            self._drop(chat)
            return chat.handle

    def handles(self) -> List[str]:
        """The address each open chat is listed under, sorted."""
        with self._lock:
            return sorted(chat.handle for chat in self._by_key.values())

    def chats(self) -> List[Chat]:
        """Every open chat, by its listed address."""
        with self._lock:
            return sorted(self._by_key.values(), key=lambda chat: chat.handle)

    def has(self, handle: str) -> bool:
        """Registry membership: the only thing that makes a session name a local chat."""
        with self._lock:
            return bool(handle) and handle in self._by_handle

    def was_closed(self, name: str) -> bool:
        """Whether ``name`` was one of this process's chat addresses and its chat has
        closed: the address is refused (like any unknown handle) and never reissued
        to another chat while retained."""
        with self._lock:
            return bool(name) and name in self._closed

    def closed_names(self) -> List[str]:
        """The retained names of closed chats, oldest released first."""
        with self._lock:
            return list(self._closed)

    def handle_for(self, session_key: str) -> str:
        """The handle already minted for this session key, or ``""``. Never mints."""
        with self._lock:
            chat = self._by_key.get(session_key or "")
            return chat.handle if chat is not None else ""

    def chat(self, handle: str) -> Chat:
        with self._lock:
            chat = self._by_handle.get(handle or "")
        if chat is None:
            raise HandleUnavailable("unknown_handle")
        return chat

    def resolve(self, handle: str) -> str:
        """The session key behind a live handle."""
        return self.chat(handle).session_key

    def session_ids(self) -> Dict[str, str]:
        """session id -> session key, for the chats that carry one: what the adapter reads titles by."""
        with self._lock:
            return {chat.session_id: chat.session_key for chat in self._by_key.values() if chat.session_id}

    def set_title(self, session_key: str, title: Any, reserved: Any = ()) -> str:
        """Record the chat's Hermes title and rename it to the handle that title gives.

        Returns the chat's address after the call (``""`` for a chat that is not open).
        A first title renames the chat to its readable handle; a later one renames it
        again and the earlier names stay aliases. An empty title puts an untitled
        chat back on its opaque handle. A title that gives no readable handle leaves
        the address unchanged; the title itself is still shown. ``reserved`` are names
        the chat must not shadow even though they are not local chats: live
        peer-opened conversations, which only the adapter can see. The names of
        closed chats are taken the same way: retired for the life of the process,
        never issued to another chat.
        """
        with self._lock:
            chat = self._by_key.get(session_key or "")
            if chat is None:
                return ""
            title = display_title(title)
            if title == chat.title:
                return chat.handle
            chat.title = title
            if not title:
                return self._rename(chat, chat.opaque)
            taken: Dict[str, Any] = dict(self._by_handle)
            for name in self._closed:  # a closed chat's name stays out of circulation
                taken.setdefault(name, _RESERVED)
            for name in reserved:
                taken.setdefault(name, _RESERVED)  # never this chat: always a clash
            return self._rename(chat, readable_handle(title, taken, chat))

    # -- internals --------------------------------------------------------
    def _rename(self, chat: Chat, new: str) -> str:
        """Make ``new`` the chat's address; the old one stays an alias."""
        if not new or new == chat.handle:
            return chat.handle
        chat.aliases.append(chat.handle)
        if new in chat.aliases:  # a title come back: its own earlier name is reused, not suffixed
            chat.aliases.remove(new)
        chat.handle = new
        self._by_handle[new] = chat
        return new

    def _free_handle(self, session_key: str) -> str:
        for _ in range(MAX_MINT_TRIES):
            nonce = os.urandom(8).hex()
            digest = hmac.new(self._secret, f"{session_key}:{nonce}".encode(), hashlib.sha256).hexdigest()[:8]
            handle = HANDLE_PREFIX + digest
            if handle not in self._by_handle and handle not in self._closed:
                return handle
        raise HandleUnavailable("handle_collision")

    def _remember_id(self, chat: Chat, session_id: str) -> None:
        if chat.session_id and chat.session_id != session_id:
            self._by_sid.pop(chat.session_id, None)
        chat.session_id = session_id
        self._by_sid[session_id] = chat

    def _drop(self, chat: Chat) -> None:
        self._by_key.pop(chat.session_key, None)
        if chat.session_id:
            self._by_sid.pop(chat.session_id, None)
        names = chat.names()
        for name in names:
            if self._by_handle.get(name) is chat:
                del self._by_handle[name]
        self._retire(names)

    def _retire(self, names: List[str]) -> None:
        """A closed chat's names leave circulation: never reissued to another chat
        while retained. The oldest released go first past the cap, and with them
        that name may be issued again (bounded memory: the guarantee is not forever)."""
        for name in names:
            if name in self._closed:
                self._closed.move_to_end(name)
            else:
                self._closed[name] = None
        while len(self._closed) > self._max_closed:
            self._closed.popitem(last=False)
