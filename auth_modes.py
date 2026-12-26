"""The NATS auth modes, one resolver per ``extra.auth`` value.

Each resolver takes ``(extra, identity, user, deps)`` and returns
``(password, token_source)``; exactly one of the two is set. Missing or unsafe
config raises ValueError naming the key, which the adapter reports as
``bad_config``. ``identity`` is the adapter's ``_ProfileIdentity``: every
"env" read goes through it.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, NamedTuple, Optional


class Deps(NamedTuple):
    """The classes the adapter imported; None when a module is not importable."""

    token_source: Any
    vault_reader: Any
    file_token_source: Any
    command_renewer: Any = None
    password_file: str = ""  # KEY=value file read when NATS_PASS is unset


def _authentik(extra: dict, identity: Any, user: str, deps: Deps) -> "tuple[Optional[str], Any]":
    password_source = (
        str(identity.get("NATS_AUTHENTIK_PASSWORD_SOURCE") or extra.get("authentik_password_source") or "file")
        .strip()
        .lower()
    )
    if password_source not in ("file", "vault"):
        raise ValueError(f"unknown authentik_password_source: {password_source!r} (expected 'file' or 'vault')")
    required = ("authentik_token_url", "authentik_client_id", "authentik_username")
    if password_source == "file":
        required += ("authentik_password_file",)
    missing = [key for key in required if not extra.get(key)]
    if missing:
        raise ValueError("auth=authentik requires config keys: " + ", ".join(missing) + " (no NATS_PASS)")
    # Fail closed on identity: the static default user is for legacy
    # hosts; under authentik it would silently buy the wrong inbox
    # prefix and the wrong per-user routes.
    if not (identity.get("NATS_USER") or extra.get("user")):
        raise ValueError("auth=authentik requires an explicit 'user' — it sets the _INBOX prefix and routes")
    bot_username, main_username = f"nats-{user}", str(user)
    if str(user).startswith("nats-"):
        if str(extra["authentik_username"]) != bot_username:
            raise ValueError(
                f"authentik_username must match user: expected {bot_username!r} (legacy bus bot; "
                f"a user named nats-* has no main-account form), got {str(extra['authentik_username'])!r}"
            )
    elif str(extra["authentik_username"]) not in (bot_username, main_username):
        raise ValueError(
            f"authentik_username must match user: expected {bot_username!r} (legacy bus bot) "
            f"or {main_username!r} (main service account), got {str(extra['authentik_username'])!r}"
        )
    # The token form carries the app password: https or nothing. (The
    # real TokenSource guards again; checked here so bad config fails
    # at connect time as bad_config, naming the key.)
    if not str(extra["authentik_token_url"]).startswith("https://"):
        raise ValueError("auth=authentik authentik_token_url must start with https://")
    if deps.token_source is None:
        raise ValueError("auth=authentik requested but auth_authentik.py is not importable")
    if password_source == "vault":
        if deps.vault_reader is None:
            raise ValueError("authentik_password_source=vault but auth_authentik.py is not importable")
        reader = deps.vault_reader(
            str(user),
            username=str(extra["authentik_username"]),
            path=extra.get("authentik_password_vault_path") or None,
            # another owner's secrets manager may already have its own kv/ mount
            mount=extra.get("vault_kv_mount") or None,
            env_file=identity.home / ".env",
            environ=identity.environ(),
        )
        token_source = deps.token_source(
            str(extra["authentik_token_url"]),
            str(extra["authentik_client_id"]),
            str(extra["authentik_username"]),
            None,
            password_reader=reader.read,
        )
        return None, token_source
    token_source = deps.token_source(
        str(extra["authentik_token_url"]),
        str(extra["authentik_client_id"]),
        str(extra["authentik_username"]),
        Path(str(extra["authentik_password_file"])),
    )
    return None, token_source


def _token_file(extra: dict, identity: Any, user: str, deps: Deps) -> "tuple[Optional[str], Any]":
    path = extra.get("token_file")
    if not path:
        raise ValueError("auth=token_file requires config key: token_file")
    # Same reason as authentik: the default user would claim another inbox.
    if not (identity.get("NATS_USER") or extra.get("user")):
        raise ValueError("auth=token_file requires an explicit 'user' — it sets the _INBOX prefix and routes")
    if deps.file_token_source is None:
        raise ValueError("auth=token_file requested but token_file.py is not importable")
    command = extra.get("renew_command")
    if command is None:
        return None, deps.file_token_source(str(path), agent=str(user))
    if not (isinstance(command, list) and command and all(isinstance(word, str) and word for word in command)):
        raise ValueError(
            "renew_command must be a list of words, e.g. [agent-login, messaging, --agent, x, --refresh-only]"
        )
    if deps.command_renewer is None:
        raise ValueError("renew_command is set but this token_file.py cannot run it")
    return None, deps.file_token_source(str(path), agent=str(user), renewer=deps.command_renewer(command))


def _static(extra: dict, identity: Any, user: str, deps: Deps) -> "tuple[Optional[str], Any]":
    password = identity.get("NATS_PASS")
    if password is None and not identity.secondary and deps.password_file:
        # the default profile only: the file holds the launch host's identity
        env_file = os.path.expanduser(deps.password_file)
        if os.path.exists(env_file):
            for line in open(env_file):
                if line.startswith("NATS_PASS="):
                    password = line.strip().split("=", 1)[1]
                    break
    if password is None:
        raise ValueError("NATS_PASS not set in env or config")
    return password, None


AUTH_MODES = {"static": _static, "authentik": _authentik, "token_file": _token_file}


def resolve(auth: str, extra: dict, identity: Any, user: str, deps: Deps) -> "tuple[Optional[str], Any]":
    resolver = AUTH_MODES.get(auth)
    if resolver is None:
        usable = (m for m in AUTH_MODES if m != "authentik" or deps.token_source is not None)
        expected = ", ".join(repr(mode) for mode in usable)
        raise ValueError(f"unknown auth mode: {auth!r} (expected one of {expected})")
    # A leftover key would read as "this host uses the file" when it does not.
    if extra.get("renew_command") is not None and auth != "token_file":
        raise ValueError(f"renew_command is set but auth is {auth!r}; it only goes with auth: token_file")
    if extra.get("token_file") and auth != "token_file":
        raise ValueError(f"token_file is set but auth is {auth!r}; set auth: token_file or remove it")
    return resolver(extra, identity, user, deps)
