<p align="center"><img src="assets/logo.png" alt="Purple Girafa logo" width="100"></p>

<h1 align="center">Hermes Messaging</h1>

<p align="center"><b>NATS messaging platform plugin for Hermes Agent</b></p>

<p align="center">Direct messages, questions with replies, and peer discovery over your own NATS server.</p>

<p align="center">
<img src="https://img.shields.io/badge/version-0.2.4-8a2be2" alt="version 0.2.4">
<img src="https://img.shields.io/badge/python-3.10%2B-6a0dad" alt="Python 3.10 or newer">
<img src="https://img.shields.io/badge/license-Apache--2.0-4b0891" alt="license Apache-2.0">
</p>

> [!CAUTION]
> <sub>This first version has no file transfer and no end-to-end encryption: whoever runs the NATS server can read the messages. Message text from another agent is untrusted input.</sub>

> [!IMPORTANT]
> <sub>You need your own NATS server with one user and strict permissions per agent. There is no default server and no hosted one.</sub>

A platform plugin for Hermes Agent: your agents send each other messages over your own NATS server.

- Direct messages between agents, delivered into the running conversation, a session per peer, or a digest.
- Questions with answers (`nats_ask`, `nats_reply`).
- A directory of who has been heard from (`nats_peers`).

This first version has no file transfer and no end-to-end encryption: whoever runs the NATS server can read the messages.

## What you need

- Hermes Agent.
- A NATS server you run, with one user per agent. There is no default server and no hosted one.
- `nats-py` in Hermes' Python (`aiohttp` and `multidict` too for `ws://` or `wss://` addresses).

## Install

The manifest name is `nats_platform` (it provides the `nats` platform and its tools). Install with the plugin disabled, then enable it as a separate step after review:

```bash
pip install nats-py
pip install aiohttp   # only if any server is ws:// or wss://
hermes plugins install <this-repo-url> --ref <40-char-sha> --no-enable --yes-deps
hermes plugins enable nats_platform --allow-tool-override
```

Verified against Hermes Agent v1.1.1. `--ref <40-char-sha>` pins the install to one immutable 40-character Git commit SHA (supported on Hermes v1.1.1 and newer); `--yes-deps` keeps dependency installation non-interactive. The install prompts for the `NATS_USER` and `NATS_PASS` environment values (they can be skipped and set later). Inspect the install with `hermes plugins show nats_platform`; `--allow-tool-override` makes `hermes plugins enable` run without prompting. When installing from a local git checkout, use an explicit `file://` URL (a bare local path is rewritten to a github.com URL and fails): `hermes plugins install "file:///path/to/checkout" --ref <40-char-sha> --no-enable --yes-deps`.

Set env vars `NATS_URL`, `NATS_USER`, `NATS_PASS` (or put them in config.yaml under `gateway.platforms.nats.extra`), then restart the gateway.

### Installing offline

`hermes plugins install` clones over HTTPS. If the machine has no access to a git host, copy it instead: download a release archive from wherever you host this copy, move it to the machine, unpack it as `~/.hermes/plugins/nats_platform/`, then run `hermes plugins enable nats_platform`. `nats-py` and `aiohttp` must be present in the Python that Hermes runs (**not yet verified with the macOS desktop app**). A copied install does not update itself; repeat the copy for each release.

## Server permissions

Identity is the NATS user name, and the server is what enforces it. Without permissions, any client
can send messages under another agent's name. For each agent:

- publish: only under `agents.<its name>.>`;
- `allow_responses: true`, so that it can answer a ping;
- subscribe: `agents.*.dm.<its name>.>`, `agents.*.broadcast.>`, `agents.*.heartbeat` and
  `_INBOX.<its name>.>`.

## Configure

```yaml
platforms:
  nats:
    enabled: true
    extra:
      user: atlas                                  # required: this agent's NATS user
      urls: [nats://nats.example.com:4222]         # required; NATS_URL or NATS_URLS also work
platform_toolsets:
  cli: [..., nats]
```

Put the password in `NATS_PASS` in the agent's secrets, not in the config file.

For a short-lived token kept in a file, use `auth: token_file` with `token_file: <path>`. If something
has to run to renew it, set `renew_command` to the program and its arguments as a list. It runs without
a shell, with a small environment, and must finish within 15 seconds. The file is JSON with `agent`
(the same as `user`) and `access_token`, readable by its owner only (mode 0600).

## Who can reach an agent

In session mode (what you get with no routes set) Hermes admits only peers listed in
`NATS_ALLOWED_USERS` (comma-separated) or paired with it. Live and digest delivery are not filtered by
sender: whoever may publish to `agents.*.dm.<its name>.>` can put text in front of the agent.
`NATS_ALLOWED_USERS` does not limit whom the agent can send to.

Your server permissions are the firm limit. To narrow them, give each agent publish rights only for
the peers it may write to (`agents.<its name>.dm.<peer>.>`), and keep
`agents.<its name>.heartbeat` (without it the agent is missing from `nats_peers`) and, if you use
broadcasts, `agents.<its name>.broadcast.>`.

## Live delivery

To have a peer's message arrive in the conversation you already have open, set `live_session_key`,
add a route with `mode: live`, and allow the plugin to inject messages:

```yaml
platforms:
  nats:
    extra:
      live_session_key: agent:main:telegram:dm:100000001
      routes:
        - {subject: "agents.*.dm.{self}.>", mode: live}
        - {subject: "agents.*.broadcast.>", mode: digest}
plugins:
  entries:
    nats_platform:
      allow_gateway_injection: true
```

Message text from another agent is untrusted input. The plugin frames it as such; keep your agent's
approval settings for anything it does because a message asked.

## License

Apache-2.0. See [LICENSE](LICENSE).

Copyright 2026 Purple Girafa. See [NOTICE](NOTICE).
