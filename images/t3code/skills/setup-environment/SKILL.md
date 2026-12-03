---
name: setup-environment
description: Explains how this remote T3 Code environment is built (Kubernetes pod, persistent home, network limits, the mcpfwd relay that forwards MCP servers from the user's own computer) and sets up MCP forwarding end to end - the mcpfwd client on the user's computer and the matching MCP entries for the agent CLIs the user works with here.
disable-model-invocation: true
---

# Setup Environment

This environment is a remote T3 Code server that the user reaches from their
own devices through T3 Code's linked environments. The agents here (Claude
Code, Codex, Antigravity) run on the server, not on the user's computer. When
something must happen on the user's computer, such as operating a GUI app or
touching a local file, it goes through **mcpfwd**, which forwards stdio MCP
servers from the user's computer to this pod.

The user invoked this skill, so one of two things is wanted, often both:

- **Understand the environment.** Explain the architecture below in your own
  words, scaled to what was asked. Lead with what it means in practice: what
  persists, what the agents can reach, and how MCP tools from the user's
  computer arrive here. Add the diagram or component details when the user
  wants depth.
- **Get forwarded MCP working.** Usually this comes up because a forwarded
  server is missing. Follow *Setting up MCP forwarding* below.

## Architecture

```
user's computer                          Kubernetes pod (namespace t3code)
┌──────────────────────┐  HTTPS / WSS   ┌──────────────────────────────────────────┐
│ T3 Code app          │──────────────▶ │ t3code container (uid 1000, user dev)     │
│                      │  gateway:      │   t3 serve :3773  ── spawns ──▶ claude,   │
│ mcpfwd client        │  t3.internal.  │                                 codex, agy│
│  ├ exec (built in)   │  lilith-aster  │   agents run `mcpfwd stdio|files ...`     │
│  ├ files (built in)  │  .me           │        │ unix socket /run/mcpfwd/mcpfwd.sock│
│  └ local stdio MCPs  │──────────────▶ │ mcpfwd-relay sidecar :8443                │
└──────────────────────┘  /v1/connect   └──────────────────────────────────────────┘
                          /v1/files/*
```

**One hostname, three backends.** The cluster's front proxy at
`https://t3.internal.lilith-aster.me` sends `/v1/connect` and `/v1/files/*` to
the relay, `/_gw/` to the sign-in gateway (t3gw), and everything else to the
t3 server. Full-page browser loads pass through t3gw first, which sends
browsers without a t3 session to its own pairing page. TLS ends at the front
proxy. The hostname resolves only on the user's internal network.

**Persistence.** Only `/home/dev`, a 16Gi volume, survives a pod restart. It
holds T3 Code's state (`~/.t3`), every agent's configuration and credentials,
and projects. The tools themselves are baked into the image under
`/usr/local` and `/opt`. Work runs as an unprivileged user without `sudo`, so
extra tooling goes into the home directory, for example `~/.local/bin`, a
Python venv, or `npm --prefix`. `/tmp` is scratch space that is wiped on
restart.

**Network.** Outbound traffic can reach the public internet. Cluster-internal
and LAN addresses are blocked, and there is no Kubernetes API access.
Anything on the user's own network is reachable only through forwarded MCP
servers.

**Pairing.** The user pairs devices themselves at
`https://t3.internal.lilith-aster.me/_gw/`, after a Kanidm sign-in (group
`t3code_users`). The page signs the current browser in, or shows a one-time
pairing link, app link and QR code for the T3 Code app. Opening the
environment in a browser without a session lands there automatically. An
administrator can still run `t3 pair` inside the pod.

### How MCP forwarding works

- The **relay** (sidecar) authenticates clients with HTTP basic auth: a user
  name plus a UUID token from its config. That config lives on the
  gateway's own volume, so this container can never read tokens.
  Each user views, copies and rotates their own token at
  `https://t3.internal.lilith-aster.me/_gw/mcpfwd`, and the relay applies
  changes without restarting.
- The **client** runs on the user's computer, keeps one WebSocket open to
  the relay, and reconnects on its own. For each MCP session it starts the
  configured local stdio server, and ends that server's whole process tree
  when the session closes. A newer connection for the same user replaces the
  older one.
- **`mcpfwd list`** (run here) shows which users are connected and which
  servers each one offers.
- **`mcpfwd stdio -wait 30s <user>/<server>`** is how an agent here uses a
  forwarded server: it is a plain stdio MCP command. `-wait` keeps retrying
  while the user's client is offline, instead of failing immediately.
- **`mcpfwd files <user>`** is a separate stdio MCP server provided by this
  side. Its `push_file` and `pull_file` tools stream files between this pod
  and the user's computer over side-channel requests. File bytes never pass
  through MCP messages. It does not overwrite existing files by default, and
  relative paths on the user's side resolve against their home directory.
- `"exec": true` in the client config adds a built-in `exec` server that runs
  shell commands on the user's computer. It is powerful. When it is part of
  the setup, make sure the user knows what it grants.

`MCPFWD_LOCAL` is already set to the relay socket, so the commands above need
no `-local` flag.

## Setting up MCP forwarding

The goal is a working chain: the client is connected, the relay lists the
server, and the agents the user actually uses here have an MCP entry for it.
Find the first broken link and repair from there.

### 1. Diagnose with `mcpfwd list`

- **The command fails because the socket is missing or refused.** The relay
  sidecar is down. It cannot be fixed from inside this container. Tell the
  user that an administrator needs to check the `mcpfwd-relay` container of
  the `t3code` pod.
- **The user is not listed.** Their client is not connected. If they have
  never set it up, or may have rotated the token, start them at
  `https://t3.internal.lilith-aster.me/_gw/mcpfwd`. Go to *Client side*.
- **The user is listed but the server is missing.** It is not in their
  `client.json` `mcpServers`, or the client has not reconnected since the
  change. Go to *Client side*.
- **The server is listed.** The relay side works. Go to *Agent side*.

### 2. Agent side

T3 Code has no MCP registry of its own. It only adds its own `t3-code` server
to sessions. Each agent CLI reads MCP servers from its own user-level config
in the persistent home, so registering a server once per CLI covers every
thread that uses that CLI.

**Agree on the plan with the user before writing anything.** Settle:

- **Agents:** which of `claude`, `codex` and `agy` they plan to use here.
- **Servers:** which forwarded servers to add (from `mcpfwd list`), and
  whether to include `mcpfwd files <user>` for file transfer.
- **Names:** a clear convention such as `<user>-<server>` and `<user>-files`,
  checked against what each CLI already has.

Then register each agreed server with each agreed agent, using user scope:

| Agent | Register | Inspect |
| --- | --- | --- |
| Claude Code | `claude mcp add -s user <name> -- mcpfwd stdio -wait 30s <user>/<server>` | `claude mcp list` |
| Codex | `codex mcp add <name> -- mcpfwd stdio -wait 30s <user>/<server>` | `codex mcp list` |
| Antigravity | `agy mcp add …` (see `agy mcp add --help`), or merge an entry into `~/.gemini/config/mcp_config.json` under `mcpServers` with `command` and `args` | `agy mcp list` |

For the files server the command is `mcpfwd files <user>`. When editing a
config file by hand, merge into what is there and keep the user's existing
servers.

Agents load MCP servers when a session starts. Tell the user that a new
thread, or a restarted one, picks up the change. Then verify by calling a
harmless tool through the new server, for example `tools/list`, or `exec`
with `echo` when exec is enabled.

### 3. Client side

Help the user produce a `client.json` on their own computer:

```json
{
  "server": "https://t3.internal.lilith-aster.me",
  "user": "<relay user name>",
  "token": "<UUID token from the gateway page>",
  "exec": true,
  "mcpServers": {
    "<server>": { "command": "<program>", "args": ["..."] }
  }
}
```

- **Token:** this environment cannot read it, so do not ask the user to
  paste it into the chat. Guide them to
  `https://t3.internal.lilith-aster.me/_gw/mcpfwd` in their browser (Kanidm
  sign-in). That page shows their relay user and token, issues one if they
  have none, and offers a ready `client.json` with the server, user and token
  filled in. Starting from that download is easier than writing the file by
  hand; only `mcpServers` and `exec` are left to decide. Leave the token
  placeholder in anything you write yourself. The same page shows whether
  their client is connected and which servers it offers, which helps confirm
  a fix.
- **`mcpServers`:** uses Claude Code's stdio format. Ask which local tools
  the user wants available here, such as a desktop-automation server or a
  browser, and help write their entries.
- **Optional fields:** `ca` (extra trusted CA, PEM), `proxy`, and `log_dir`
  (stderr of the local servers, useful when a forwarded server fails to
  start).
- **Running it:** `mcpfwd client -config client.json`. Without `-config`,
  it reads `client.json` next to the executable, which suits the Windows
  package. The client binary comes from the mcpfwd project.
  Building `./cmd/mcpfwd` with Go works on any platform, and there is a
  packaged Windows GUI.

Once the client is running, `mcpfwd list` here should show the user with
their servers. Then continue with *Agent side*.
