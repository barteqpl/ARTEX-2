# ARTEX per-task sandbox

The sandbox separates the privileged **panel** (`artex`, holding
PostgreSQL credentials, `jwt.key`, `secret.key`, `config.json`, and LLM keys)
from disposable per-task **worker** containers (`artex-worker:local`).

## Components

1. **`artex` (panel)**: API, UI, DB-only tools (`report_finding`, `insert_assets`,
   `record_fact`). Never mounts `/var/run/docker.sock` and never executes agent
   commands locally when `ARTEX_SANDBOX=required` (default).
2. **`artex-runner` (`:8789` on internal `runner-net`)**: The **only** service
   mounting `/var/run/docker.sock`. Requires `Authorization: Bearer $ARTEX_RUNNER_TOKEN`
   on every endpoint including `GET /v1/health`. Creates and tracks one worker +
   one egress proxy per task by Docker label (`artex.task=<id>`).
3. **`artex-worker-<id>` (`artex-worker:local`)**: Runs as `30002:30002` (the panel's tool user, so the file tools and the worker share `data/tasks/<id>`),
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`,
   `--pids-limit 512`, `--memory 2g`, `--cpus 2`, bounded `tmpfs` on `/tmp` and
   `/home/exec`, mounted **only** with `/app/data/tasks/<id>:/workspace:rw`, and
   attached **only** to the per-task `internal: true` network `artex-task-<id>`.
4. **`artex-egress-<id>` (`artex-egress-proxy:local`)**: Attached to
   `artex-task-<id>` and `egress-net`. Enforces the task's domain suffix and CIDR
   allowlists (deny by default, blocking RFC1918, loopback, link-local, metadata
   endpoints `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`,
   and IPv6 unless explicitly in `ARTEX_SCOPE_CIDRS`) on both HTTP/HTTPS CONNECT
   (`:3128`) and SOCKS5 (`:1080`) with DNS pinning (no rebinding window). Logs
   one JSON line per connection to `/app/data/egress-audit/<id>/egress.jsonl` and stdout.

## Scratch space and storage layout

Every location a tool can write must have a bound, so that one scan cannot fill the Docker
storage shared by all containers on the host (issue 175).

| Mode | Location | Bound |
|---|---|---|
| `required` | worker `/tmp`, `/home/exec` | tmpfs 512m / 128m |
| `required` | worker `/workspace` (`data/tasks/<id>`) | the data volume |
| `off` | panel `/tmp` | tmpfs `ARTEX_TMP_SIZE` (default 1g) |
| `off` | panel `/run/artex-tmp` (server TMPDIR) | tmpfs `ARTEX_SERVER_TMP_SIZE` (default 256m) |
| `off` | task workspace `/app/data/tasks/<id>` | the data volume |
| `off` | tool home `/home/artex-tool` (HOME, pip/npm caches, bbot config) | container overlay, not bounded |

Large scratch output (downloads, and bbot scans in `off` mode) goes to the task workspace on the data
volume: the bbot-recon skill runs with `TMPDIR` and `-o` under `/app/data/tasks/<id>`. The worker image has no
bbot (see "Tool profiles"), so a bbot scan runs only in `off` mode. The tool home in `off`
mode is in the overlay layer (it holds the preinstalled bbot tools), so keep Docker's storage on
its own filesystem, separate from the database volume.

### Tool profiles: panel image and worker image

The two images are separate profiles and are not meant to match. Where a command runs decides which tools it finds:
in `required` mode (the default) agent commands run in the worker, in `off` mode on the panel.

| Tool | Panel image (`Dockerfile`) | Worker image (`Dockerfile.worker`) |
|---|---|---|
| bash, ca-certificates, curl, dig/nslookup (`dnsutils`), git (HTTPS remotes), ping, jq, netcat, nmap, python3, perl, ps | yes | yes |
| ripgrep, wget, vim, unzip, whois, telnet, Node.js and npm | yes | no |
| nuclei, httpx, katana, vulnx, ffuf, dalfox (pinned release binaries), sqlmap | yes | no |
| bbot (venv `/opt/bbot`) with its preinstalled module tools (not jadx, see below), Playwright and Chromium | yes | no |
| `file` (libmagic) | yes | no |
| Removed in v0.9.0m with the build toolchain: binutils (strings, objdump, readelf, nm), lsb_release; java/jadx; the C toolchain with its `-dev` packages (gcc, make, autoconf, automake, libtool, libssl-dev, libpcap0.8-dev) | no | no |
| subfinder | no | no |
| OpenSSH client (`ssh`, `scp`, `sftp`); curl keeps its libssh2 `sftp://`/`scp://` support | no | no |

bbot's `--install-all-deps` pulls in Java (for its `jadx` module) and a C toolchain (to compile massdns, masscan and
medusa). The panel build removes them again after the install, as the tools base `slim` variant does (#747): the
compiled tools and every library they load stay, and the removed package names are listed in
`/usr/share/artex/panel-removed-packages.txt` inside the image. `file` and its libmagic are kept on purpose; binutils
(strings, objdump, readelf, nm) and lsb_release go with the toolchain. bbot's `jadx` module therefore has no binary in the
panel image, and nothing installs Java again at run time: scans run with `--no-deps`, and bbot's core-dependency
check finds its marker in the tool home. Java, jadx and the toolchain are in the `full` variant of the tools base
image (`docker/base/Dockerfile`).

The worker stays minimal on purpose. A skill or prompt that names a tool from the panel column cannot run it in
a `required`-mode task. subfinder is shipped in neither image: the only release (v2.17.0) carries known advisories
and no fixed release exists, so it is back only after a fixed, verified version is pinned.
Neither image ships the OpenSSH client binaries (`ssh`, `scp`, `sftp`, `ssh-keyscan`; #748): `openssh-client`
carried a client-side CRITICAL (CVE-2026-60002) with no bookworm fix, and nothing shipped uses it. git uses HTTPS
remotes; an `ssh://` or `git@host:` remote fails in both images. curl (and nmap) still link libssh2, so
`curl sftp://` and `curl scp://` remain available as curl protocols. The worker build fails if a package brings
`openssh-client` or one of those binaries back.

### Disk-pressure guard

A statfs check covers the container root `/` and the data volume (`ARTEX_WORKSPACE_ROOT`, default
`/app/data`). A path is at a level when its free space is below the percentage **or** below the GiB value:

| Env | Default | Effect |
|---|---|---|
| `ARTEX_DISK_WARN_PCT` / `ARTEX_DISK_WARN_FREE_GIB` | `10` / `5` | warn: logged before a heavy tool, `/api/health` degraded |
| `ARTEX_DISK_REFUSE_PCT` / `ARTEX_DISK_REFUSE_FREE_GIB` | `5` / `2` | refuse: heavy tools return a tool error, `/api/health` degraded |

`0` disables a criterion; an unparsable value keeps the default.

- `/api/health` keeps `ok: true` and HTTP 200 (liveness never fails on disk space). Under a warn or
  refuse level it adds `"status": "degraded"` and a `disk` object with `state` (`ok`/`warn`/`critical`) and, per
  path, `total_bytes`, `free_bytes` and `free_pct`.
- With `ARTEX_SANDBOX=off`, a Bash call that starts a heavy tool (`bbot`, `playwright`, chromium/chrome/firefox,
  `wget`, `aria2c`, `yt-dlp`, `git clone`, `docker pull`, `curl -O/-o`) is refused under the refuse level and
  logged under the warn level. The match is by command text, so it is a guard against accidents, not a security boundary.
  `required` mode is already bounded by the worker tmpfs and is not gated.
- The check fails open: if statfs errors (or the path does not exist), that path is skipped and nothing is blocked.

## Running with the sandbox

The runner, worker and proxy are part of `docker-compose.yml` and
`docker-compose.ghcr.yml`. `install.sh` and `update.sh` generate
`ARTEX_RUNNER_TOKEN` and build the three images:

```bash
./install.sh   # first install
./update.sh    # existing checkout
```

Manual, from a source checkout (put `ARTEX_RUNNER_TOKEN` in `.env` once):

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

The three services are defined in `docker-compose.yml`; there is no overlay file.

## `ARTEX_SANDBOX=required` is the default

`ARTEX_SANDBOX` defaults to **`required`**. If
`artex-runner` is unavailable, ARTEX refuses to start new tasks and pauses
running tasks rather than falling back to local execution on the panel.

To opt out explicitly in development (degraded mode — logs a prominent startup
warning banner and records `sandbox=off` in every task event log):

```bash
ARTEX_SANDBOX=off
```

## What `required` mode refuses on the panel

Everything that would run an agent-controlled process, or connect out, from the
panel process instead of the task's container is routed, gated or refused:

| Path | In `required` mode |
|---|---|
| `Bash`, command custom tools | run in the task's worker container; with no task context (chat, triggered runs, sub-agents) they fail, never run locally |
| `WebFetch`, `http` custom tools | the task's egress policy applies to the URL, every redirect hop and every connection (pinned IP) |
| `script` custom tools (Python) | refused: the interpreter would run on the panel |
| stdio MCP servers, including the seeded Playwright `browser` MCP | refused: no browser tool in this mode (remote MCP transports work) |
| interactive shell tools (`shell_*`) | not offered |

If the runner is unreachable, new tasks are refused and running tasks are paused
and their containers killed; there is no local fallback. Pausing or deleting a task
kills its worker and egress proxy.

## Egress scope

A task's egress allowlist is built from its own scope domains and CIDRs and its
enabled `allow` intercept rules (`exact_domain`, `domain_suffix`, `cidr`, `ip`,
`exact_ip`). **Company assets grant no egress** in this release: upstream freezes a
company's hosts at operator approval (migrations `0019`-`0025` of the upstream
line), and that record is not ported, so live company assets must not let the
planner widen egress by itself. A task that needs a company's hosts needs explicit
scope entries or allow rules. Porting the approval record is a follow-up.

## Egress upstream

`ARTEX_EGRESS_UPSTREAM=socks5://[user:password@]host:port` is optional. ARTEX often runs inside the network it tests;
with this variable it connects to public targets through a SOCKS5 proxy, for example one outside that network. Unset
(the default) means direct connections. It changes the route only. Scope, exclusions, DNS pinning and rate limits are
applied by ARTEX before the connection, and the proxy gets the checked `address:port`, never a name. It is not a scope
layer and not phase 9 of ADR 0018.

| Traffic | Route when the variable is set |
|---|---|
| Active ASM probes to public addresses (port scan, banner, TLS, HTTP), from the panel | upstream |
| Commands in a task's worker to public addresses, through the task's egress proxy | upstream |
| Both of these to an address of a private, loopback, link-local or metadata range that the scope lists | direct |
| Public IPv6 that the scope lists | upstream; the connection fails if the proxy has no IPv6 |
| Commands of agents with `ARTEX_SANDBOX=off` | not used (the panel logs this at start) |
| `WebFetch`, `http` custom tools, web search, remote MCP servers | not used; where the panel has a proxy setting for them, that one applies |
| DNS lookups, ASM provider lookups (CT, RDAP, BGP), LLM calls, notifications | not used |

There is one fixed proxy: no rotation, no second attempt around a block, and no fallback to a direct connection. Targets
see the address of the proxy, so it belongs in the authorization of the test. The placeholder `[scanner egress IPs]` of an ASM
schedule's prompt says so too; the run itself does not record which route it used.

**Results.** Only a complete SOCKS5 answer is evidence about a target: code 0 (connected) and code 5 (refused). A timeout,
a cut or malformed answer and every other code are unknown. An ASM port scan with such a port is partial
(`stopped_early: EGRESS_PROXY`), and the ports known from earlier scans stay. A silent port and a silent proxy look the
same, so through the upstream a host that drops packets is never reported as filtered, and a port that became filtered is
never reported as closed. The proxy must answer code 0 only after it has connected: one that answers at once makes every
port look open.

**Trust.** The operator of the proxy sees the address and port of every connection and the content of unencrypted ones,
and can forge the answers that ASM stores. SOCKS5 encrypts neither the login nor the traffic, so the path to the proxy must
be trusted. Use a login that is valid for this proxy only.

| Place | What is visible there |
|---|---|
| `.env`, `docker compose config` | the full value |
| `artex` container | the full value in `docker inspect`. The panel reads it once and removes it from its environment, so no child process inherits it; tools cannot read the original environment while tool isolation is on (`docs/tool-isolation.md`) |
| `artex-runner` container | the full value, in `docker inspect` and in the environment of the runner, which holds the Docker socket and is therefore trusted as root |
| `artex-egress-<id>` containers | the full value, in `docker inspect` and in the environment of the proxy process |
| `artex-worker-<id>` containers | nothing: the variable is not set there, and the errors of the egress proxy name neither the upstream nor the login |
| Logs of the three services | `host:port` of the upstream at start, never the login |

The panel (ASM) and the runner (workers) read the variable separately. `docker-compose.yml` gives both the same value; a
compose override can give each its own proxy and login, or leave one direct:

```yaml
services:
  artex:
    environment:
      ARTEX_EGRESS_UPSTREAM: ${ASM_UPSTREAM:-}
  artex-runner:
    environment:
      ARTEX_EGRESS_UPSTREAM: ${WORKER_UPSTREAM:-}
```

**Start and change.** The panel, the runner and each egress proxy check the value at start and exit when it is not valid.
The value is read once, so a change needs `docker compose up -d artex artex-runner`. After its restart the runner replaces
the egress proxy of a task at the task's first command, so no new command uses the old route. A command that still runs
from before the restart keeps the old route until then. To change the route without such a mix:

1. Pause the running tasks (this ends their commands) and wait for ASM runs to end.
2. Change `.env` and run `docker compose up -d artex artex-runner`.
3. Check the line `via upstream socks5 host:port` in the logs of both services (no such line means direct), then resume the
   tasks.

A version of ARTEX without this option ignores the variable and connects directly. Before a downgrade, pause the schedules
and tasks that rely on the proxy: targets would see the address of this server.

`example-deployment/` has no runner. There the variable covers the ASM probes only.

## Known limits

- `ARTEX_SANDBOX=off` keeps the panel-side exposure (tools run in the panel container).
- The panel's own database tools, the file tools and the file manager still run on the panel
  (tool isolation `artex-tool` applies there), not in the worker.
- **File tools are confined to the task directory.** `Read`, `Write`, `Edit`, `LS`, `Glob` and `Grep` run on the
  panel as the tool user, which owns every `data/tasks/<id>`, and the worker writes the task directory, so a worker
  can plant a link into another task. In `required` mode the helper therefore restricts itself with Landlock to
  the task directory (read and write below it, read and execute of the system paths) before the tool runs, and a
  link that leads out is refused when it is followed. This needs a kernel with Landlock (Linux 5.13+, `landlock`
  in the active LSMs) and tool isolation; without isolation the file tools refuse. A host without Landlock can set
  `ARTEX_SANDBOX_FILETOOLS_UNCONFINED=1` to accept the bridge between tasks. Chat and other sessions that carry no
  task sandbox context are not confined.
- A proxy configured on an `http` custom tool must itself be inside the task scope.
