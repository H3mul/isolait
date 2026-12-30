# Configuration

isolait reads TOML from up to four files. Precedence, highest first:

1. command-line flags
2. what you saved with `--save` in a session (see [Saving a change](#saving-a-change-of-a-running-session)), then your own policy file for the directory you start the session in (see [Your policy for one project](#your-policy-for-one-project))
3. `<workspace>/.isolait/config` (the project's file in that directory), **only if trusted**
4. the profile's `profile.toml` (see [Profiles](#profiles)), with its parent profiles first
5. `$XDG_CONFIG_HOME/isolait/config` (default `~/.config/isolait/config`)
6. built-in defaults

Scalars override; lists extend without duplicates. Unknown keys and malformed values are errors that name the
file and key, and a session does not start on a config error. Only the starting workspace's `.isolait/config`
is read: never sub-directories, never directories added later with `isolait mount`.

## Keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `profile` | string | `default` | Home profile this workspace starts in (must exist; see `--profile`); only in the global config or a trusted workspace config |
| `leader` | string | `ctrl-\` | Leader key: `ctrl-` plus a letter or one of `@ \ ] ^ _`; Escape, Enter, Tab, Backspace, Ctrl-C and Ctrl-D are refused |
| `tools` | list of paths | none | Extra read-only tool roots; clean absolute paths |
| `env` | list of names | none | Host environment variables forwarded into the sandbox |
| `inherit_env` | bool | `false` | Forward the whole host environment (opt-in, discouraged) |
| `inherit_path` | bool | `false` | Add filtered host `PATH` entries to the sandbox `PATH` |
| `guard_files` | list of paths | none | More files and directories of a project to make read-only in the sandbox, relative to its root (see the README, [Files your own tools run](../README.md#files-your-own-tools-run)) |
| `guard_open` | list of paths | none | Guarded paths to leave writable and held folders to let out, exactly as listed by `isolait status` but relative to the project's root. Wins over `guard_files`. Global config and policy file only |
| `ports` | list of ports and ranges | none | Ports of your machine that a session starts with, as `isolait allow port` takes them, such as `[3000, "8000-8010"]`. One that cannot be opened gives a warning. Global config and policy file only |
| `mounts` | list of tables | none | More directories that a session starts with: `path`, and optionally `ro = true` and `as = "name"`, as `isolait mount` takes them. One that cannot be mounted gives a warning. Global config and policy file only |
| `agent_notes` | bool | `true` | Tell Claude Code and OpenCode, through their files under `/etc` in the sandbox, to ask `isolait whoami` before they take a refusal for a bug. Not in a workspace config |
| `agent_requests` | bool | `true` | The agent may ask you, in the session's terminal, for one port, host names, a wider network, one held folder, one file or folder of your machine, or a tool (see the README, [Requests of the agent](../README.md#requests-of-the-agent)). `false`: it can only tell you the command. A workspace config can only say `false` |
| `answer_delay` | string | `"5s"` | How long a question of isolait ignores keys and clicks, so that nothing you are typing answers it: from `1s` to `30s`. Global config only |
| `agent_status` | bool | `true` | The window title that the agent sets is that of your terminal while you are attached, and the process of isolait there is listed under the name of the program that runs in the session. A workspace config can only say `false` |
| `clipboard` | bool | `true` | Programs in the session may put text on your clipboard, shortly after you pressed a key or used the mouse there; they can never read it. A workspace config can only say `false` |
| `snapshots` | string | `auto` | The copy of a git project that each start makes (see the README, [A way back](../README.md#a-way-back)): `auto` saves projects with less git data than `snapshots_auto_limit`, `on` always, `off` never. Global config and policy file only |
| `snapshots_auto_limit` | string | `"2G"` | Up to how much git data `snapshots = "auto"` saves a project; ignored, untracked and Git LFS files do not count (global config only) |
| `docker_sandbox` | string | `per-session` | Whose container engine the agent's `docker` uses: `per-session` gives each session one of its own in gVisor, `off` uses the Docker of this machine, **which gives the agent root on it** ([secret-tools.md](secret-tools.md#containers)). Global config and policy file only |
| `docker_storage` | string | `"20G"` | How much an engine of its own may store, at least `1G`. Never more than half of the free disk; nothing is reserved. Global config and policy file only |
| `allow_userns` | bool | `false` | Allow nested user namespaces inside the sandbox (weakens isolation) |
| `limits.pids` | int | `4096` | Most processes and threads in the whole session (16 to 4194304) |
| `limits.memory` | string | unset | Memory cap for the whole session: a size such as `"8G"` or a percentage such as `"50%"` |
| `limits.cpu` | string | unset | CPU quota for the whole session, e.g. `"200%"` (two cores) |
| `allow_sensitive_link` | list of paths | none | Exact host paths of single files a profile link may copy despite the credential rules; a folder is an error (global config only; see the profile docs) |
| `hints` | bool | `true` | Print a one-line reminder at `start` (and after `profile edit` or `pull`) when a profile's declared part changed since its last push (global config only) |
| `limits.required` | bool | `false` | Fail `start` instead of warning when limits cannot be applied |
| `egress` | string | `tool` | Network level: `tool`, `safe`, `internet` or `lan` (see [Egress](#egress)); `lan` not in a workspace config |
| `egress_allow` | list of entries | none | Destinations allowed on top of the level: host names (`example.com`, `*.example.com`), IPv4 addresses and CIDR ranges (private ones not in a workspace config); no schemes, ports or paths |
| `egress_deny` | list of entries | none | Denied destinations; deny wins over every allow. A denied address or range is refused at every level; a denied name is a barrier only at `tool` and `safe` (see [Egress](#egress)) |
| `egress_allow_wildcards_ok` | list of entries | none | Wildcard entries under user-content platforms that the global config accepts (global config only) |
| `egress_providers` | list of names | `[]` in a workspace or flags; `["anthropic", "openrouter"]` in a new profile | Named endpoint sets the session may reach at level `tool` (extends across tiers; `isolait egress providers` lists them) |
| `egress_tool_providers` | table: command name to list of provider names | none | Overrides the command's provider mapping for that command name, e.g. `aider = ["openrouter"]` (not in a workspace config; replaces the shipped entry for that name) |
| `tool_access` | table: tool name to `ask`, `ask-always`, `no-ask`, `direct` or `off` | none | Which tools with a credential a session starts with (see [secret-tools.md](secret-tools.md)); in a workspace config only `off` |
| `tool_rules.default` | string | `ask` | What `isolait allow tool NAME` and a request of the agent for a known tool mean: `ask`, `ask-always`, `no-ask` or `direct` (global config only) |
| `tool_rules.idle` | string | none | A tool asks again after this time without use, such as `"15m"` (global config only) |
| `tool_rules.max` | string | none: a yes holds until the session ends | A tool asks again after this time at the latest, such as `"8h"` (global config only) |
| `tool_rules.answer` | string | `"60s"` | How long a command waits for your answer, more than `answer_delay` (global config only) |
| `secret_tool` | table: tool name to its definition | `gh`, `kubectl`, `ssh` and `docker` are known | Adds a tool that needs a credential, or changes a known one (global config, or a file for each tool in `tools/` beside it; keys in [secret-tools.md](secret-tools.md)) |
| `egress_provider` | table: provider name to `description` and `hosts` | none | Adds a provider, or extends a shipped one with more hosts (global config only; hosts follow the `egress_allow` grammar, no user-content platforms) |

Example with every key:

```toml
profile = "default"
leader = "ctrl-\\"
tools = ["/opt/toolchain"]
env = ["TERM", "LANG"]
inherit_env = false
inherit_path = false
guard_files = ["scripts/release.sh"]
guard_open = []
ports = [3000]
mounts = [{ path = "/home/me/work/lib", ro = true }]
agent_notes = true
agent_requests = true
answer_delay = "5s"
agent_status = true
clipboard = true
snapshots = "auto"
snapshots_auto_limit = "2G"
docker_sandbox = "per-session"
docker_storage = "20G"
allow_userns = false
allow_sensitive_link = []
hints = true
egress = "tool"
egress_allow = ["api.example.com", "*.example.org", "203.0.113.0/24"]
egress_deny = ["tracker.example.net"]
egress_allow_wildcards_ok = []
egress_providers = ["anthropic"]
egress_tool_providers = { aider = ["openrouter"] }
egress_provider = { corp = { description = "company model gateway", hosts = ["llm.corp.example"] } }
tool_access = { gh = "ask" }
secret_tool = { kubectl = { egress_allow = ["10.0.0.5"] } }

[limits]
pids = 4096
memory = "8G"
cpu = "200%"
required = false

[tool_rules]
default = "ask"
idle = "15m"
max = "8h"
answer = "60s"
```

### Changing the config while a session runs

`isolait reload-config [SID]` reads the files again for a running session; after the leader key and `:` it is `reload-config`. The agent works on.

- **Applied at once:** `leader`, `answer_delay`, `clipboard`, `agent_status` and `agent_requests`.
- **Named, and held from the next start:** every other key whose value differs from the start of the session. `hints`, `tool_rules`,
  `secret_tool` and `docker_storage` are read whenever they are used and are not named.
- **Never changed:** what the session can reach. Ports, mounts, hosts and tools have their own commands (`isolait allow`, `isolait mount`).

The session keeps its profile. A file with an error changes nothing. Nothing in a sandbox can reload, and isolait never does it by itself.
When the project's `.isolait/config` changed, you are asked first, see [Trust](#trust). While that file is not trusted, a reload does not
turn on `clipboard`, `agent_status` or `agent_requests`.

## Your policy for one project

A repository's `.isolait/config` cannot set what weakens isolation, even when you trust it. When one project needs such a
setting, put it in your own policy file for that project:

```
isolait workspace edit [DIR]     # creates the file when missing and opens it in $EDITOR
isolait workspace list           # every policy file, its project and whether that still exists; also the size of what is kept per project
```

```toml policy
path = "/home/me/work/api"              # filled in by `workspace edit`
egress_allow = ["db.corp.example", "192.168.1.50"]
inherit_path = true
```

The file is `$XDG_CONFIG_HOME/isolait/workspaces/<name>-<hash>/config`. It lies outside the project and is never visible in a
sandbox, so neither the repository nor the agent can change it, and it needs no `isolait trust`. It applies only to
sessions started in exactly the directory `path` names (after following symlinks): not in sub-directories, and not in
another git worktree, which needs its own file. A moved project no longer matches: run `workspace edit` in the new place.
The start line names the file when one applies.

| Keys | `.isolait/config` | Policy file | Profile | Global config |
|---|---|---|---|---|
| `env`, `tools`, `limits.*`, `egress` up to `internet`, public `egress_allow`, `egress_deny`, `egress_providers`, `guard_files` | yes | yes | yes | yes |
| the choice of a profile (`profile`) | yes | yes | no | yes |
| `egress = "lan"`, private `egress_allow`, `inherit_path`, `egress_tool_providers`, `agent_notes`, `tool_access`, `agent_requests`, `agent_status` and `clipboard` (`.isolait/config` may only turn a tool `off` and the other three to `false`) | no | yes | yes | yes |
| `allow_userns`, `inherit_env`, `guard_open`, `snapshots`, `ports`, `mounts`, `docker_sandbox`, `docker_storage` | no | yes | no | yes |
| `leader`, `answer_delay`, `hints`, `allow_sensitive_link`, `egress_allow_wildcards_ok`, `egress_provider`, `snapshots_auto_limit`, `tool_rules`, `secret_tool` | no | no | no | yes |

A key in a file that does not accept it is an error naming the file and the key.

### Saving a change of a running session

`allow` and `deny` (egress, port, write, tool), `mount` and `unmount` change the running session only. With `--save` the change also
holds in each later session in the project:

```
isolait allow port 3000 --save
isolait deny port 3000 --save        # closes it now, and takes it back
isolait workspace saved              # shows what is saved
isolait workspace saved --clear      # drops all of it
```

isolait keeps these in a file `saved` beside your policy file and never writes your policy file. What is saved wins over it. The start
lists what comes from it. Nothing in a sandbox can save. A host that you denied stays closed until the session ends, also when you
allow it again: a denial wins. With `--save`, the later command decides about the next sessions.

`allow ... --for 15m` ends by itself and cannot be saved; it is not in that list, and `isolait resume` does not bring it back (README,
"Changing a running session").

When a session ends with changes that were not saved, isolait prints them as lines for your policy file. `isolait resume` brings them back for that session. If no terminal is there, the next
start in the project prints them, once.

## Profiles

The profile a session runs in is chosen, highest first, by `--profile NAME`, by `profile = "NAME"` in your
policy file for the project, in the trusted workspace config, by `profile = "NAME"` in the global config, and otherwise `default`. The profile must already exist
(`isolait profile create NAME`); the start line names it and where the choice came from.

A profile's settings live in `$XDG_CONFIG_HOME/isolait/profiles/NAME/profile.toml` (optional). It is read from the
global config directory only, so a repository can never define one:

- `extends = "NAME"`: one parent profile, whose declared files and settings apply first (no cycles);
- `env`, `tools`, `inherit_path` and `limits.*`: the same keys as in the global config, between the global config and
  the trusted workspace config;
- `[[link]]` with `src` (an absolute path, or `~/...`) and `dst` (relative to the home), and `[[merge]]` with `path`
  and `keys`: see the README's Profiles section for what they do and what they refuse.

A profile for an agent that runs without permission prompts is in the README,
[An agent without permission prompts](../README.md#an-agent-without-permission-prompts).

Which file accepts which key is the table in [Your policy for one project](#your-policy-for-one-project). A profile cannot
select a profile. A trusted workspace config may select a profile (`profile = "work"`) but may not define profiles,
`[[link]]` or `[[merge]]` entries, or `extends`; any of them is an error naming the key.

## Egress

The network level and its lists decide what the sandbox can reach. The level is a scalar and the lists extend across
the tiers. The precedence is the same as for every key: flags, then your policy file for the project, then the trusted workspace config, then the profile, then
the global config, then the default.

- `tool` (default): the addresses handed out for names in the tool set, and the addresses you allow. Only names in the
  tool set resolve; any other name gets NXDOMAIN.
- `safe`: `tool` plus the curated development hosts (package registries, GitHub, documentation, search). It can carry data
  out, for example with a token for GitHub; use `tool` for unattended runs.
- `internet`: any public IPv4 address, and any name resolves (the behaviour before this policy).
- `lan`: `internet` plus RFC 1918, CGNAT and link-local ranges.

Always refused, at every level and whatever the lists say: the gateway, the host's own addresses (a host service is
reached with `allow port`), loopback, cloud metadata endpoints, multicast, reserved ranges and IPv6. `lan` lifts only the
private ranges, never the host, the metadata endpoints or loopback. An address or range in
`egress_allow` that lies wholly inside a private range opens it at any level (except the always-refused addresses); a
wider range such as `0.0.0.0/0` opens public addresses only, and a host name never opens a private address, whatever it
resolves to. A workspace config cannot do this: an entry there that covers any private address is an error. The start
line lists the private addresses that are open and warns about an entry that opens less than it seems to.

**Entries.** `egress_allow` and `egress_deny` take host names (`example.com`), wildcards for subdomains
(`*.example.com`, which does not match `example.com` itself), IPv4 addresses (`203.0.113.7`) and IPv4 CIDR ranges
(`203.0.113.0/24`). Names are lowercase. A scheme (`https://`), a port (`example.com:443`), a path or IPv6 is an error
naming the entry: rules are not port-level. Deny wins over every allow and every level, and a deny from any tier applies.
At `internet` and `lan` a denied *name* stops the DNS lookup only: the address itself stays reachable to a process that
learns it another way. Use `tool` or `safe`, where only allowed names connect, or deny the address range.

**Wildcards under user-content platforms** are refused in an allow list: `*.github.io`, `*.pages.dev`,
`*.netlify.app`, `*.herokuapp.com`, `*.vercel.app`, `*.s3.amazonaws.com`, `*.blob.core.windows.net`, `*.appspot.com`,
`*.workers.dev`, `*.ngrok.io`, `*.ngrok-free.app` and `*.trycloudflare.com`, and any wildcard over a whole top-level domain
(`*.com`). Anyone can publish under those suffixes. The refusal names the entry; to accept one entry, list it
exactly in `egress_allow_wildcards_ok` in the global config. Exact host names are never refused for this reason.

**On the command line** the same keys are `--egress LEVEL`, `--egress-allow ENTRY` and `--egress-deny ENTRY`
(repeatable). They are checked like a file's values.

**Changing a running session** uses `isolait allow egress` and `isolait deny egress` (see the README's Network egress
section). `allow egress` sets the level or adds an entry, and takes back a denial of that entry made in the session; `deny egress LEVEL` lowers the level to the one below
LEVEL; `deny egress host:NAME` and `cidr:RANGE` add a deny entry. They change the session only; `--save` keeps
them.

**Providers.** `egress_providers` names endpoint sets (`isolait egress providers` lists them); the set's hosts join the
tool set, so at level `tool` they are reachable and nothing else is. A profile's `egress_providers` is written with
`["anthropic", "openrouter"]` when the profile is created; existing profiles are not changed. The command you run adds
its own providers from the mapping (`claude` to `anthropic`, `codex` to `openai`, `gemini` to `google-ai`, `opencode` to
`openrouter`), always. `egress_tool_providers` replaces the mapping for one command name, in a profile or the global
config only (a workspace config with it is an error: a repository cannot change what a command name means, except by selecting one of
your profiles that does). An empty
list turns the mapping off for that name. `egress_provider.NAME` defines a provider or extends a shipped one (global
config only). Defining a provider in a `profile.toml` or a workspace config is an error naming the key.

```toml
# global config: a company gateway, and one more host for the shipped anthropic set
[egress_provider.corp]
description = "company model gateway"
hosts = ["llm.corp.example"]

[egress_provider.anthropic]
hosts = ["proxy.corp.example"]
```

**Learn mode** is `--egress learn` (a flag only; a config file with `egress = "learn"` is an error). It runs at level
`internet` with the recording on; `isolait egress log --learn` shows it and `isolait egress suggest` turns it into the
keys above. `--egress-record FILE` writes the recording at the session's end with mode 0600. The recording is in memory
and is discarded with the session otherwise.

**The start line** prints the effective policy, for example `egress: tool + 1 allowed, 0 denied`, then one line per
provider with its sources (`egress: provider anthropic (from profile default; command claude)`), then any notices (a
forwarded base URL and the host it adds). When the level reaches nothing, it says so: `egress: tool with no endpoints:
the sandbox has no network`.

## Resource limits

Each session runs in its own systemd user scope, so a fork bomb or runaway memory use in the sandbox is
bounded: `limits.pids` always applies by default; memory and CPU are only capped when you set them (a default
cap would kill legitimate builds). Limits are best effort: on a host without a systemd user manager (for
example WSL2 without `systemd=true`) the session still starts, with a warning, and `isolait status` shows
`limits: unavailable (<reason>)`. Set `limits.required = true` to refuse to start instead.

## Trust

A repository can ship its own `.isolait/config`, so a workspace config is ignored entirely (no partial
application) until you run:

```
isolait trust [workspace]
```

It prints the file, then a block marked `>` listing the keys that decide what the sandbox can reach or run with
(`egress`, `egress_allow`, `egress_deny`, `profile`, `tools`, `env`), then records the SHA-256 of its content in `$XDG_STATE_HOME/isolait/trust.json`
(default `~/.local/state/isolait/`, mode 0600). Trust is bound to content, not path: editing the file, or
replacing it with different content at the same path, makes it untrusted again until you re-run `trust`.
Identical content in another workspace is trusted too.

You need not run the command yourself: `isolait start`, `isolait resume` and `isolait reload-config` show a file that is new or changed in a
question, and go on after your answer. A yes trusts exactly the content that was shown. A no goes on without the file and is remembered for
that content; `isolait trust` still works afterwards. Without a terminal, with `-d`, or when the file does not fit in the window, nothing is
asked and a warning says that the file is ignored. `trust` refuses a file that would not load.

## Isolation of the config itself

The global config directory, isolait's state and runtime directories and every `.isolait` directory are never
visible to the sandbox. A workspace `.isolait` that is a symlink, or whose `config` is a symlink, is refused.
