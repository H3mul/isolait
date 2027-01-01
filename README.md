# isolait

Run AI coding agents, tools, processes (Claude Code, OpenCode, ...) or anything else in a rootless, zero-trust sandbox on Linux.
The sandbox starts instantly, needs no root, no VM and no container runtime, and every permission the agent has is
an explicit, user-granted, revocable grant.

## Why another AI sandbox

Most sandboxes are fixed when they start: you pick the permissions, restart, and lose the agent's context. isolait
starts from a secure base (the agent sees one project directory, a private home, no host network, no secrets) and
lets you open it up as you go, while the agent keeps running: mount another directory, open a port to a local
service, change what it can reach. Every change takes effect immediately and ends with the session, until you resume it; nothing is
widened by default and nothing needs a restart. Grants are made by you from outside, or from the leader prompt
inside the terminal, never by the agent.

> **Status:** Phase 1 is in progress. Sessions, the sandbox baseline, resource limits, attaching a terminal to the
> agent, hot mounts, port grants, home profiles, the egress policy, provider sets, the workspace guard, review, snapshots
> and `isolait whoami` work. The hosts in the provider sets come from the tools' documentation; they are not yet checked
> against recordings of real sessions.

- [Security audit and tech stack](#security-audit-and-tech-stack)
- [What it can do](#what-it-can-do)
- [Quick start](#quick-start)
- [Tool documentation](#tool-documentation)
- [Install](#install)
- [For developers](#for-developers)

## Security audit and tech stack

The sandbox is audited from the inside with public container-escape and privilege-escalation tools run as the agent
of a throwaway session: linpeas 20261117-8bfcfa5c, deepce 420b1d1ddb63 and botb 1.8.0, pinned by checksum in
`scripts/audit/tools.lock`. Last run 2026-11-18, WSL2 kernel 6.18.58.1: 19 assertions held, none failed (no
capabilities, `NoNewPrivs`, a seccomp filter, no container runtime socket, no reachable metadata service, no kernel
exploit match). The first audit's hand probes found two real gaps the tools did not flag, both now fixed and guarded by tests:
the host user's kernel keyrings were reachable (fixed by the seccomp filter and a `/proc/keys` mask) and on WSL2 the Windows
driver store was visible in `/usr` (fixed by masking foreign submounts).

These tools are heuristics: a clean report is not proof of safety. The deterministic probes run on every push; the tools run on
release tags and on demand (`make audit`). Details, rules and the release checklist:
[docs/security-tests.md](docs/security-tests.md#security-audit).

Stack: Go; user, pid, ipc, uts, cgroup and network namespaces through bubblewrap; a userspace network engine on
gVisor netstack in a separate per-session process; systemd user scopes for resource limits.

## What it can do

- **Hot mounts.** Add and remove directories (read-write or read-only) while the agent runs. Protected paths
  (home, isolait's own directories) are refused and the live mount table is verified after every change.
- **A way back.** Each start saves the project's files and unpushed commits outside the sandbox, so work the agent deletes
  can be restored. See [A way back](#a-way-back).
- **Port grants.** Let the sandbox reach one host TCP port on `127.0.0.1` (a dev server, a database), then close
  it again, without a restart.
- **Network egress.** Outbound TCP and DNS through a userspace network stack under a per-session policy. By default
  the sandbox reaches only what its tool needs; you widen it with a level or a host, and every refusal is shown with
  the command that would allow it. See [Network egress](#network-egress).
- **Resource limits.** Every session runs in a systemd user scope with a process cap (default 4096) and optional
  memory and CPU caps.
- **Attach, detach and exec.** Sessions belong to a background daemon, so they survive the terminal. Detach with
  a leader key, reattach later, run a second shell in the same sandbox.

## Quick start

Install first (see [Install](#install)). Then make a profile, the home your agent will have:

```
isolait profile setup            # or: isolait profile setup NAME
cd ~/dev/my-project
isolait start claude
```

`profile setup` asks whether to copy your whole Claude Code and OpenCode setup, link your `~/.gitconfig`, and turn
permission prompts off, then shows a plan and writes only when you agree. Your own home is not changed. Logins are not
copied: log in once inside. More in [A profile from your own home](#a-profile-from-your-own-home).

These examples are run by the test suite as written, from a script (so, not from a terminal: `start` then runs the
agent detached and does not attach; in a terminal it attaches, see [Attach, detach and exec](#attach-detach-and-exec)).
`<sid>` is the session id, `<dir>` the project directory (one that git tracks) `<size>` a size, and `<age>` how long the session has been up.

```console
$ isolait start sh
profile default (from default)
egress: tool + 0 allowed, 0 denied
egress: provider anthropic (from profile default)
egress: provider openrouter (from profile default)
recording the project's present state for `isolait review`
snapshot: saving the project's files for the first time; this may take up to 2m, Ctrl-C skips it
snapshot: saved, <size> on disk; `isolait workspace list` shows the size for each project, `isolait workspace forget` deletes them, snapshots = "off" in `isolait workspace edit` turns them off
snapshot: no remote has this project's history, so all of it was copied
started <sid> (detached)
$ isolait list
ID     STATE     PROFILE          WORKSPACES  AGE
<sid>  detached  default (in sync)  api:rw    <age>
$ isolait status <sid>
session  <sid>
state    detached
workdir  <dir>
profile  default (from default)
live     <state>/isolait/profiles/default/home
home vs profile  in sync (isolait profile diff default)
mounts
  /workspaces/api  rw  (<dir>)
tool roots  none
ports       none
env         HOME, ISOLAIT, ISOLAIT_ENV, ISOLAIT_SESSION, LANG, LOGNAME, PATH, USER
egress      tool + 0 allowed, 0 denied
requests    on
read-only   /workspaces/api/.git/config, /workspaces/api/.git/hooks
review      /workspaces/api: nothing changed since the last review
$ isolait stop <sid>
stopped <sid>
$ isolait list
no sessions running
```

Run `isolait start [agent [args...]]` in the directory you want the agent to work in; with no agent it runs `bash`
(`isolait start -d` then `isolait attach` is the way to prepare mounts and ports before running anything). Flags go
before the agent command:

| Flag | Effect |
|---|---|
| `-d`, `--detach` | Start the session without attaching to it |
| `--ro` | Mount the starting directory read-only |
| `--env NAME` | Forward this host environment variable (repeatable) |
| `--inherit-env` | Forward the whole host environment (agent sockets such as `SSH_AUTH_SOCK` are still withheld unless named with `--env`) |
| `--inherit-path` | Also expose host `PATH` directories under `/usr/local`, `/opt` and your home |
| `--allow-userns` | Allow nested user namespaces in the sandbox (weakens isolation) |
| `--profile NAME` | Run in the home profile `NAME` (default `default`); the profile's live home is the sandbox home. Manage profiles with `isolait profile list`, `show`, `path`, `create`, `edit` and `delete` |
| `--no-review` | Do not record the project before its first session (see [Reviewing what the agent changed](#reviewing-what-the-agent-changed)); everything in it then counts as not reviewed until you accept it |
| `--ephemeral` | Run in a throwaway home seeded from the profile's declared part; it is removed when the session ends and the profile's live home is never touched |
| `--egress LEVEL` | Network level for this session: `tool` (the default: only what the tool needs), `safe`, `internet`, `lan`, or `learn` to record what a tool needs (see docs/config.md) |
| `--egress-allow ENTRY` | Allow a host name (`example.com`, `*.example.com`), an address or a CIDR range for this session (repeatable) |
| `--egress-provider NAME` | Select a named endpoint set (`isolait egress providers` lists them) for this session (repeatable) |
| `--egress-record FILE` | With `--egress learn`: also write the session's recording to FILE when it ends (mode 0600) |
| `--egress-deny ENTRY` | Deny a host name, address or CIDR range for this session; deny wins over every allow (repeatable) |

`start` refuses `/`, your home directory and any directory that contains or sits inside isolait's own config,
state or runtime directory.

## Tool documentation

### Exploring the commands

Every command prints its help when you run it without the arguments it needs (`isolait allow`, `isolait mount`, `isolait deny port`, `isolait exec` all do, with exit status 0); a wrong number of arguments or an unknown subcommand prints the usage line and the `--help` hint with exit status 1. `isolait --help` lists everything.

Your shell can complete commands, flags and names, such as sessions, mounts, tools and profiles, when you load its script:

```sh
source <(isolait completion bash)                       # in ~/.bashrc; needs the package bash-completion
source <(isolait completion zsh)                        # in ~/.zshrc, after compinit
isolait completion fish > ~/.config/fish/completions/isolait.fish
```

### Keeping a change for the next session

`allow`, `deny`, `mount` and `unmount` change the session that runs. With `--save` they also hold in each later session in this project:

```
isolait allow port 3000 --save
isolait workspace saved              # what is saved for this project; --clear drops it
```

With `--for` an `allow` ends by itself:

```sh
isolait allow egress internet --for 15m   # then the level from before holds again
```

What you changed without `--save` or `--for` is listed when the session ends, as lines for `isolait workspace edit`. More:
[docs/config.md](docs/config.md#saving-a-change-of-a-running-session).

### Resuming a session

```
isolait resume claude -r             # choose a session, and let Claude Code offer its conversations
isolait resume --last                # the one that was used last, with a shell
isolait resume --sid <sid> -d claude
```

A session that ended, also by a crash or a restart of the machine, can be started again for 30 days after its last use. The list has the
sessions of all directories, whatever the one you are in; the session starts in its own. After the flags comes the agent, as for `start`.

It has the flags of its start and everything that was opened or closed while it ran, by you or by a request that you allowed, on top of
your settings as they are now: what you have since taken out of the configuration stays out, and what it denies stays denied. A tool asks again.
Before the agent starts, a box shows what differs from your settings; a key closes it, and Ctrl-C starts nothing:

```
╭─ isolait session overrides ──────────────────────────────────╮
│ api-3f2a · ~/dev/api                                         │
│                                                              │
│ differs from your settings, for this session:                │
│ + egress internet                                            │
│ + port 3000                                                  │
│ + tool gh: direct · gives the agent the credential           │
│ - port 5432                                                  │
│                                                              │
│ Enter continues · Ctrl-C starts nothing                      │
╰──────────────────────────────────────────────────────────────╯
```

Conversations belong to the agent, in the profile's home. Running programs and `/tmp` do not come back. Sessions with `--ephemeral`
cannot be resumed. What isolait keeps for this is in its state directory: names of variables, not values, and no arguments of the agent.

### Targeting a session

`attach`, `exec`, `list`, `status` and `stop` take a session id (`isolait stop <sid>`), or `--sid <sid>`. Without
either, the command acts on the most recently used session (like tmux: attaching or detaching counts, an `exec` does not);
`attach` prefers the most recently used session that nobody is attached to. `isolait list` shows the most recently used
first. With no session running the commands say `no sessions running`.

### Attach, detach and exec

Run in a terminal, `isolait start <agent>` starts the session and attaches your terminal to the agent. Sessions
belong to a background daemon, so they survive the terminal:

- **Detach** with the leader key then `d` (default leader: `Ctrl-\`). The agent keeps running and your shell is
  back, with the terminal restored. If you close the terminal instead, the session simply carries on.
- **`isolait attach [sid]`** attaches again, to the most recently used session unless you name one. It shows the agent's
  current screen at your current size: the agent is asked to repaint, and an agent that was on the alternate
  screen is put back there. One client is attached to the agent at a time.
- **`isolait exec [--sid sid] -- command [args...]`** runs a command in the session's sandbox on your terminal,
  with the same mounts, environment and restrictions as the agent: a second shell, for example
  `isolait exec -- bash`. It ends when the command ends, when you detach, or when you close the terminal.
- When the agent or the exec'd command ends, `attach` and `exec` exit with its status (128 plus the signal number
  for a killed process).

`attach` and `exec` need a terminal. There is **no scrollback**: while attached, your terminal's own scrollback
works as usual, but nothing that scrolled away is replayed when you reattach. Run `isolait attach` inside `tmux` or
`screen` if you want scrollback across sessions.

#### The leader key

| Keys | Effect |
|---|---|
| leader, `d` | Detach |
| leader, `:` | Open the prompt (below) |
| leader, leader | Send one literal leader byte to the agent |
| leader, Escape | Cancel (the Escape is sent on, so an arrow key typed next is not garbled) |
| leader, anything else | Ignored |

The leader is recognised only in real keyboard input. Your terminal is kept in bracketed-paste mode, so text you
paste is never mistaken for typed keys: a leader byte inside a paste is sent to the agent unchanged, and paste
markers reach the agent only if it asked for them. Change the key with `leader` in the [config](docs/config.md).

#### The prompt

Leader then `:` opens a line for isolait commands at the bottom of the screen. They act on the session you are in and take the
same arguments as on the command line:

```text
╭─ isolait command ────────────────────────────────────────────╮
│   status  Show a session's state, mounts, tool roots, ports… │
│ ▸ stop    Stop a session and release everything it holds     │
│                                                              │
│ > stop                                                       │
╰──────────────────────────────────────────────────────────────╯
```

While you type, the rest of a possible word stands dimmed behind the cursor. Tab takes it; ↑ and ↓ choose another one from the
list, which shows 5 at a time. Names are suggested too: mounts, open ports, tools, files. Enter runs what you typed, not what is
only suggested. On an empty line, ↑ and ↓ go through the commands that you have run in this session,
also after `isolait resume`. The agent stays visible above. The result takes the place of the line: a short one for a moment, a longer one
until you press a key. With the mouse, a click takes a suggestion and the wheel moves in the list. Escape or Ctrl-C dismisses the prompt. Commands that attach, start
another session or are internal are refused. Agent output is held while the prompt is open and shown after it closes. isolait
keeps a copy of the agent's screen for this; what was on it before you attached is missing from the copy until the agent draws
again.

#### The mouse

Every box of isolait takes the mouse: a click on a button or a row does what its key does, and the wheel moves as ↑ and ↓ do. While
a box is open, hold Shift to select text, as in other programs that use the mouse. Afterwards the agent has the mouse as before.
Inside `tmux` the mouse needs `set -g mouse on`.

#### Terminal safety

Agent output is filtered before it reaches your terminal: terminal
queries that read something, device control strings and window manipulation are dropped; colours, cursor movement, hyperlinks and the
alternate screen pass. A program in the session can put text on your clipboard (OSC 52) within 2 seconds of your last key or
mouse action there, never read it; `clipboard = false` in the [config](docs/config.md) turns that off.

**The window title is that of the agent**, so the tab shows what it does. Claude Code puts `◐` or `◑` in front while it works, and `✳`
when it is your turn: it is done, or waits for an approval. Other programs show what they set themselves. After a detach or the end your
terminal gets its own title back, if it can keep one. `agent_status = false` leaves your title alone.

**The process has the name of the program too.** While you are attached, `isolait start claude` is listed as `claude`, so that a terminal
which looks for known agents finds it. The name follows what runs in front: in `isolait start bash` it is `bash`, then `claude` while you run
that. The short name stays `isolait`, and `agent_status = false` turns this off.

**Pasting an image.** Some terminals save a screenshot to a file and paste its path, and a file that you drag into the window comes as its
path too. The sandbox does not see that file, so isolait copies it to `/isolait/pasted`, which is read-only there, and pastes the path of the copy. It does so
only when the paste is nothing but the path of a PNG, JPEG, GIF or WebP file of at most 20 MB, never for what you type or for
a path that a program in the session put on your clipboard. The last 20 copies are kept until the session ends.
A path that you select on the agent's screen and paste yourself does bring its image, so look at what you copy from there.

This narrows what an agent can do to your terminal; it is a filter, not a terminal
emulator, and does not claim to eliminate terminal injection. Full list: [docs/sandbox-internals.md](docs/sandbox-internals.md#terminal-safety).

### What the agent sees

The starting directory at `/workspaces/<name>` (read-write, or read-only with `--ro`), a read-only system
(`/usr`, a minimal `/etc`), a private in-memory `/tmp`, a minimal `/dev`, a persistent home for the profile under
`$XDG_STATE_HOME/isolait/profiles/NAME/home` (see [Profiles](#profiles)), the agent's own install root read-only, and an explicit environment
(`HOME`, `USER`, `LOGNAME`, `PATH`, the locale and what you pass with `--env`). Your real home, `~/.ssh` and
every other host path are not there. Hardening: no capabilities, new user, pid, ipc, uts, cgroup and network
namespaces, nested user namespaces blocked unless `--allow-userns`. A session lives exactly as long as its agent
process. A seccomp filter denies the calls a developer's tools do not need and an attacker does (kernel keyrings,
`perf_event_open`, `bpf`, cross-process memory access, the mount family, kernel log); `io_uring` returns ENOSYS so
runtimes fall back to epoll, and `/proc/keys` is masked. `perf` and `bpftrace` do not work in a session; `ptrace`
(so `strace` and `gdb` on the agent's own processes) does. On WSL2, host mounts of other filesystems below the system directories (the Windows driver store,
`/usr/lib/wsl/lib`) are hidden behind empty read-only directories and listed as `masked` by `isolait status`; as a
result GPU compute does not work in a session. Agents installed as launcher scripts are followed; `isolait stop` ends a session and
`isolait kill-server` ends every session. The full list, launcher-script rules and startup failure behaviour are in
[docs/sandbox-internals.md](docs/sandbox-internals.md).

### What the agent knows

An agent that does not know about the sandbox takes a refusal for a bug and looks for a way around it. So every session
has a read-only directory `/isolait/env` that says what is granted, always current, and `isolait whoami` to read it:

```
isolait whoami                              # mounts, guarded files, open ports, network policy
isolait whoami check port 3000              # granted or not, and the exact command that would grant it
isolait whoami check host registry.npmjs.org
isolait whoami check path .git/config
isolait whoami check tool gh                # --json for all of them
```

`check` exits 0 when the target is granted, 1 when it is not and 2 when it cannot say. You can run the same commands in the
leader prompt. The agent cannot grant anything: it stops and asks you, or gives you the command to type. `/isolait/env/denied.json`
lists what the network policy refused. The files name nothing of your host: no source paths, no variables, no reasons.
The allowed hosts include those of a `*_BASE_URL` that you passed in.

Claude Code and OpenCode are told to do this by a short text in the sandbox's `/etc` (`/etc/claude-code/CLAUDE.md`,
`/etc/opencode/opencode.json`), which they read in addition to your own instructions. Nothing is written to a home or a
project. For another agent, link the text in its instructions: `/isolait/env/AGENTS.md`. `agent_notes = false` in a profile,
your policy file or the global config leaves the two files in `/etc` out.

### Requests of the agent

The agent can ask you directly for these things, and its command waits for your answer:

```
isolait request port 3000                   # a port of your machine
isolait request host docs.example.com       # a host name or web address; several are one question
isolait request egress internet             # every public address, for 15 minutes; or safe; --for 1h for another time
isolait request write dist                  # a folder that is held in the sandbox, such as build output
isolait request mount ~/dev/shared-lib      # a file or folder of your machine, read-only; --rw for a writable folder
isolait request tool gh                     # a program that needs your login, without giving the login away
```

The question appears at the bottom of the session's terminal, over the agent:

```
╭─ isolait permission request ─────────────────────────────────╮
│ isolait allow port 3000                                      │
│                                                              │
│ ephemeral · this session, and when you resume it             │
│ the agent can reach port 3000 of this machine                │
│                                                              │
│ only with --save · ~/.config/isolait/workspaces/api-…/saved  │
│ - ports = [40100]                                            │
│ + ports = [40100, 3000]                                      │
│                                                              │
│ [ Deny (n) ]  [ Allow (y) ]                                  │
│ Esc denies · ←/→ and Enter work too                          │
╰──────────────────────────────────────────────────────────────╯
```

It shows the command that does the same; the agent's reasons are in the chat. A yes acts outside the
agent's control, as if you had typed the command. What is below `ephemeral` ends with the session and comes back when you resume it. What is below `persistent` stays:
files that are let out, or the definition of a tool. The lines below `only with --save` are not applied: they show what would keep
the change for later sessions.

A request for a network level always ends by itself, after 15 minutes when the agent does not say how long; the question shows the
time. The agent can also ask for a port, hosts, a held folder or a tool with `--for`, but not for a mount.

**For the first 5 seconds (`answer_delay` in the global config, `1s` to `30s`) the question ignores every key**, and what you type goes nowhere. Then `n`, `1` or Escape denies and `y`
or `2` allows, when nothing else is typed for half a second before and after it. The arrow keys with Enter work too, and so does a click on a
button, under the same rules, so a double click does nothing. Without
an attached terminal, `isolait approve request` shows the question in another one (`--no` denies).

| Your answer | Exit status for the agent | What it is told |
|---|---|---|
| Allow | 0 | granted |
| Deny | 77 | do not ask again, go on without it; isolait does not show the same request again |
| none within a minute | 75 | go on with other work, and ask again if it is still needed; after 20 in a row, nothing is asked for 5 minutes |
| Allow, but it failed | 1 | that it failed |

What an allowed port, host or folder gives: a port lets the agent use whatever answers there, as you can. A host can receive data,
and at `egress internet` that is every public address, until the time is over or you type `isolait deny egress internet`. On some hosts
anyone can publish, such as `someone.github.io`; the question says so.
A folder that is let out (`write`) is on your disk at once, and your own tools may run what is in it.

**Files and folders of your machine.** The agent cannot ask for your home itself, for anything hidden in it (`~/.ssh`, `~/.config`
and every other `~/.*`), for isolait's own directories, for system directories such as `/run`, or for files that look like a login.
A folder on a Windows drive can only be asked for read-only. All of these you can still mount by typing `isolait mount`. The agent
gets the same answer for a path that does not exist, but a path that brings up a question exists. Programs of Windows do not run in a
session, wherever they are: run an MCP server that is one on the host, make it answer on a port (`supergateway` does that, for
example as a systemd unit), and allow the port.

After three refusals the agent cannot ask any more in that session. Everything else stays a command that you type: the network
level `lan`, addresses, files that your own tools run, and `--save`. Requests are logged in `tools.log` in isolait's state directory. `agent_requests = false` turns them off
([config](docs/config.md)).

Two things to know: an agent can draw something that looks like a question, but what you type there goes to the agent and grants
nothing. And an agent that was misled can still persuade you, so look at the name of a host before you allow it.

### Mounting more directories

While a session runs you can add, change and remove directories without restarting the agent. A command says what should hold
from now on, so you can give it again with another mode, and what holds already is no error. Run these from a shell,
or type them in the leader prompt:

```sh
isolait mount ../shared-lib              # at /workspaces/shared-lib, read-write
isolait mount --ro --as docs ~/notes     # at /workspaces/docs, read-only
isolait mount --rw ~/notes               # the same mount, writable now; --ro changes it back
isolait mount ~/Downloads/spec.pdf       # a single file, always read-only
isolait unmount docs                     # refuses while a process uses it
isolait unmount --force docs             # detach anyway
```

`isolait status` lists every mount. The agent sees a new mount immediately; a read-only mount is never visible
as writable, and every mount is `nosuid` and `nodev`. Names follow the directory's name unless you pass `--as`,
and a name that belongs to another directory is an error. A program that replaces a mounted file on the host, as many editors do,
leaves the session with the old one: mount it again.

A change to read-only fails while a program in the sandbox uses the directory, because it could go on writing; the message names
the program. For the starting directory that is usually the agent itself. After a change to writable, a program that is in the
directory has to enter it again (`cd`). Changing a mount needs Linux 6.5; on an older kernel unmount it first.

What is refused: the filesystem root, your home directory and every directory that contains it (but not
directories inside it), and isolait's own config, state and runtime directories and anything inside them or
containing them. Checks compare device and inode, so symlinks and `..` do not disguise a protected directory.
A directory whose `.isolait` is not a plain directory is refused. Otherwise a `.isolait` at the top of a mounted
directory is masked, and only the starting directory's config is ever read. Submounts on the host below the
source (other disks, network shares) are not carried into the sandbox.

After every change the sandbox's real mount table is compared with the plan; on a mismatch the new mount is
rolled back and the command fails.

Residual risks to weigh before mounting:

- A read-write mount lets the agent plant files that your own tools later run (git hooks, scripts, build
  files). Use `--ro` when it only needs to read.
- **Work in projects that git tracks, and commit or push before you start.** isolait protects everything outside the
  mounted directory, not the directory itself: the agent can change or delete anything in a read-write mount. Git shows
  you most of what changed and gives you a way back; without git you have neither. Even with git, look further than the
  last commit: ignored files are not shown, and an agent can rewrite commits you have not pushed. For a directory
  without git, run `git init` and commit first, or mount it with `--ro`.
- Unix sockets inside a mounted directory stay connectable from the sandbox, whatever the mount flags.
- `unmount --force` detaches lazily: a process still using the mount keeps working with stale handles.
- Mounts are made on your behalf by the session's broker; the sandbox itself can never mount anything.

### Files your own tools run

Some files in a project are run or obeyed by tools outside the sandbox: a git hook the agent plants would run as you at
your next commit. isolait makes the ones that exist read-only in the sandbox, at the root of every read-write mount:

| Files | Who runs or obeys them |
|---|---|
| `.git/hooks`, `.git/config`, `.git/config.worktree`, the directory `core.hooksPath` names, the same in submodules, the links of worktrees | git |
| `.husky`, `.githooks`, `.pre-commit-config.yaml`, `lefthook.yml` | git hook managers |
| `.vscode`, `.idea`, `.devcontainer` | editors |
| `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks` | Claude Code |
| `opencode.json`, `.codex/config.toml`, `.gemini/settings.json` | other agents |
| `.envrc` | direnv |

Editing, committing, branching, merging, rebasing and stashing work as before. What fails is a command that writes git's
settings, for example `git push -u`, `git config` or `git submodule init`. Open the file for this session, then guard it again:

```
isolait allow write .git/config      # for this session
isolait deny write .git/config       # read-only again; also guards any other file or directory you name
isolait status                       # lists what is read-only and what is opened
```

Look at what the agent changed in `.git/config` before you use git outside: settings in it can run commands. To keep a
path open in one project, add `--save` or set `guard_open` in `isolait workspace edit`; to guard more, set `guard_files` in any config file.
You can change guarded files yourself at any time. The session sees the new content and, after a moment, cannot write it.

The limits:

- Only the root of a mount is guarded. A second repository further down is not: mount it by itself, or list its files in
  `guard_files`.
- A listed file that does not exist can be created by the agent. A listed file that is a symlink is not guarded; the start
  names it.
- The same file reached another way is not guarded: through a mount of a parent directory, or an existing hard link.
- On a Windows drive (`/mnt/c` in WSL2) names ignore case, and `.GIT/config` gets around the guard. The start warns. Keep
  projects on the Linux filesystem.
- Build files and scripts stay writable, because editing them is the agent's work. Read the diff before you run them.

**Do you still need a guard inside the agent?** Permission prompts, the agent's own sandbox and shell linters try to judge
each command. Here the environment is the limit, whatever the command is. At the level `tool`, without secrets passed in, in
a project that git tracks, you can turn them off ([how](#an-agent-without-permission-prompts)). If the start saved a
snapshot, deleted work can be [brought back](#a-way-back) as it was at the start of the session, not what was made during it. isolait does not stop:

- the use of a token or key that you passed in, or that the agent has in its home, for whatever that key allows;
- data sent to a host that is allowed: the model's own API, and at `safe` also GitHub and the package registries;
- the connectors of your Claude account (mail, documents, chat) when `mcp-proxy.anthropic.com` is allowed. They run on
  Anthropic's side, out of reach of any policy here. At `tool` it is not, unless you add it;
- code that nobody reviews: what the agent writes into your project runs on your machine when you run it. Use
  [`isolait review`](#reviewing-what-the-agent-changed).

### Reviewing what the agent changed

Before the first session in a project that git tracks, isolait records its state outside the sandbox. From then on:

```
isolait review            # everything that changed since you last reviewed, with the differences
isolait review --done     # accept exactly the state that was shown
```

`git status` and `git log` show what the project's own repository says, and the agent can change that. `isolait review`
compares the files themselves and does not trust the project's git settings or ignore rules. It lists:

- every changed, new and deleted file, also when an old commit was rewritten, a file marked unchanged, or an ignore rule
  added to cover it;
- the files your own tools run, inside `.git` as well: a new hook, a changed `.git/config`;
- branches and tags that were added to, rewritten or deleted, the new commits, and `origin/*` branches that moved although
  no session was started with access to the remote;
- git objects whose content does not match their name, as a warning at the top;
- what it did not compare: held folders (below), other ignored files and folders, nested repositories and submodules, files over 1 MB that are not in git
  (their change is listed without the difference).

The record moves only with `--done`, so a review you skip loses nothing: the end of a session and `isolait status` say how
much is waiting. Your own edits since the last review are in the list too. The first start in a large project takes a few
seconds longer, because every file is read once; `--no-review` leaves the record out.

The record is in `~/.local/state/isolait/workspaces/`, a few megabytes for a project of a gigabyte. It holds copies only of
files that your repository does not have, uncommitted work for example.

### A way back

The agent may delete anything in the project, `.git` included. So before it runs, each start (and each read-write `mount`)
saves a snapshot of a project that git tracks, where the sandbox cannot reach it. The last 10 are kept.

```
isolait workspace snapshots              # the saved states of this project, the newest first
isolait workspace restore SNAPSHOT DIR   # write one into a new directory, never over the project; needs no network
```

DIR is then a git repository with the files as they were and your commits; compare it with the project and copy back what you
need. If the project itself is gone, name it with `--project`.

- **Saved:** the tracked files as they are on disk, new files that git does not ignore, and every commit that no remote has:
  local branches, a detached `HEAD`, the latest stash. History that a remote has is left out; `git fetch --unshallow` in the
  restored directory brings it back. A project without a remote is saved with all of its history.
- **Not saved:** ignored files such as `.env`, submodules and other repositories inside the project (the start names them),
  older stashes, commits that only a tag names, what is staged as opposed to changed, and everything that happens after the start.
- **Secrets:** a new file that git does not ignore is saved whatever is in it. Files that a filter changes are saved as they
  are on disk: decrypted with git-crypt, in full with Git LFS. The snapshots are readable by you alone.
- **Disk:** a snapshot has to outlive the project's `.git`, so it is a real copy, of about the size of the current files once
  compressed. A later one adds only what changed. The start says how large the first one is, and when one grows by more than
  100 MB; `isolait workspace list` shows the size of each project and the total, and `isolait workspace forget DIR` deletes them.
- **Large projects:** a project with 2 GB of git data or more is not saved, and the start says so. Turn it on for one project
  with `snapshots = "on"` in `isolait workspace edit`, or change the limit with `snapshots_auto_limit` in the global config.
  `snapshots = "off"` turns it off, for one project or in the global config for all.
- **Time:** the first snapshot may take up to 2 minutes and a later one 10 seconds. If that is not enough, or the disk is full,
  the start warns that there is no way back and goes on.

**Use git, and commit before a session.** Without git there is no review and no way back; the sandbox, the network policy
and the guarded files work the same. The review makes hiding hard, but it does not judge code: a change that nobody reads
still runs.

### Build output and dependencies stay in the sandbox

`git status` does not show what is in an ignored folder, so a changed file in `node_modules` would go unnoticed until one of
your tools runs it. In a project that git tracks, the folders git ignores when the session starts are therefore *held*: the
agent sees your files in them and can change everything, but its changes stay in a private layer outside the project. The
layer is kept, so the next session sees them again. The start and `isolait status` name the held folders. To get a build out:

```
isolait allow write dist        # shows what is added, replaced and deleted, asks, and copies it to your dist
isolait deny write dist         # hold it again from here on
isolait workspace list          # how much space the records, layers and snapshots of each project take
isolait workspace forget DIR    # delete them for one project, after asking
```

After `allow write` the folder is your own one for the rest of the session: later writes reach it directly. For a project
where you always want that, add `--save` or name the folder in `guard_open` in `isolait workspace edit`. `allow write` and `deny write` refuse
while a program in the sandbox uses the folder; `--force` goes on anyway. `--yes` answers the question.

The limits:

- Which folders are held is decided at the start. Changing `.gitignore` during a session changes nothing; an ignored folder
  that first appears later is written to the host, is named by `isolait review`, and is held from the next start.
- A folder named plainly in the top `.gitignore` (`dist/`) that does not exist is created, empty, so that it can be held.
- Not held: single ignored files (`.env`, `*.log`), symlinks, folders with a file that is guarded (`.claude`), and more than
  64 folders. The start names each folder it leaves out.
- One session at a time has the kept layer. A second one in the same project gets its own, deleted when it ends.
- Do not change a held folder on the host while a session runs: what the session then sees in it is not defined. Restart
  the session after an install or a build of your own.
- On a Windows drive (`/mnt/c` in WSL2) another spelling (`DIST` for `dist`) gets around the layer. The start warns.
- Without git nothing is held, and everything the agent writes reaches the host.

### Letting the agent reach a service on your machine

The sandbox cannot reach anything on your host, including `127.0.0.1`. To let it use a dev server, database or
similar, grant the port while the session runs:

```sh
isolait allow port 5432          # sandbox 127.0.0.1:5432 -> host 127.0.0.1:5432
isolait allow port 3000-3010     # a range, at most 100 ports at once
isolait deny port 3000-3010      # closes the open ones and ends their connections
```

`isolait status` lists the open ports. These also work in the leader prompt.

- TCP only; a UDP grant is rejected. Only IPv4 `127.0.0.1` on the host is reachable: a service bound to your LAN
  address, to `::1` or to a socket file is not, and the sandbox cannot pick a different destination.
- The sandbox port is the host port. If something inside the sandbox already uses it, the grant fails.
- A grant is all or nothing: if one port in a range cannot be opened, none stay open. `deny` closes the ports of
  its range that are open and ignores the rest. Grants end with the session, until you resume it.
- **Attribution caveat:** to the host service the sandbox's connections look exactly like your own local ones
  (from `127.0.0.1`, as your user). It cannot tell the agent from you, so it cannot apply a different policy or
  log who connected. Grant only services you would let the agent use with your own authority; a service with no
  authentication of its own is fully open to the agent for as long as the port is granted.

### Tools that need your credential

```
isolait allow tool gh        # the agent can use gh; your token stays out of its sandbox
isolait approve gh           # answer from another terminal, or unlock before the first use
isolait deny tool gh
isolait allow tool acli 'files = ["~/.config/acli/jira_config.yaml"]' 'egress_allow = ["example.atlassian.net"]'   # any other tool
```

`gh`, `kubectl` and `ssh` (also for `git` over ssh) run in a second sandbox that has the credential, and only the output comes back.
`docker` runs there too, with an engine of its own in gVisor instead of yours ([Containers](docs/secret-tools.md#containers)).
You are asked at the first use, and your yes holds until the session ends. When you do not answer, the agent is told to go on with other
work. `--ask-always` asks for each command, `--no-ask` leaves the question out; `--direct` gives the agent the tool and the credential itself. Commands are logged, except those
with `--direct`.

This keeps the credential from an agent that makes mistakes. It is no wall against one that attacks: use credentials with
narrow rights. How to add a tool, and the limits: [docs/secret-tools.md](docs/secret-tools.md).

### Network egress

The sandbox has its own network namespace with one interface (`tap0`, `10.0.2.15`) and no route to the host's
interfaces or host loopback. A userspace network stack (gVisor netstack) in a separate, hardened per-session process
(`isolait netd`, no mount authority, seccomp-filtered) connects outbound on the sandbox's behalf, and enforces the
session's egress policy.

**The default is `tool`.** A prompt-injected or confused agent can send your files and tokens to any host it can name:
a `curl` to a beacon URL, a package's `postinstall` script, or a DNS query for `<data>.attacker.example`, which leaks
through the resolver even with TCP closed. So the sandbox starts with the smallest set of destinations, and anything
else is refused and shown.

| Level | Reaches | Names it resolves |
|---|---|---|
| `tool` (default) | the addresses handed out for names in the tool set, and the addresses you allow | only the names in the tool set; any other name gets NXDOMAIN |
| `safe` | `tool` plus the curated safe set of providers (package registries, GitHub, documentation, search; see Providers below). Its GitHub and registries can also carry data out | the same |
| `internet` | any public IPv4 address (the behaviour before this policy) | any name |
| `lan` | `internet` plus the private ranges (RFC 1918, CGNAT, link-local) | any name |

At every level, whatever the settings: the gateway, the host's own addresses, loopback, cloud metadata endpoints,
multicast, reserved ranges and IPv6 are refused. `lan` lifts only the private ranges and does not reach the host.
The start line states the effective policy and the providers the session reaches, with where each came from:

```
egress: tool + 0 allowed, 0 denied
egress: provider anthropic (from profile default)
egress: provider openrouter (from profile default)
```

When nothing reaches anything, the line says so and names the fix:
`egress: tool with no endpoints: the sandbox has no network (select a provider with --egress-provider NAME, or use --egress safe; --egress internet opens every public address)`.

**Providers.** A provider is a named set of hosts a tool needs: `anthropic`, `openai`, `openrouter`, `google-ai`
(model APIs), `github`, `npm`, `pypi`, `crates`, `go-proxy`, `docs` and `search`. The sets ship with the binary
(`internal/netd/providers.toml`); `isolait egress providers` lists them with their hosts. A session reaches the
providers it selects, and nothing else outside `egress_allow`:

- **Selection:** `egress_providers = ["anthropic", "github"]` in a profile or the workspace config, or
  `--egress-provider NAME` for one session. Lists extend across tiers.
- **Profile defaults:** a new profile (the `default` profile on its first use, and `isolait profile create`) is written
  with `egress_providers = ["anthropic", "openrouter"]` in its `profile.toml`, where you can see and change it. Existing
  profiles are not changed. A profile created `--from` another copies that list.
- **The command you run:** the command's name picks providers too, and they are always added: `claude` reaches
  `anthropic`, `codex` `openai`, `gemini` `google-ai`, `opencode` `openrouter`. Override or extend the table per command
  name with `[egress_tool_providers]` in your policy file, a profile or the global config (`aider = ["openrouter"]`); a workspace config
  cannot. It can select one of your profiles, though, and that profile's table then applies.
- **The safe set:** level `safe` adds the providers marked safe (package registries, GitHub, documentation, search). They are
  safe to read from, but names are filtered, not actions: with a token, anyone can push or publish through GitHub and the
  registries, so `safe` can carry data out. For an agent that runs unattended, stay at `tool`.
- **Base URLs:** a forwarded variable (`--env ANTHROPIC_BASE_URL`) whose value is an `https://` URL adds that URL's host,
  with a start-line notice. The same goes for the variables that `inherit_env` forwards.
  Variables the agent sets inside the sandbox are never read.
- **Your own hosts:** define a provider in the global config (`[egress_provider.corp]`, with `description` and `hosts`),
  or extend a shipped one with more hosts (`[egress_provider.anthropic]` with `hosts`). Profiles and workspace configs
  can select providers by name; only the global config defines them.

No provider includes a host that accepts anonymous writes or serves user content, with two exceptions. `anthropic` has
`claude.ai`, which also serves pages that its users share. The `github` set, which is part of `safe`, has
`raw.githubusercontent.com`, `objects.githubusercontent.com` and `codeload.github.com`: they serve any public repository, and
git and most installers need them.

**Blocked? Learn once, paste the suggestion.** The shortest path from a denial to a working policy is a recorded run:

```console
$ isolait profile create scratch                              # a throwaway profile for the recording
$ isolait start --egress learn --profile scratch claude      # internet level, every name and connect recorded
$ isolait egress log --learn                                  # what the session asked for, with the verdicts
$ isolait egress suggest --for tool                           # the smallest policy that would have worked
egress = "tool"
egress_providers = ["anthropic", "npm"]
egress_allow = ["internal.example.com"]
```

Learn mode is a flag only (a configuration file cannot start a session in it), it runs at level `internet` for the
length of the session (so treat it as exposure), and its recording lives in memory and goes away with the session. To keep
it, pass `--egress-record FILE` (written at the session's end, mode 0600). Paste the suggestion into
`~/.config/isolait/profiles/<name>/profile.toml` for every session of that profile, or into `.isolait/config` in the
project (a trusted workspace config). The suggestion prefers providers and exact names, never suggests a user-content
platform, and lists ambiguous names and direct addresses in comments for you to decide.

```toml
# ~/.config/isolait/profiles/scratch/profile.toml: one profile, every session of it
egress_providers = ["anthropic", "npm"]
egress_allow = ["internal.example.com"]
```

```toml
# .isolait/config in one project (trust it with `isolait trust`): this project only
egress_providers = ["pypi"]
egress_allow = ["artifacts.example.com"]
```

`isolait egress status [SID]` shows a session's level and where it came from, its providers and why, the entries and
the refusals.

**Limits.** The provider data is maintained with the binary: a host a tool gains after a release is refused until you
add it (the refusal shows the fix, and `[egress_provider.NAME]` adds it). The shipped hosts are verified by learn-mode
captures before a release (see [docs/security-tests.md](docs/security-tests.md#provider-data)); until those captures exist,
treat the shipped sets as the design's starting point.

**Choosing a policy.** Set it per session with `--egress LEVEL`, `--egress-allow ENTRY` and `--egress-deny ENTRY`, or
persistently in a profile or the workspace config (see [docs/config.md](docs/config.md#egress)). A trusted workspace
config may widen to any level except `lan`; `lan` comes only from flags and your own files.

**One private address.** To reach a single machine on your network without `lan`, allow its address:
`--egress-allow 192.168.1.50` for one session, `isolait allow egress cidr:192.168.1.50/32` while it runs, or
`egress_allow` in your policy file for the project (`isolait workspace edit`), a profile or the global config. The entry must lie wholly inside a private range, so `0.0.0.0/0` does
not open your LAN. A host name never opens a private address: an internal name needs two entries, the name and its
address. A workspace config that lists a private address is an error. The start line and `isolait status` show what is open.

**Allow and deny lists.** An entry is a host name (`example.com`, or `*.example.com` for its subdomains), an IPv4
address or an IPv4 CIDR range. Schemes, ports and paths are refused, because the policy works on names and addresses,
not on ports. **Deny wins** over every allow entry and every level. A denied *name* is a barrier only at `tool` and `safe`,
where nothing but allowed names connects. At `internet` and `lan` it stops the lookup only: a process that already knows
the address still connects, so use `tool` or `safe` when a host must stay unreachable. Wildcards under platforms where anyone can publish
(`*.github.io`, `*.pages.dev`, `*.netlify.app` and similar) and wildcards over a whole top-level domain are refused,
unless the global config names that entry in `egress_allow_wildcards_ok`.

**Changing a running session.** No restart is needed:

```console
$ isolait allow egress host:registry.npmjs.org     # open a name now
$ isolait deny egress host:example.com             # close it; a connection open through it ends
$ isolait allow egress cidr:203.0.113.0/24         # an address range
$ isolait allow egress safe                        # set the level, wider or narrower
$ isolait deny egress lan                          # lower it to the level below lan (internet)
```

`allow egress host:NAME` also takes back your own `deny` of that name in this session. A denial from your settings, or a wider
one such as `*.example.com`, still wins, and the command names it.

A change applies to the next connection and the next DNS answer. A narrowing also closes the open connections the new
policy no longer permits. Each change is logged with the session, and `isolait status` lists the current policy and the
changes since the session started. The agent inside the sandbox cannot run these commands: the control channel is
outside it.

**The settings.** After a change of the [config](docs/config.md#changing-the-config-while-a-session-runs), `isolait reload-config` applies
`leader`, `answer_delay`, `clipboard`, `agent_status` and `agent_requests` to the running session, and names what holds only from the next start.
After the leader key and `:` it is `reload-config`. It changes no access.

**For a time.** `--for` takes a time from `1s` to `168h` (7 days) and works on `allow egress`, `port`, `write` and `tool`, not
together with `--save`:

```sh
isolait allow egress internet --for 15m
isolait allow port 3000 --for 1h
isolait allow tool gh --no-ask --for 30m
```

At the end what held before holds again: the level, the closed port, the folder held in the sandbox, the tool as it was. Open
connections that are then not allowed are closed; those of the agent to its provider go on. The same command again sets a new end,
without `--for` it removes the limit, and `deny` ends it now. What is open without a limit stays so. `isolait status` shows what is
left. A session that you resume does not have such grants. A program that worked in a held folder at the end can go on writing to your
disk until it ends; programs that start later cannot.

**Denials are visible.** When the policy refuses a name or an address, `isolait status` shows the most recent with
the command that would allow it:

```console
$ isolait status
...
egress      tool + 0 allowed, 0 denied
egress denied  registry.npmjs.org x3 (not in the tool set) -> isolait allow egress host:registry.npmjs.org
```

A refused name fails at once with NXDOMAIN, and a refused connect fails as a refused connection, so a tool reports an
error rather than hanging.

**What the policy does not stop.** It narrows what the sandbox can reach. It does not make exfiltration impossible:

- Names are enforced, not paths or methods: HTTPS is not inspected. An allowed host receives whatever the agent sends
  to it. An allowed model API receives your prompts and the code in them.
- Hosts that accept anonymous writes (public forms, paste services, shared file storage) are not in any shipped set,
  but an allowed shared platform can still be used to publish data. Allow only what the tool needs.
- Two names that share one address (a CDN) cannot be told apart by address: a process can reach the other name's
  content through an allowed name's address.
- Covert channels remain: timing, the sizes of allowed requests, and anything carried inside an allowed service's normal
  traffic. Allowed destinations are not rate-limited.
- UDP other than DNS, ICMP and IPv6 are not forwarded at any level (ICMP is dropped, so `ping` does not work).

Verified against the real internet before this policy existed (the `internet` level): HTTPS to the model API, `git`
over HTTPS and `npm install` worked; the manual record is in the OpenSpec store (`spikes/e2e.md`).

### Resource limits

Each session runs in its own systemd user scope: `limits.pids` (default 4096) bounds a fork bomb, and you can cap
`limits.memory` and `limits.cpu`. Without a systemd user manager the session still starts, and `isolait status`
shows `limits: unavailable (<reason>)`. See [docs/config.md](docs/config.md#resource-limits).

### Configuration

Global and per-workspace TOML config, and the trust model for a repository's own `.isolait/config`:
[docs/config.md](docs/config.md).

### A risky setting for one project

A trusted `.isolait/config` can set the everyday things (tools, limits, public hosts, a profile). It cannot open private
addresses, use the level `lan`, inherit your environment or `PATH`, allow nested user namespaces, or change what a command
name means. When you want one of these for one project, set it in your own policy file:

```
isolait workspace edit        # your file for the current directory, opened in $EDITOR
isolait workspace list        # all of them, with the project each is for, and what isolait keeps about each project
```

The file lives in your config directory, where neither the repository nor the agent can write, and it wins over the
project's file. It applies to sessions started in exactly that directory. A git worktree is a directory of its own and
needs its own file; a project you move no longer matches its file, so run `workspace edit` again in the new place.
See [docs/config.md](docs/config.md#your-policy-for-one-project) for which key goes where.

### Profiles

A **profile** is a named home directory for the sandbox. It does not depend on the command: any command runs in any
profile, and a session without `--profile` uses `default`, which exists from the first start. A profile has two parts:

- the **declared part**, which you own and can keep in git: `$XDG_CONFIG_HOME/isolait/profiles/NAME/` (default
  `~/.config/isolait/profiles/NAME/`), with a `profile.toml` and a `home/` tree that every session starts from;
- the **live part**, which the sandbox owns: `$XDG_STATE_HOME/isolait/profiles/NAME/home` (default
  `~/.local/state/isolait/profiles/NAME/home`), mounted as the agent's home. Logins, history and caches live only
  there, and they are never copied back unless you `pull` them.

```
isolait profile setup [NAME]                  # made from your own home, by answering a few questions
isolait profile create NAME [--from OTHER]    # an empty declared part, or a copy of another one's
isolait profile list | show [NAME] | path [NAME] [--declared] | edit [NAME] | delete NAME --yes
isolait start --profile work claude           # run an agent in the work profile
isolait start --ephemeral --profile work sh   # a throwaway home made from the declared part, removed at the end
```

In a directory, `profile = "work"` in its `.isolait/config` selects the profile for every start there, once you have
trusted that file (`isolait trust`). `--profile` wins over it, and the start line says where the choice came from
(`profile work (from .isolait/config)`). `profile = "..."` in the global config changes the fallback from `default`.

**Keeping the two parts in step.** `isolait profile diff [NAME]` shows what `push` would change, and
`isolait profile push [NAME] --yes` applies it; without `--yes` a push is a dry run.

- A file the agent edited in the sandbox, while the declared file did not change, is kept and shown as *live-only*.
  `isolait profile pull NAME PATH` copies it into the declared part.
- A path where the agent left something push cannot compare (a directory, a pipe, a file over 1 MiB) is *not
  comparable* and kept; `--prefer declared` replaces a file, never a directory.
- A file changed on both sides is a *conflict*: push shows the difference and keeps the live copy, unless you pass
  `--prefer declared` or `--prefer live`.
- A file or key that you removed from the declared part is *undeclared* and stays in the live home. `push --delete` removes it there
  too, with the folders that this leaves empty. One that changed since the last push stays; `--delete --prefer declared` removes that
  as well. What is gone from both parts is forgotten by the next push.
  `--delete` is refused when nothing is declared at all, or when a `home/` in the chain is a link to an empty or missing folder.
- `isolait profile reset NAME --yes` rebuilds the live home from the declared part; `--keep PATH` keeps a login across
  the reset. It is refused while a session uses the profile.
- When the declared part changed since the last push, `start` prints one line saying so. Set `hints = false` in the
  global config to silence it. `isolait status` shows how a session's home differs from its profile, and
  `isolait list` shows the state of each session's profile.

**Three ways to put a file in a home**, each per file in the declared part:

- **copy**: a file in `home/` is seeded once; from then on the agent may edit it, and push manages drift.
- **link**: a symlink in `home/`, or a `[[link]]` entry in `profile.toml`, names a file or directory of your main home
  (a dotfile manager's source, for example). `push` copies its content into the live home: the sandbox never sees your
  host file, and a host change reaches the sandbox only on the next push. Credential locations (`~/.ssh`, `~/.aws`,
  `~/.gnupg`, `~/.config/gcloud`, `~/.config/gh`, `~/.kube`, `~/.docker/config.json`, `~/.netrc`, `~/.git-credentials`)
  and credential-looking names (`.credentials.json`, `.claude.json`, `auth.json`, `credentials`, `id_*`, `*.pem`,
  `*.key`) are refused, also for a file inside a linked directory: one such file fails the push. List the file's exact
  path in `allow_sensitive_link` in the global config to link it anyway; a folder in that list is an error.
- **merge**: `[[merge]]` with `path` and `keys` in `profile.toml` manages only those top-level keys of a JSON file, such
  as an agent's settings. The rest of that file belongs to the live home.

```
ln -s ~/dotfiles/bashrc "$(isolait profile path work --declared)/home/.bashrc"   # a link, resolved on push
```

With chezmoi, the file you want is the one `chezmoi apply` deployed, so link that and push after each apply:

```
ln -s ~/.bashrc "$(isolait profile path work --declared)/home/.bashrc"
```

**Credentials and profiles.** The default profile is one home shared by every command, as on a normal machine, so one
agent can read another's login. For an agent that holds a token, give it its own profile (`--profile claude`), and do
not link credential files into a profile. A repository's `.isolait/config` may select a profile; it can never define
one, add links or merges, or set a key that weakens isolation.

#### A profile from your own home

`isolait profile setup [NAME]` is a quick start, not a sync. For each agent it copies the whole setup or nothing:

- **Claude Code:** from `~/.claude` the `settings.json` with its hooks, `CLAUDE.md`, `skills`, `commands`, `agents` and
  `plugins`, and the MCP servers from `~/.claude.json`. The plan names everything else in `~/.claude`, such as a folder
  of your own that a hook needs; add it to the declared part yourself.
- **OpenCode:** `~/.config/opencode`, without the password of your own server.

Transcripts, history, logs, logins and the MCP servers of single projects stay in your home. The network level of the new
profile is `tool`, also when your global config opens more. Small files go to the declared part, so you can edit them or let
chezmoi write them. Plugins, `node_modules`, MCP servers, files over 1 MiB and files that seem to hold a key go only to the
live home; look through the declared part all the same before you publish it. `profile push` does not change them, and `profile reset` drops them unless you `--keep` them. The agent can read
all of it. The programs your hooks and MCP servers call may be missing in the sandbox. For changes later, use
`isolait profile edit` and `push`; `setup` refuses a profile that exists.

#### Worked examples

These commands are run by the test suite as written, with a temporary home directory (`~` below is that home): a `work`
profile with a git identity and a plugin list, a `personal` profile copied from it, and a throwaway run.

```console
$ isolait profile create work
created profile work
$ printf '[user]\n\temail = me@work.example\n' > ~/.gitconfig-work
$ ln -s ~/.gitconfig-work "$(isolait profile path work --declared)/home/.gitconfig"
$ mkdir -p "$(isolait profile path work --declared)/home/.claude"
$ echo '{"enabledPlugins": {"review@tools": true}, "model": "opus", "theme": "dark"}' > "$(isolait profile path work --declared)/home/.claude/settings.json"
$ printf '\n[[merge]]\npath = ".claude/settings.json"\nkeys = ["enabledPlugins", "model"]\n' >> "$(isolait profile path work --declared)/profile.toml"
$ isolait profile push work --yes
PATH STATE ACTION
.claude/settings.json#enabledPlugins new create
.claude/settings.json#model new create
.gitconfig new create
profile work pushed
$ isolait profile create personal --from work
created profile personal
$ isolait start --profile work sh
profile work
egress: tool + 0 allowed, 0 denied
egress: provider anthropic (from profile work)
egress: provider openrouter (from profile work)
recording the project's present state for `isolait review`
snapshot: saving the project's files for the first time; this may take up to 2m, Ctrl-C skips it
snapshot: saved, <size> on disk; `isolait workspace list` shows the size for each project, `isolait workspace forget` deletes them, snapshots = "off" in `isolait workspace edit` turns them off
snapshot: no remote has this project's history, so all of it was copied
started <sid> (detached)
$ isolait start --ephemeral --profile personal -d sh
profile personal (ephemeral)
egress: tool + 0 allowed, 0 denied
egress: provider anthropic (from profile personal)
egress: provider openrouter (from profile personal)
started <sid> (detached)
$ isolait stop <sid>
stopped <sid>
```

#### An agent without permission prompts

Inside isolait an agent can run without asking for each command (what that leaves open is
[here](#files-your-own-tools-run)). Give it a profile of its own. Never put these settings in your normal home: outside the
sandbox nothing would guard you. `isolait profile setup` does this when you say yes to its question. By hand, the commands are run by the test suite as written:

```console
$ isolait profile create noprompts
created profile noprompts
$ echo 'egress_deny = ["mcp-proxy.anthropic.com"]' >> "$(isolait profile path noprompts --declared)/profile.toml"
$ mkdir -p "$(isolait profile path noprompts --declared)"/home/{.claude,.config/opencode}
$ echo '{"permissions": {"defaultMode": "bypassPermissions"}, "skipDangerousModePermissionPrompt": true, "disableClaudeAiConnectors": true, "sandbox": {"enabled": false}}' > "$(isolait profile path noprompts --declared)/home/.claude/settings.json"
$ echo '{"permission": "allow"}' > "$(isolait profile path noprompts --declared)/home/.config/opencode/opencode.json"
$ isolait start --profile noprompts sh
profile noprompts
egress: tool + 0 allowed, 1 denied
egress: provider anthropic (from profile noprompts)
egress: provider openrouter (from profile noprompts)
recording the project's present state for `isolait review`
snapshot: saving the project's files for the first time; this may take up to 2m, Ctrl-C skips it
snapshot: saved, <size> on disk; `isolait workspace list` shows the size for each project, `isolait workspace forget` deletes them, snapshots = "off" in `isolait workspace edit` turns them off
snapshot: no remote has this project's history, so all of it was copied
started <sid> (detached)
$ isolait stop <sid>
stopped <sid>
```

`egress_deny` keeps the agent away from the connectors of your Claude account (mail, documents, chat) at every level. The
agent can change its own settings, but not this. Then start it with `isolait start --profile noprompts claude` or `opencode`,
or put `profile = "noprompts"` in the global config. Hooks that guard your normal home are not in this one.

## Install

Requirements:

- Linux (or WSL2), unprivileged user namespaces enabled, kernel with the new mount API (5.12 or newer)
- [bubblewrap](https://github.com/containers/bubblewrap) 0.8 or newer (`bwrap`)
- `/dev/net/tun` (for the network engine)
- Optional: a systemd user manager, used to apply resource limits to each session

`isolait preflight` checks all of this and explains how to fix anything missing.

Build and install:

```sh
go build -o isolait .
```

Put the binary on your `PATH`, then run `isolait preflight`.

On WSL2 the sandbox works with the `tun` driver loaded; resource limits need the systemd user manager
(`systemd=true` in `/etc/wsl.conf`), otherwise sessions still start and `isolait status` shows
`limits: unavailable`.

## For developers

Specs, design, tasks and the feasibility spikes live in the `isolait` OpenSpec store (see `openspec/config.yaml`);
changes are proposed there before they are built.

Test tiers:

```sh
make test        # fast tier: units, parsers, protocol, plan (no kernel features needed)
make security    # also runs the sandbox on the real kernel (needs user namespaces and bwrap)
make canary      # only the host-assumption canaries: run after a kernel, bwrap or systemd upgrade
make isolation   # the CI gate over the sandbox's core guarantees (fails if any of its tests is skipped)
make e2e         # the whole workflow through the real binary: start, attach, mounts, ports, agent exit, prepare-then-run, stop
make mutations   # apply deliberate regressions to a scratch copy; every one must fail a test
```

[docs/security-tests.md](docs/security-tests.md) maps every security assumption validated by the feasibility
spikes to the test that guards it and the mutation that proves the test fails when the assumption breaks.
