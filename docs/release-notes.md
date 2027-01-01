# Release notes

## Unreleased

### Feature: containers

- **`isolait allow tool docker`** lets the agent build images and run containers, with an engine of its own in gVisor. Your Docker, your images
  and your files stay out of reach, and only the tool's hosts can be reached. gVisor and `passt` have to be installed; see
  [secret-tools.md](secret-tools.md#containers).
- `docker_sandbox = "off"` uses the Docker of this machine instead, which gives the agent root on it. Only you can set it.
- A definition of your own for `docker` with `files`, `secret_env` or `ssh_agent`, and `docker` with `--direct`, are refused now.

### Feature: change settings while a session runs

- **`isolait reload-config`**, also after leader, `:`, applies `leader`, `answer_delay`, `clipboard`, `agent_status` and `agent_requests` to the
  running session and names the other keys that changed. A session of an older isolait has to be stopped and resumed first.
- **Behaviour change: a new or changed `.isolait/config` of the project is shown in a question** at `start`, `resume` and `reload-config`, where
  there was only a warning. A no is remembered for that content.

### Feature: paste images

- Pasting the path of an image, as a terminal does with a screenshot, brings a copy of the image into the sandbox.

### Feature: the terminal knows which program runs

- **Behaviour change: while attached, isolait's process is listed as the program in the session**, such as `claude`. Its short name stays
  `isolait`. `agent_status = false` turns this and the window title off.

### Improved: boxes use the whole width

- The boxes of isolait are as wide as the terminal, and follow when you resize it. What a command prints after leader, `:` is wrapped
  instead of cut at the edge, and `isolait resume` shows long folders in full when there is room.

### Feature: the terminal shows what the agent does

- **Behaviour change: the window title that a program in the session sets reaches your terminal.** With Claude Code, `◐` and `◑` mean that
  it works, and `✳` that it is your turn. You get your own title back afterwards, if your terminal can keep one. `agent_status = false`
  turns it off.

### Feature: a command says what should hold

- **`isolait mount --rw DIR` and `--ro DIR` change a directory that is mounted already**, while the agent works. Without either it
  stays as it is. Mounting a file again after an editor replaced it shows the new one. Needs Linux 6.5.
- A change to read-only fails while a program uses the directory, because that program could go on writing. The message names it.
- **The agent can ask to write** to a folder that is mounted read-only: `isolait request mount --rw /workspaces/NAME`.
- **Behaviour change: what holds already is no error** for `allow write`, `deny write` and `deny port`.
- **Behaviour change: `allow egress safe` also lowers the level**, and `allow egress host:NAME` takes back a denial of that name
  that you typed in the same session.
- **Behaviour change: `allow tool NAME` without an option keeps how the tool asks now.** `--ask` goes back to asking.
- **`answer_delay`** in the global config: how long a question ignores your keys and clicks, `"5s"` unless you change it.
- Sessions that an older isolait started refuse `isolait mount` from this version. Stop and resume them.

### Feature: the agent can ask you

- **`isolait request port|host|write TARGET`**, for the agent: the question appears at the bottom of the session's terminal, and the
  agent waits up to a minute and learns the answer. **On by default**; `agent_requests = false` turns it off. New: `approve
  request`, the row `requests` in `isolait status`, and a process of isolait on the host in every session where requests are on
  (README, "Requests of the agent").
- **Behaviour change: questions about tools appear in the terminal, not in a window.** `pinentry` is no longer used. A question
  ignores every key for its first 5 seconds (`answer_delay`). `answer` in `tool_rules` must be more than that.
- **The leader prompt covers only the last row**, and the agent stays visible above it. A result of several lines gets a box that
  stays until you press a key.

- **The question shows the command and the settings** that `--save` would write, below the heading `isolait session permission
  request`. `n`, `1` or Escape denies, `y` or `2` allows. A question without an answer can be asked again at once, 20 times in a row.
- **`isolait request mount PATH [--rw]`**: the agent can ask for a file or folder of your machine, but not for hidden ones of your home.
  `isolait mount` takes a single file too, read-only.

### Feature: the agent can ask for a tool

- **`isolait request tool gh`**, for the agent, and `isolait request tool NAME 'KEY = VALUE' ...` to define a tool that isolait does not
  know, or to change one. The question shows every setting; a yes writes them to `~/.config/isolait/tools/NAME`, for every project, and
  allows the tool in this session (docs/secret-tools.md, "When the agent asks for a tool").
- **`isolait allow tool NAME 'KEY = VALUE' ...`** does the same when you type it.
- **Questions say what lasts:** what a yes changes for good is below `persistent`, with the file or folder, and what ends with the
  session below `ephemeral`.
- **`ask-always`** asks for each command of a tool: `--ask-always`, `tool_access` or `tool_rules.default`.
- **Behaviour change: a yes for a tool holds until the session ends.** Before, it ended after 15 minutes without use or 8 hours. To keep
  that, set `idle = "15m"` and `max = "8h"` in `[tool_rules]`.
- **Behaviour change: `refuse` finds a word anywhere in the command** for a tool that you define or whose list you changed, also as the
  value of an option.
- **Behaviour change:** settings for a tool that has no definition bring a warning and no longer stop the session.
- When a tool fails because its sandbox refused a host, the agent is told which one.
- Agents find everything that they can ask for in `isolait request --help` and `/isolait/env/REQUESTS.md`.

### Feature: the agent can ask for the web

- **`isolait request egress internet`** (or `safe`) asks for a wider network for this session. `lan` stays a command that you type.
- **`isolait request host`** takes several names and web addresses in one question. All are opened or none.
- **Behaviour change: the agent can ask for every host that you could open,** also for patterns such as `*.example.com` and for hosts where
  anyone can publish, such as `someone.github.io`; the question says so.
- Agents are told that a web search or web fetch that fails is most likely stopped by the network policy, and what to ask for.

### Feature: allow something for a time

- **`isolait allow egress|port|write|tool ... --for 15m`** ends by itself, and what held before holds again (README, "Changing a running
  session"). Without `--for` nothing changes: a grant holds until the session ends.
- **Behaviour change: a wider network that the agent asks for ends after 15 minutes,** or after the time that it names with
  `isolait request egress internet --for 1h`. The question shows the time. `--for` works for the other requests too, except mounts.
- `isolait status`, `whoami` and `whoami check` show the time that is left; the agent is told when a time is over.

### Feature: resume a session

- **`isolait resume [agent [args...]]`** starts an ended session again, in its own directory and with the settings it had: choose from the
  sessions of all directories, or use `--last` or `--sid`. A box shows first what differs from your settings (README, "Resuming a session").
- isolait keeps a record of each session in its state directory for 30 days after its last use; for one with `--ephemeral` only until its
  list of unsaved changes was shown.
- The list of unsaved changes at the end names the command that brings them back.

### Sessions

- **Fix: `claude` and the other agents start from `isolait start bash`** and any other command, also when they are installed as a
  script that runs a program elsewhere, such as in `/opt`.

### Terminal

- **The leader prompt is a box** with the heading `isolait command`, like the questions, with **suggestions while you type**: Tab takes
  one, ↑ and ↓ choose. The arrows, Home and End move in the line, and `~` works: `mount ~/shared`.
  ↑ on an empty line brings back earlier commands of the session, also after `isolait resume`.
- **`isolait completion bash|zsh|fish`** suggests names too: sessions, mounts, open ports, tools, profiles, network entries (README,
  "Exploring the commands").
- Fixed: after a prompt or a question, lines that the agent had drawn, such as those around the input of Claude Code, could turn into a
  row of some letter.
- **Fix: the leader key works in Claude Code and OpenCode** in terminals with a newer key encoding (Windows Terminal, kitty, Ghostty).
  After a detach, or when isolait is ended by a signal, your shell has its normal keys again.
- **Behaviour change: programs in a session can set your clipboard**, with plain text and only shortly after you did something in the
  session. They can never read it. `clipboard = false` turns it off.

- **The mouse works in all boxes**: click `Allow` or `Deny`, a suggestion of the leader prompt or a session in `isolait resume`, and
  scroll with the wheel. A question ignores clicks for its first 5 seconds too. To select text while a box is open, hold Shift.
- **Security fix: a mouse report could count as a yes.** With an agent that uses the oldest form of mouse reports, a report that arrived in two
  pieces while a question was open could be read as the key `2`.
- **Fix:** an agent that uses the mouse still has it after a detach and `isolait attach`.

### Feature: remove what is no longer declared

- **`isolait profile push --delete`** removes from the live home the files and keys that you removed from the declared part. What
  changed since the last push stays unless you add `--prefer declared`. Without `--yes` it only shows what it would do.
- What is gone from both parts no longer shows up as `undeclared` after a push.

### Feature: keeping what you change in a session

- **`--save`** on `allow`, `deny`, `mount` and `unmount` keeps the change for each later session in the project. New:
  `isolait workspace saved [--clear]` (docs/config.md, "Saving a change of a running session").
- **A list at the end:** what you changed and did not save is printed as lines for your settings when the session ends.
- **New config keys `ports` and `mounts`**, in the global config and in your own policy file for a project.

### Feature: tools that need your credential

- **`isolait allow tool gh`** (also `kubectl`, `ssh`, or one that you define) lets the agent use the tool without its credential: the
  tool runs in a second sandbox, and you are asked before the first use. New: `allow tool`, `deny tool`, `approve`, `whoami check tool`,
  and the config keys `tool_access`, `tool_rules` and `secret_tool` (docs/secret-tools.md).

### Feature: a profile from your own home

- **`isolait profile setup [NAME]`** makes a profile by asking a few questions: copy your whole Claude Code and OpenCode setup or
  start empty, link `~/.gitconfig`, permission prompts off, default profile. It writes only after you agree to its plan, changes
  nothing in your home and copies no logins (README, "A profile from your own home").

### Review fixes: profiles, committed configs and private addresses

- **Behaviour change: a trusted `.isolait/config` cannot set `leader`, `allow_userns`, `inherit_env` or `inherit_path`.** A
  file that sets one is an error naming the key. All but `leader` can go into the new policy file:
- **Your own policy for one project:** `isolait workspace edit` opens a file outside the project that applies to sessions
  started there, needs no trust step and accepts what a committed config may not (docs/config.md, "Your policy for one
  project"). `isolait workspace list` shows them all.
- **Behaviour change: files your own tools run are read-only in the sandbox** (README, "Files your own tools run"): git
  hooks and settings, hook managers, editor tasks, agent settings, `.envrc`. `git push -u` and `git config` fail inside until
  `isolait allow write .git/config`. New: `allow write`, `deny write`, `guard_files`, `guard_open`.
- **`isolait review`** lists everything that changed in a project since you last reviewed it, from a record kept outside the
  sandbox, and `isolait review --done` accepts it (README, "Reviewing what the agent changed"). The first start in a git
  project makes the record and takes longer in a large one; `--no-review` leaves it out.
- **Behaviour change: folders that git ignores are held in the sandbox** (README, "Build output and dependencies stay in the
  sandbox"). What the agent writes into `node_modules` or `dist` no longer reaches the host until `isolait allow write dist`,
  or always with `guard_open`. New: `workspace forget`; `workspace list` shows sizes.
- **`max_port_range` is removed:** nothing read it. A config that still sets it is an error; delete the line. A port
  grant stays limited to 100 ports.
- **Linked directories:** every file in one is checked against the credential locations, so a link to `~/.docker` no
  longer copies `config.json`. `~/.config/gh` and files named `credentials` are refused too, also by `profile pull`.
  `allow_sensitive_link` takes single files; a folder in it is an error.
- **Private addresses:** a host name in `egress_allow` no longer opens a private address it resolves to, and a range
  opens private addresses only when it lies wholly inside a private range. **Behaviour change:** a private address in a
  trusted `.isolait/config` is an error; put it in your policy file, a profile or the global config, or use `--egress-allow`.
- **Live homes:** `profile diff`, `push`, `status` and `list` no longer hang on a pipe the agent left at a managed path;
  it is shown as `not comparable` and kept. `reset --keep` no longer overwrites the managed keys of a kept file.

### Isolait as the only guard

- **A way back.** Each start saves a snapshot of a git project outside the sandbox: its files and the commits no remote has.
  New: `isolait workspace snapshots` and `restore`, the keys `snapshots` and `snapshots_auto_limit`. It takes disk space, about
  the size of the compressed current files per project; projects with 2 GB of git data or more are left out unless you turn
  it on. The first start in a project takes longer.
- **Providers:** `anthropic` has `platform.claude.com`, which Claude Code needs to renew its login. `*_BASE_URL` variables are
  also read with `inherit_env`. The README now says that `safe` can carry data out and that GitHub's download hosts serve any
  public repository.
- **The agent knows the sandbox.** `/isolait/env` and `isolait whoami` say what is granted and which command would grant the
  rest. Claude Code and OpenCode are told to ask before they take a refusal for a bug; `agent_notes = false` turns that off.
- **A recipe for an agent without permission prompts** and an answer to whether you still need a guard inside the agent, both in
  the README.
- **Fixed:** no session started in a project with a folder that has a `.gitignore` of its own with `*` and folders in it
  (`.venv`, `.pytest_cache`): "is already planned".
- **Sockets to the hypervisor (`AF_VSOCK`) are refused** in every session. On WSL2 the other end is Windows.

### Feature: egress providers and learn mode (egress-providers)

- **Providers** are named endpoint sets (`anthropic`, `openai`, `openrouter`, `google-ai`, `github`, `npm`, `pypi`,
  `crates`, `go-proxy`, `docs`, `search`), shipped as data and listed by `isolait egress providers`. Select them with
  `egress_providers` (profile, workspace config, global config) or `--egress-provider NAME`. The command you run adds its
  providers (`claude` to `anthropic`, and so on); `egress_tool_providers` changes that table in a profile or the global
  config. Level `safe` adds the curated safe providers.
- **New profiles** (the `default` profile on first use, and `isolait profile create`) are written with
  `egress_providers = ["anthropic", "openrouter"]`. Existing profiles are not changed. Behaviour change: a session at level
  `tool` that starts `claude` now reaches the Claude API without an `--egress-allow` line.
- **Introspection:** a forwarded `*_BASE_URL` or `*_API_BASE` variable with an `https://` URL adds its host (start-line notice).
- **Own hosts:** `[egress_provider.NAME]` in the global config defines a provider or extends a shipped one.
- **Learn mode:** `--egress learn` (flag only) runs a session at level `internet` and records every name asked and
  connect made. `isolait egress log --learn` shows it, `isolait egress suggest` turns it into a policy ready to paste, and
  `--egress-record FILE` keeps the recording (0600). Learn mode is exposure; it is labelled and never persisted otherwise.
- **Commands:** `isolait egress` (`providers`, `status`, `log`, `suggest`); `allow egress NAME` and `deny egress NAME`
  accept provider names.
- **Not yet verified:** the shipped hosts are design targets until they are checked by learn-mode captures on a maintainer
  machine (docs/security-tests.md, "Provider data"). A tool that needs a host outside its set is refused with the fix shown.

### Behaviour change: the sandbox's network starts at level `tool` (egress-policy)

- **The default egress level is `tool`.** Before, the sandbox could open a connection to any public address and resolve any
  name. Now it reaches only the destinations its tool needs, and a session with nothing selected has **no network**: the
  start line says so (`egress: tool with no endpoints: the sandbox has no network ...`) and names the fix. Until the
  provider sets arrive (the next change), allow what a session needs with `--egress-allow NAME` (a host name, an address
  or a CIDR range), or use `--egress internet` to get the old behaviour.
- **Levels:** `tool`, `safe`, `internet` (any public address, the previous behaviour) and `lan` (adds the private ranges).
  Host loopback, the host's own addresses, cloud metadata, multicast, reserved ranges and IPv6 stay unreachable at every
  level.
- **Lists:** `egress_allow` and `egress_deny` (any config tier, and `--egress-allow` and `--egress-deny`). Deny wins over
  every allow. A wildcard under a platform where anyone can publish (`*.github.io`, `*.pages.dev`, ...) is refused unless
  the global config names it in `egress_allow_wildcards_ok`.
- **DNS is filtered at `tool` and `safe`:** a name outside the tool set is answered NXDOMAIN and never reaches the host's
  resolver. A DNS name on a deny list is refused at every level. Direct-address connects are refused at `tool` and `safe`.
- **Runtime changes:** `isolait allow egress` and `isolait deny egress` change a running session without a restart.
  A narrowing closes the open connections it no longer permits.
- **Visible refusals:** `isolait status` lists the most recent refused names and addresses with the command that would
  allow each.
- **Trust:** `isolait trust` prints the workspace config's security-relevant keys (`egress*`, `profile`, `tools`, `env`) in
  a marked block before it records trust. A workspace config may not set `egress = "lan"`.
- The policy limits destinations; it does not stop exfiltration. What it does not stop is listed in the README's Network
  egress section.

### Behaviour change: sandbox homes belong to profiles (home-profiles)

- The sandbox home is no longer derived from the command. Every session runs in a **profile** (`--profile NAME`,
  default `default`, created on first use), and any command can run in any profile. The old per-command
  `~/.local/state/isolait/homes/<command>` directories are no longer used (isolait is pre-release; move one by hand if you
  need its contents). A login in `homes/claude` is therefore not seen by a `bash` session in the `default` profile: use
  `--profile claude` for an agent that holds credentials.
- A profile has a declared part you own (`~/.config/isolait/profiles/NAME/`: `profile.toml` and `home/`) and a live home
  the sandbox owns. Declared files are seeded into a new live home once; a later start never reads them again. Edit the
  declared part and run `isolait profile push NAME --yes`; `profile diff`, `pull`, `reset`, `delete`, `list`, `show`,
  `path`, `create` and `edit` manage the rest (see the README's Profiles section).
- `start --ephemeral` runs in a throwaway home made from the declared part; nothing is written under the state directory.
- A missing file in a live home is no longer re-copied from `/etc/skel` at each start: it is seeded when the home is created.
- `isolait status` shows the session's profile, its source and how its home differs from the declared part; `isolait list`
  shows a state per profile (`in sync`, `behind`, `live-only`, `conflict`).
- New configuration keys: `profile` (global and trusted workspace config), `allow_sensitive_link` and `hints` (global
  config only). Profile settings in `profile.toml` take precedence over the global config and yield to the trusted
  workspace config (see docs/config.md).

### Hardening: syscall filter and keyring mask (audit-findings-hardening 1 and 2)

- Every session now runs under a seccomp deny list (see `internal/sandbox/seccomp.go`, one comment per group);
  `isolait status` shows `seccomp: on (<n> syscalls denied)`. Denied calls fail with EPERM, `io_uring` with ENOSYS.
  `perf` and `bpftrace` stop working inside a session by design.
- Foreign host mounts below system directories (WSL2: driver store, GPU libraries, kernel modules overlay) are hidden by an
  empty read-only directory and listed under `masked` in `isolait status`. GPU compute does not work in a session.
- `/proc/keys` and `/proc/key-users` are masked: the sandbox no longer lists the host user's kernel keys.

### Behaviour change: a session lives only while its agent runs

- Sessions no longer sit idle. When the agent (or shell) exits, the session ends and releases its mounts, ports and
  runtime files. `isolait attach` no longer restarts an agent; there is nothing to attach to after it exits.
- `isolait start -d` now starts the agent immediately (default `bash`), and fails with the agent's exit status and the last
  2 KiB of its output if it exits within 2 seconds.
- To prepare a session before running anything, start a shell and attach later: `isolait start -d`, then
  `isolait mount ...` / `isolait allow port ...`, then `isolait attach`. `tmux` works inside a session.
- Commands without `--sid` now act on the most recently used session (attach and detach count) instead of the last
  attached one. `isolait attach` prefers a session nobody is attached to. `isolait list` shows the most recently used
  first.

### Added

- `isolait start` with no agent runs `bash`; a new agent home is seeded from `/etc/skel`; `LANG`, `LC_*` and `COLORTERM`
  are passed into the sandbox (`LANG` defaults to `C.UTF-8`).
- `isolait kill-server` stops every session.
- Wrapper scripts such as `/usr/sbin/claude` (`exec /opt/claude-code/bin/claude`) are followed: the real binary is
  exposed read-only and listed under tool roots.
