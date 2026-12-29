# What the sandbox contains, in detail

Moved out of the README. Summary: [README](../README.md#what-the-agent-sees).

The agent sees only this, all built from one plan that is checked against the live mount table before anything
runs in the sandbox:

- **System directories**, read-only (`/usr` and the `/bin`, `/lib`, ... links), and a minimal `/etc`: user
  database, name-service config, hosts, timezone, linker and CA configuration.
- **A private `/tmp`** in memory, a minimal `/dev`, and `/proc` for its own processes.
- **A persistent home** for the profile under `$XDG_STATE_HOME/isolait/profiles/NAME/home`, mounted at your home path.
  Your real home, `~/.ssh` and every other host path are not there. A new home is seeded from `/etc/skel` (an
  embedded minimal bash setup if that has none); existing files are never overwritten. Only vanilla bash is set up
  this way: other shells start bare, and their dotfiles go in the profile's `home/`, like your own
  (see the README, [Profiles](../README.md#profiles)).
- **The starting directory** at `/workspaces/<name>`, read-write (or read-only with `--ro`), as the working
  directory. Its `.isolait` directory is masked by an empty read-only layer, so a repository's isolait config
  cannot be read or changed from inside.
- **The agent itself**: its resolved install root (symlinks followed), read-only, and a `/isolait/bin/<name>`
  link so it starts by name. Host `PATH` directories are *not* visible unless you ask (`--inherit-path`, or
  `tools` in the [config](docs/config.md)); symlinks whose targets would not be mounted produce a warning.
- **What is granted**, read-only in `/isolait/env`, and `isolait` itself on the `PATH` for `isolait whoami`
  (README, [What the agent knows](../README.md#what-the-agent-knows)).
- **Images that you paste**, as copies, read-only in `/isolait/pasted` (README, [Terminal safety](../README.md#terminal-safety)). It is
  not the `/tmp` of the host: other programs keep their control sockets there, and a read-only mount does not stop a connection to one.
- **An explicit environment**: only `HOME`, `USER`, `LOGNAME`, `PATH`, the locale (`LANG`, `LC_*`, default `LANG=C.UTF-8`), `COLORTERM`, `ISOLAIT=1`,
  `ISOLAIT_SESSION`, `ISOLAIT_ENV` and the variables you declare. A host
  secret such as `AWS_SECRET_ACCESS_KEY` is absent unless you pass it.

Hardening: no capabilities, new user, pid, ipc, uts, cgroup and network namespaces, a new terminal session,
termination when the daemon exits, and nested user namespaces blocked unless you opt in with `--allow-userns`.
Network access is described under [Network egress](#network-egress).

Agents installed as a wrapper script (for example `/usr/sbin/claude` doing `exec /opt/claude-code/bin/claude`)
are followed: if the agent is a short `#!` text file, the absolute executables it runs (an `exec` target or a
command at the start of a line, no variables) are also exposed read-only, to a depth of 3 and at most 8 targets.
They are listed under `tool roots` in `isolait status`, and `start` prints `warning: <agent> is a launcher
script; also exposing <path>`. A target inside isolait's own directories, or one that contains your home
directory, is refused. Limits: a launcher that builds its target from a variable or reads files next to itself
(`$(dirname "$0")/../lib`) is not followed; add its install tree with `tools = ["/opt/claude-code"]` in the
[config](docs/config.md), otherwise the agent exits with status 127.

A session that starts with something else, such as `isolait start bash`, gets `claude`, `codex`, `gemini` and `opencode` by the
same rules when they are installed, so that you can start them from there. They are listed under `tool roots`. One that is
refused is left out with a warning. The network stays as the profile sets it: only an agent that the session starts with opens the
hosts of its provider by itself.

A session lives exactly as long as its agent process: when the agent exits the session ends and releases every
process, mount, port grant and runtime file (the agent's persistent home is kept). There is no idle session and no
idle timeout. If the agent exits within 2 seconds of `start -d` (a broken launcher, a missing binary), `start`
fails with the agent's exit status and the last 2 KiB of its output and leaves nothing behind; an attached `start`
shows the output and exits with the status, as a shell would.

To prepare a session before running anything, start a shell: `isolait start -d` runs `bash`, then add mounts and
ports (`isolait mount`, `isolait allow port`), then `isolait attach` and run the agent from that shell. `tmux` also
works inside a session. `isolait stop` ends a session and `isolait kill-server` ends every session (it prints each
id, says `no sessions running` and succeeds when there are none, and fails only if a session could not be stopped).

## Terminal safety

Agent output is filtered before it reaches your terminal. Icon titles, notifications,
colour and other terminal queries (every OSC except hyperlinks and the two below), device control strings (DCS, such as sixel),
application and privacy strings (APC, PM, SOS), window manipulation and its reports (`CSI ... t`) and the
answerback request are dropped; colours, cursor movement, hyperlinks and the alternate screen pass unchanged.
Text for the clipboard (OSC 52) passes when it is plain text of at most 100 KB and you pressed a key or used the mouse in the session
in the last 2 seconds; answers of the terminal and keys for a question do not count. isolait writes the sequence anew. The query that
reads the clipboard never passes. While you type, an agent can still replace what you copied elsewhere, so look at a command before
you paste it into a shell. In tmux this needs `set-clipboard on`.

A window title (OSC 0 and 2) passes as plain text of at most 200 characters, unless `agent_status = false`. isolait writes the sequence
anew, without invisible characters and those that change the text direction, and drops a title with a control character. What makes a
terminal type its title into the session never passes. The daemon keeps the last title for the next attach. The terminal is asked to
keep its own title (`CSI 22;2 t`) and to take it back at the end (`CSI 23;2 t`); one that cannot is left with an empty title, if the agent had set one.

The key encoding that an agent switches on (kitty keyboard protocol, `modifyOtherKeys`) is undone when you detach and set again when
you attach.

Sequences split across reads are handled. This is a filter, not a terminal emulator: it narrows what an agent can
do to your terminal and does not claim to eliminate terminal injection.
