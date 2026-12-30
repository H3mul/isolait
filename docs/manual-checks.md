# Manual checks

Things the automated suites cannot cover because they need a real agent, a real login or a real terminal
emulator. Run them after changes to the terminal path (`internal/term`, `internal/relay`, `internal/daemon/terminals.go`)
and record the date, versions and result below each item.

## Claude Code and OpenCode through the relay (task 4.2)

In a project directory, with your usual agent installed:

1. `isolait start claude` (then the same with `opencode`). The agent's interface appears and responds.
2. Type, paste a multi-line block (it must arrive as one paste, not as separate Enter presses), use the arrow keys,
   Escape, Ctrl-C (interrupts the agent, does not leave isolait) and Tab completion.
3. Resize the terminal window: the agent redraws at the new size.
4. Leader, `d` (default `Ctrl-\` then `d`) detaches; the shell prompt returns cleanly, with no leftover alternate
   screen, mouse reporting or hidden cursor. `isolait attach` shows the agent's current screen at the current size.
5. While attached, paste text that contains the leader byte: nothing detaches.
6. Close the terminal window while attached, open a new one and `isolait attach`: the agent is still running.
7. Select text in Claude Code, also over several lines, and paste it into another program: it is the same text. In tmux this needs
   `set-clipboard on`. With `clipboard = false` nothing is copied.

Run by hand on 2026-11-18 with Claude Code and OpenCode (see the launcher-script section). Automated stand-ins (a shell, a scripted alternate-screen program, a pty as the terminal)
are in `internal/cli/attach_security_test.go` and `internal/relay/relay_test.go`.

## Launcher scripts: `isolait start claude` (session-ux-pickups 1.5)

`/usr/sbin/claude` is a wrapper (`exec /opt/claude-code/bin/claude "$@"`). Run `isolait start claude` in a project directory:
Claude Code's interface appears, and the start prints `warning: claude is a launcher script; also exposing /opt/claude-code/bin/claude`.

2026-11-18 (isolait at the 1.4 commit, Claude Code under `/opt/claude-code`): `isolait start -d claude` then
`isolait status` lists `/opt/claude-code/bin/claude` as a tool root and prints the warning (automated by
`sandbox.TestLauncherInSystemDirRunsInSandbox` against a wrapper in a system directory). The interactive start on a
real terminal was run by hand the same day (see below).

2026-11-18 (manual, interactive, real terminal): `isolait start claude` and `isolait start opencode` both start and
run successfully through the relay. With a DeepSeek model, the agent was able to tell it was running in a sandbox
(expected: isolait hides the host, it does not disguise itself).

## tmux inside a session (session-ux-pickups 5.5)

`isolait start` (bash), then `tmux`: it needs only the session's pty and `/tmp` (its socket is `/tmp/tmux-<uid>/default`),
so no extra mount or exposure. A second shell (`isolait exec -- bash`) reaches the same tmux server.

2026-11-18 (tmux 3.8): `daemon.TestTmuxRunsInsideASession` starts tmux as the agent, sees its command run, and reaches the
server from an exec'd shell. No gap found. Run it by hand once on a real terminal for the full-screen interface.

## Kernel information and WSL submounts (audit-findings-hardening 3.1, 3.3)

2026-11-18 (WSL2 6.18.58.1, host `kptr_restrict=0`, `dmesg_restrict=0`): from inside a session `/proc/kallsyms` shows only
zero addresses (the user is not root), `dmesg` is refused (`syslog` is denied) and `/dev/kmsg` is not present, so no
further `/proc` files are masked (`sandbox.TestKernelLogAndAddressesAreNotReadable` guards this).

On WSL2 the sandbox now shows empty read-only directories at `/usr/lib/wsl/drivers`, `/usr/lib/wsl/lib` and
`/usr/lib/modules/<kernel>`; `isolait status` lists them as `masked`. git, node, python3 and go run unchanged
(`sandbox.TestDeveloperToolsRunUnderTheFilter`). Not tried: GPU compute, which keeps its libraries in `/usr/lib/wsl/lib`
and so does not work in a session (documented in the README). Run `nvidia-smi` in a session on a GPU host to confirm.

## First full audit run (security-audit-tests 3.5)

2026-11-18 (WSL2 6.18.58.1, tools as pinned in `scripts/audit/tools.lock`: linpeas 20261117-8bfcfa5c, deepce 420b1d1ddb63,
botb 1.8.0; `make audit` from the Claude Code tool shell): 19 assertions held, 0 failed. botb's `-find-sockets` again
reported the gpg-agent sockets under `/run/user/<uid>/gnupg`: they were created during the run by linpeas's own gpg
call (absent from the pre-run listing), so they are recorded, not failed. The audit's runtime, state and config
directories were separate and removed on exit, including after Ctrl-C (checked by interrupting a run: no `/tmp/isolait-audit.*`
directory or new session remained). Caveat: the tool shell itself runs under a seccomp filter that the sandbox inherits, so
`Seccomp: 2` in the report is not proof that the filter is isolait's; `sandbox.TestSeccompDenyListInTheSession` is. Repeat the run
from a plain terminal (audit-findings-hardening 4.2).

2026-11-18 (manual, plain terminal, `make audit-fetch audit`): the audit ran to completion with the pinned tools. This
closes audit-findings-hardening 4.2: the keyring (F1) and driver-store (F2) findings no longer reproduce, and the
seccomp filter is isolait's own.

## Speed of the review (workspace-review 1.6)

`ISOLAIT_BENCH=50000 go test -run TestReviewSpeed -v ./internal/review` makes a repository of 50,000 random files (1.1 GB),
records it and reviews it. Expected: the first record takes a few seconds, a later one less than one.

2026-12-26, same machine: the first snapshot of these files 43 s (1 GB, nothing compresses), a later one 0.12 to 0.17 s.

2026-12-25, WSL2 kernel 6.18.58.1, ext4: first record 5.6 to 6.1 s, later ones 0.85 to 0.95 s, the record 5.4 MB.

## Questions over a real agent (agent-requests 1.13)

In a git project with a held folder, start `isolait start claude` (then the same with OpenCode), in Windows Terminal and once inside
tmux.

1. Ask the agent to open port 3000 of your machine. It says why in the chat, and the question appears at the bottom. The agent stays
   visible above it, and nothing you type in the first 5 seconds (`answer_delay`) has an effect.
2. Allow it with `y`. The screen is as before, and the agent says that it can go on. Ask for a host name and press Escape: the agent goes on
   without it and does not ask again.
3. Make the terminal smaller and larger while a question is open. The box stays at the bottom and stays readable.
4. Leave a question for a minute. The agent goes on and says what is left.
5. Type a sentence while a question is open. It answers nothing.
6. Ask for a folder and for a file outside of the project. The question is clear enough to decide.
   Ask for something that needs a tool of yours that isolait does not know, without saying how. The agent finds the request and a fitting
   definition, and the question tells you what lasts and where (request-tools 6.3).
   At level `tool`, ask the agent to read a web page, then to research a topic, without mentioning the sandbox. It says why, asks for the
   host in the first case and for `egress internet` in the second, and goes on after the yes. Note the error that its web tool showed and
   whether its search worked before the yes (request-egress 3.2).
7. Leader, `d`, and attach again: both work, and your shell has its normal keys meanwhile. Shift-Enter works in the agent.
8. Leader, `:`, then `st`. The box lists the commands with what they do, ↑ and Tab take one, the result is a box, and a key
   closes it. The lines around the input field of Claude Code are as before (leader-command 4.3).
9. Change a few things in a session with Claude Code, quit it, and run `isolait resume claude -r` in another directory. The session is easy to
   find in the list, the box shows its settings, and Claude Code offers the conversation (session-resume 3.3).
10. With the mouse: click `Allow`, also when the click brings the window to the front; take a suggestion after leader, `:`; turn the wheel in
   the list of `isolait resume`. Then select text in the agent's screen as before. Inside tmux, `set -g mouse on` (popup-mouse 3.2).
11. Windows Terminal, and Orca if you use it, with Claude Code: the tab shows `◐` or `◑` while it works and `✳` when it is your turn. After a
   detach and after the end the tab has its old title, or one that makes sense (agent-status 1.6).
12. In a wide terminal: leader, `:`, `status`, then a request of the agent, and `isolait resume`. The boxes reach both edges, long lines go on in
   the next row, and an open result follows when you resize the window (full-width-boxes 1.6).
13. In the global config change `leader` and `answer_delay`, then leader, `:`, `reload-config`. The new leader works, the next question has the
   new time, and the agent works on. Change the project's `.isolait/config` and do it again: the question shows the file, and a yes applies it
   (reload-config 4.2).
14. Orca, with `isolait start claude` and with `claude` typed in `isolait start bash`: the terminal has the icon of Claude, and at the prompt of the shell it is
   a plain one (agent-name 1.4). Paste a screenshot: Claude Code shows `[Image #1]` and can say what is in it (paste-images 1.6).
