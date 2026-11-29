# Security regression tests

Each row ties an assumption validated by a feasibility spike (in the openspec store, `phase1-sandbox-core/spikes`
and `sandbox-hardening/spikes`) to the Go test that guards it in this repository, and to the mutation that proves
the test fails when the assumption is broken. Rule: a task that implements a spike-validated mechanism adds its
row and its test in the same change.

## Running

| Command | What it runs | When |
|---|---|---|
| `make check` | `gofmt` and `go vet` (both tiers) | every change |
| `make test` | **fast tier** under `-race`: units, parsers, protocol, plan; no kernel features; then a 10-second fuzz run of each DNS parser (`netd.FuzzParseQuestion`, `netd.FuzzParseAnswer`) | every change |
| `make security` | fast tier plus the **security tier** (`-tags security`): the real sandbox on the real kernel; tests `t.Skip` with a reason when a host feature is missing, never pass vacuously | every change where user namespaces work; CI |
| `make canary` | only the **host-assumption canaries** (`internal/canary`) | after a kernel, bwrap or systemd upgrade, and in CI |
| `make isolation` | the **isolation gate**: the curated tests for no capabilities, mounts, host paths, unapproved network, control-socket access and nested user namespaces; fails if any is skipped | CI gate; after any change to the sandbox, broker or network |
| `make e2e` | `cli.TestFullWorkflow`: start, detach, attach, exec, mounts, ports, agent exit ends the session, prepare-then-run, stop through the real binary | before a release; CI; run on WSL2 and native Linux |
| `make audit-fetch` | downloads the pinned third-party audit tools into `~/.cache/isolait-audit/<sha256>/`, verifying each checksum first | before `make audit`; CI |
| `make audit` | runs linpeas, deepce and botb inside a throwaway isolait session (own runtime, state and config directories) and judges their output with `internal/audit`; results in `build/audit/<date>/` | release tags (`.github/workflows/audit.yml`); on demand after a kernel or bubblewrap upgrade |
| `make audit-update` | prints the proposed `tools.lock` diff for the newest upstream files; never writes the lock | when bumping a pin |
| `make mutations` | applies every mutation below to a scratch copy and requires a test to fail | when you touch a guard test or a guarded line; before a release |

CI (`.github/workflows/ci.yml`) runs `make check`, `make test`, `make security`, `make canary` and, as a separate gate job, `make isolation` and `make e2e`; it lifts Ubuntu
24.04's AppArmor userns restriction for the test run only. The workflow first ran green on GitHub on 2026-11-18 (all four jobs).

**Canaries** are small tests of the kernel, bwrap and systemd behaviours the design depends on. They use bwrap and
the mount primitive directly and almost none of the product, so an upgrade that changes a behaviour fails them even
when no isolait code changed. **Mutations** (`scripts/mutations.py`) are deliberate regressions; the runner fails
on a survivor, on a target string that no longer exists in the source, and on a mutation that does not compile.

**Rule:** a task that implements a spike-validated mechanism adds its matrix row, its test and, where a guarded
line exists, its mutation in the same change.

## Matrix

| Spike | Assumption | Design decision | Guard test | Mutation that must fail it | Tier |
|---|---|---|---|---|---|
| 1.1 | The broker is uid 0 with `CAP_SYS_ADMIN` inside its own user namespace only: sees the host fs, can mount, owns the caller's files, cannot change host state, and its mounts never reach the host | Decision 1 (broker mount namespace) | `broker.TestBrokerNamespace` | drop `CLONE_NEWNS` or the uid map (verified: tests fail) | security |
| 1.1 | The broker recipe has not drifted: caller mapped to uid/gid 0 (bwrap refuses to run with capabilities unless uid 0), no ambient caps, setgroups denied, own session | Decision 1 | `broker.TestCommandRecipe` | change any recipe field (verified: drop `CLONE_NEWNS`) | fast |
| hardening D5 | Every mount argument is rendered from one `plan.Plan`; nothing else builds bwrap mount flags, so the plan used by the mountinfo check cannot drift from what is mounted | Mount plan as single source (`sandbox-hardening` Decision 5) | `plan.TestNoMountArgumentsOutsidePlan` | add a file containing `"--bind"` outside `internal/plan` (verified: test fails naming the file) | fast |
| hardening D5 | The plan renders the exact argv, only real mounts are mount entries, bad paths and shadowing entries are rejected | Decision 5 | `plan.TestArgsRenderExactly`, `plan.TestAddRejects` | change an argument mapping in `Plan.Args` | fast |
| 1.5 | Nested user namespaces are blocked in the sandbox even under the broker's own nesting; the control run with `--allow-userns` can create one, so the denial is not vacuous | Decision 7 (hardening) | `sandbox.TestBaselineIsolation`, `sandbox.TestNestedUsernsOptIn` | drop `--disable-userns` (verified: `userns = "allowed"`) | security |
| 1.3 | The baseline sandbox: no capabilities, private PID namespace with the init command as PID 1, no network device except loopback, host home and secrets invisible, mount denied, host uid/gid preserved, agent home persists | Decision 7 | `sandbox.TestBaselineIsolation` | drop `--unshare-net` (verified: `nics = 12`) | security |
| hardening | Hardening flags are all present and `--allow-userns` is the only thing that removes `--disable-userns` | Decision 7 | `sandbox.TestHardeningFlags` | drop any flag (verified: `--disable-userns`, `--unshare-net`, `--clearenv`) | fast |
| hardening | Environment allowlist: host secrets absent by default, declared names pass, `--inherit-env` still drops agent sockets unless named | Decision 7 | `sandbox.TestBuildEnv`, `sandbox.TestEnvAllowlistInSandbox` | make `BuildEnv` forward the host environment by default | fast + security |
| 1.3 | `/tmp` is memory-backed: nothing written in one session is visible in the next | Decision 7 | `sandbox.TestTmpDoesNotPersistAcrossSessions` | bind a host directory at `/tmp` | security |
| hardening D5 | The baseline plan exposes only system dirs, minimal `/etc` and the two writable binds (agent home, stage); never the host home, `/`, `/root` or `/run` | Decision 5 | `sandbox.TestBaselinePlanExposesOnlyWhatItShould` | add a bind of `$HOME` to `BuildPlan` | fast |
| 1.4 | A workspace is a non-recursive clone made with `open_tree` + `mount_setattr` + `move_mount`: `nosuid`, `nodev`, read-only from its first visible instant, host submounts not carried along | Decision 2 (fd-based atomic clone) | `mounts.TestWorkspaceMountPrimitive` | drop the `RDONLY` attr; add `AT_RECURSIVE` (verified: both fail) | security |
| 1.9 | The `.isolait` directory at a workspace root is masked by an empty read-only layer; the host copy is untouched; a symlinked or non-directory `.isolait` is refused and nothing stays mounted; a failed mask rolls the workspace back; lazy unmount removes a workspace with its mask stacked on it | Decision 8 (config exclusion) | `mounts.TestWorkspaceMountPrimitive` | skip the mask (verified: six assertions fail) | security |
| 1.1, 1.3 | The starting directory appears at `/workspaces/<name>`, rw by default and ro with `--ro`, is the working directory, and its `.isolait` is empty and unwritable from inside while the host copy is unchanged | Spec: Starting workspace mount | `sandbox.TestStartingWorkspace` | mount the workspace without the mask or ro flag | security |
| hardening | Config, state and runtime dirs are never in the plan, nor an ancestor of a planned bind (only the one per-agent home and the stage inside them) | Decision 8 | `sandbox.TestIsolaitDirsNeverExposed` | bind `$XDG_STATE_HOME/isolait` instead of the per-agent home | fast |
| hardening | Only the system dirs, the agent's resolved install root, explicit `tools` and (opt-in) filtered host PATH entries are exposed; a generic `bin` launcher dir is never bound wholesale; symlinks to unmounted targets warn | Spec: Binary exposure | `sandbox.TestAgentBehindSymlink`, `TestAgentInGenericBinDirBindsOnlyTheFile`, `TestInheritPathFilter`, `TestToolsRootsAndDedupe`, `TestDanglingLinksWarn` | make `--inherit-path` unconditional (verified: five assertions fail, incl. `/opt` dirs on this host) | fast |
| hardening | End to end on the real kernel: an agent behind a symlink runs by name, the launcher dir and unrequested PATH dirs are invisible, `--inherit-path` exposes only the allowed one | Spec: Binary exposure | `sandbox.TestBinaryExposure` | never expose the agent's install root (verified: agent no longer runs) | security |
| 1.3 | The init shim is PID 1 in the sandbox and reaps orphans (no zombies); a fast exit is always attributed and reported after "started". (The daemon no longer relaunches the agent: a session ends with its agent, rows below; the shim's own respawn capability stays covered by `initshim.TestRespawnInSameShim`.) | Decision 4 (init shim) | `sandbox.TestInitShimLifecycle`, `initshim.TestManyFastExits`, `initshim.TestRespawnInSameShim` | disable the reaper (verified: exit never reported, test fails after 10 s) | security + fast |
| hardening | A shim that is not PID 1 never broadcasts `kill(-1)`; shutdown from the test shim leaves an unrelated process alive | Decision 4 | `initshim.TestShutdownLeavesUnrelatedProcessesAlone` | call `kill(-1, SIGKILL)` unconditionally in `killAll` (would kill the user's session; the test guards it) | fast |
| hardening | The shim ends when the daemon's control socket closes, and shutdown kills its children; bad requests do not kill it | Decision 4 | `initshim.TestShimEndsWhenDaemonDisappears`, `TestShutdownKillsChildren`, `TestBadRequestsDoNotKillTheShim` | ignore EOF on the control socket | fast |
| hardening D5 | A healthy sandbox's live mountinfo matches its plan exactly: every planned mount with the right filesystem, device, source path and flags (nosuid, nodev, ro where planned), host submounts under bwrap's recursive binds accounted for, `/dev` children allowed, nothing unplanned or stacked | Decision 5 (start-time verification) | `mountcheck.TestHealthySandboxMatchesItsPlan`, `sandbox.TestLaunchVerifiesAllBindKinds`, `sandbox.TestInitShimLifecycle` | change a comparison rule in `Compare` | fast + security |
| hardening D5 | Every kind of mismatch is reported: injected bind, missing mount, `ro` omitted, `nosuid` omitted, wrong source dir on the right device, wrong filesystem, dropped or writable host submount, stacked mount, unknown `/dev` child, `--ro` workspace that is writable, writable mask | Decision 5 | `mountcheck.TestMismatchesAreReported`, `TestWorkspaceAndMaskEntries` | skip any one check | fast |
| hardening D5 | A start whose mounts differ from the plan is aborted before any process runs, with a diff | Decision 5 | `sandbox.TestStartVerificationAbortsOnMisconfiguration` | skip `mountcheck.Verify` in `Launch` (verified: the process that must never run ran) | security |
| 5.x | A session lives with its agent: exit (with its status reaching an attached client) ends it and leaves no process, mount or directory; `start -d` runs the shell at once on 80x24 and lists it as detached; an agent that fails within 2 s fails the start with its status and output tail and leaves nothing; prepare-then-run: mount and port added to a detached shell are present after attach, in the same process | Spec: Session lifetime | `daemon.TestAgentExitEndsTheSession`, `TestDetachedShellRunsAndEndingItEndsTheSession`, `TestStartupFailureLeavesNothing`, `TestPrepareThenRun` | M107, M108, M109 | security |
| hardening | A session's whole lifecycle on the real kernel: Launch verifies mounts and answers `ping`; `status` shows detached, the workspace, only declared env *names* and no secrets; `stop` returns quickly with the daemon process, every sandbox process, all mounts (nothing leaks into the host mount namespace) and the runtime dir gone; the per-agent home persists | Spec: Stop and cleanup; Session status | `daemon.TestSessionLifecycle` | stop removing the runtime dir in `Run` (verified: stop takes 15 s and the test fails) | security |
| 1.3 | Killing the daemon takes the sandbox with it (`--die-with-parent`) and `list` removes the leftover directory; a failed start leaves no process or mount | Spec: Session lifetime | `daemon.TestDaemonKilledTakesTheSandboxWithIt`, `TestFailedStartLeavesNothingRunning` | drop `--die-with-parent` | security |
| hardening | Control-channel hygiene: target resolution never accepts path-like ids, stale sessions are removed but a start in progress is not, an unresponsive daemon is killed and cleaned up, two sessions are independent | Spec: Session targeting; List sessions | `daemon.TestResolveTarget`, `TestListRemovesStaleKeepsStarting`, `TestStopKillsAnUnresponsiveDaemon`, `TestTwoSessionsAreIndependent`, `cli.TestListStatusStop` | accept `../` in `ResolveTarget` | fast + security |
| hardening | `start` refuses `/`, the home directory and any directory that contains or sits inside isolait's config, state or runtime directory (string-based until the dev+inode deny list in 6.1) | Decision 3 / Decision 8 | `cli.TestCheckWorkdir` | drop the `related` check | fast |
| S1 | The session's `limits.pids` bounds a fork bomb inside the sandbox; the uncapped control run proves the bomb is real (400 processes), the capped run holds at most the cap and the shell reports refused forks | Decision 4 (resource limits) | `sandbox.TestForkBombIsBoundedByTheSessionScope` | run the scope without `TasksMax` (verified: 402 processes held) | security |
| S1 | The daemon starts inside `isolait-<sid>.scope` with the configured `TasksMax`, `MemoryMax` and `CPUQuota`, `status` reports usage, and the scope disappears on stop | Decision 4 | `daemon.TestLimitsAppliedThroughScope`, `daemon.TestScopeArgs`, `daemon.TestReadUsage` | drop a `-p` property from `ScopeArgs` | fast + security |
| S1 | Without a systemd user manager (or when the scope fails) the session still starts and `status` says why limits are unavailable; with `limits.required` the start is refused | Decision 4 | `daemon.TestLimitsUnavailableIsVisibleAndNotFatal`, `daemon.TestRequiredLimitsRefuseToStartWithoutSystemd`, `config.TestLimitsDefaultsMergeAndValidation` | silently ignore a failed scope | fast + security |
| 1.8 | The output sanitizer drops every OSC except OSC 8 (clipboard writes, titles, colour queries), all DCS/APC/PM/SOS strings, every `CSI ... t` and ENQ; consumes bracketed-paste toggles; forwards colours, cursor movement, hyperlinks and the alternate screen unchanged; sequences split at any byte boundary give the same output; random mixed streams never forward a forbidden sequence; over-long sequences are bounded | Decision 4 (sanitizer) | `term.TestSanitizeTable`, `TestSplitReadsGiveTheSameOutput`, `TestRandomStreamsNeverLeakForbiddenSequences`, `TestModesAreTracked`, `TestOverlongSequencesAreBounded` | M23 to M27 | fast |
| 1.8 | The daemon owns the PTYs and every PTY byte (agent, unattended agent, exec) goes through one `output()` function, the seam for a future log tee or scrollback; an unattended agent is drained and never blocks on a full terminal (3 MB test); output is raw (the client sanitizes) | Decision 4 (PTY ownership, scrollback seam) | `daemon.TestAllPTYOutputFlowsThroughTheSingleOutputPath`, `TestUnattendedAgentNeverBlocksOnOutput` | M28 | fast |
| 1.8 | One client at a time per agent; attach starts the agent, reattach to a running agent restores its alternate-screen mode and asks it to repaint; an agent that exited is reported with its code and ends the session (a later attach is refused); detach keeps it running; resize reaches the terminal | Spec: Detach and attach; Agent restart | `daemon.TestAttachStartsAgentAndRelaysInput`, `TestSecondAgentClientIsRejected`, `TestDetachKeepsAgentRunningAndReattachRestoresModes`, `TestAgentExitIsReportedAndEndsTheSession`, `TestResizeReachesTheTerminal`, `TestRedrawFrameSignalsTheAgent` | M29, M30, M34 | fast |
| hardening | `exec` runs a new process on its own PTY in the same sandbox, resolves commands on the sandbox PATH, never outlives its client, and does not change the agent's state; hellos are validated (mode, command, TERM replaced when it is not a safe name, window size clamped) | Spec: Exec in a running sandbox | `daemon.TestExecRunsInTheSandboxAndReportsExit`, `TestExecDoesNotOutliveItsClient`, `TestExecOfAMissingCommandIsRefused`, `TestBadHellosAreRefused`, `TestTermIsSanitizedAndSizeClamped` | M31, M32, M33 | fast |
| 1.3 | On the real kernel: attach and exec reach shells inside the sandbox (cwd `/workspaces/<name>`, the fake home, the user's uid, a real tty, the requested size); a second shell sees the same mounts; **nothing in the sandbox can find or reach the daemon's control or attach sockets**; detach and reattach return to the same shell | Spec: Control surface unreachable from sandbox | `daemon.TestAttachAndExecInTheRealSandbox` | stop mounting the runtime dir into the plan (covered by `sandbox.TestIsolaitDirsNeverExposed`); drop the sandbox | security |
| hardening | The attach frame protocol: round trip of every frame type, oversized and truncated frames rejected | Decision 4 | `attach.TestFramesRoundTrip`, `TestOversizedAndTruncatedFramesAreRejected` | n/a | fast |
| 1.8 | The leader key is recognised only from real keyboard input: never inside a bracketed paste (also not when pasting into the prompt), a paste cancels a pending leader, paste markers are stripped unless the agent asked for them, a lone Escape is released by `Flush` and not delayed for ever, input split at any byte boundary gives the same decisions, random paste traffic never produces a detach or prompt | Spec: Leader key from real input only | `term.TestLeaderCommands`, `TestLeaderInsidePasteIsNeverRecognised`, `TestPasteIntoThePromptGoesToThePrompt`, `TestPasteCancelsAPendingLeader`, `TestLoneEscapeIsReleasedByFlush`, `TestSplitInputGivesTheSameEvents`, `TestRandomPastesNeverTriggerTheLeader`, `TestParseLeader` | M35 to M39 | fast |
| 1.8 | The relay sanitizes agent output before it reaches the terminal (also sequences split across frames) and forwards keyboard input; leader then d detaches; an exit frame ends it with the code; a refused attach is an error; a dropped connection or closed input ends it cleanly; paste markers are kept only for an agent that enabled bracketed paste, and the agent's own paste-mode toggle never reaches the terminal; a lone Escape reaches the agent | Decision 4 (relay) | `relay.TestOutputIsSanitizedAndInputForwarded`, `TestLeaderDetaches`, `TestExitFrameEndsTheRelayWithTheCode`, `TestRefusedAttachIsAnError`, `TestDroppedConnectionAndClosedInputEndTheRelay`, `TestPasteMarkersAreStrippedUnlessTheAgentAsked`, `TestLoneEscapeReachesTheAgent` | M40, M43, M45, M46 | fast |
| 1.8 | With a real terminal (a pty): raw mode (no local echo), bracketed paste enabled on the real terminal, the hello carries its size, window-size changes are forwarded, and on exit the terminal is restored exactly (termios) and left usable (alternate screen, mouse, cursor, colours reset) | Decision 4 (relay) | `relay.TestRealTerminalRawModePasteModeSizeAndRestore`, `pty.TestRawModeAndRestore`, `pty.TestSizeRoundTrip` | M41, M42, M44 | fast |
| 1.8 | End to end through the real binary on a real pty: `start` on a terminal attaches and the shell runs inside the sandbox (cwd, a real tty, the terminal's size); the agent's OSC 52 never reaches the terminal; leader then d detaches with status 0 and the session lists as detached; `attach` with no argument uses the most recently used session and finds the shell state intact; `status` says attached; the agent's exit status propagates and the session is gone (nothing to attach to); an alternate-screen agent is restored on reattach and left cleanly on detach | Spec: Daemon-hosted sessions; Detach and attach; List sessions; Session targeting | `cli.TestStartAttachDetachReattachExit`, `cli.TestAlternateScreenAndTerminalRestoreAcrossDetach` | M47 to M50 | security |
| 1.3 | `exec` on a terminal runs in the same sandbox, propagates the exit status, needs a target (the error lists the sessions), does not start the agent, and the process dies when its client's terminal goes away; `attach` and `exec` refuse to run without a terminal | Spec: Exec in a running sandbox; Session targeting | `cli.TestExecOnATerminal`, `cli.TestAttachAndExecNeedATerminal` | M49, M51 | security |
| 1.8 | The leader prompt: on a normal screen it is an overlay on the alternate screen (closing it restores the agent's screen exactly, no repaint); over an alternate-screen app it overwrites the bottom row between a saved and restored cursor and asks the app to repaint, restoring a hidden cursor; agent output is held while it is open and shown after; what is typed in it never reaches the agent; Escape dismisses without running anything; a command's text is shown with control characters removed so it cannot inject escape sequences; with no prompt callback the key typed after the leader goes to the agent | Spec: In-session command prompt | `relay.TestPromptOnANormalScreenIsAnOverlayThatRestoresTheScreen`, `TestPromptOverAnAlternateScreenAppRepaintsIt`, `TestEscapeDismissesAndTypingGoesBackToTheAgent`, `TestPromptResultCannotInjectEscapeSequences`, `TestWithoutAPromptCallbackTheLeaderColonDoesNothing`, `TestDisplayText`, `TestEditor` | M52 to M56, M58, M59 | fast |
| 1.8 | Prompt commands run in this process with the session you are attached to as the target, with shell-style quoting; commands that attach, start another session or are internal are refused; errors and bad lines are reported as text | Spec: In-session command prompt | `cli.TestPromptRunnerTargetsTheCurrentSessionAndRefusesAttaching`, `cli.TestTokenize` | M57 | fast |
| 1.8 | End to end on a real pty: `leader :` opens the overlay, `status` shows this very session's status on one row, the prompt closes by itself, `attach` is refused, a dismissed `:stop` leaves the session running and the agent usable, and `:stop` really ends the session you are in | Spec: In-session command prompt | `cli.TestLeaderPromptInASession` | M57 | security |
| 1.6 | The destination policy refuses loopback, RFC 1918, carrier-grade NAT, link-local, multicast, cloud-metadata space (named as such), unspecified and reserved ranges, documentation and benchmarking ranges, the host's own addresses and the gateway, and all IPv6; an IPv4-mapped IPv6 address is judged as the IPv4 address; allowed addresses next to each blocked range stay allowed; 200,000 random addresses agree with an independent reference | Decision 5 (dial-time policy) | `netd.TestPolicyTable`, `TestPolicyAgreesWithAReferenceOnRandomAddresses`, `TestBlockedErrorNamesTheAddress` | M61 to M65 | fast |
| 1.6 | The policy also runs at dial time on the socket address actually connected, after name resolution (DNS rebinding: `localhost` resolves to loopback and is refused before any packet is sent); an unparsable address fails closed | Decision 5 | `netd.TestControlRefusesAtDialTimeAfterNameResolution`, `TestControlFailsClosedOnAnUnparsableAddress` | M60 | fast |
| 1.6 | The TCP forwarder carries 4 MiB intact both ways, forwards half-closes, dials the upstream before the guest's handshake completes (a connect with a 700 ms upstream dial takes at least that long), and a refused upstream is a refused guest connect, not connect-then-reset | Decision 5 (dial-before-handshake) | `netd.TestTCPForwardsBothWaysIntact`, `TestHalfCloseIsForwarded`, `TestRefusedUpstreamIsARefusedGuestConnect`, `TestHandshakeCompletesOnlyAfterTheUpstreamAnswered` | M66 | fast |
| 1.6 | At the engine: blocked destinations (private, metadata, CGNAT, host address, documentation) are refused without ever reaching the dialer; the gateway accepts only DNS; the connection limit holds and frees slots; the engine's own dialer enforces the policy at dial time | Decision 5; Spec: Private and local ranges blocked | `netd.TestBlockedDestinationsNeverReachTheDialer`, `TestGatewayAcceptsOnlyDNS`, `TestConnectionLimit`, `TestDefaultDialerRefusesLoopbackAtDialTime` | M67, M68, M72, M73 | fast |
| 1.6 | DNS to the gateway over UDP and TCP is answered by the host resolver (a TCP guest gets a TCP upstream), the answer comes from the gateway so the host resolver's address is never exposed, malformed messages and responses are dropped without reaching the resolver, and a name whose answer is a private address resolves but the connection to it is refused | Spec: DNS resolution; Name resolving to a private address | `netd.TestDNSOverUDPIsAnsweredByTheHostResolver`, `TestDNSOverTCPIsAnswered`, `TestMalformedDNSIsDropped`, `TestNameResolvingToAPrivateAddressIsRefused`, `TestResolvConfParsing` | M71, M74 | fast |
| 1.6 | Non-DNS UDP (to the gateway on another port, to a public address on 53 or any port) and ICMP echo are dropped and the stack never answers a ping for an address it does not own | Spec: Unsupported traffic dropped | `netd.TestNonDNSUDPIsDropped`, `TestICMPIsDropped` | M69, M70 | fast |
| 1.6 | The network engine process has no mount authority: a seccomp filter denies the mount family (`mount`, `umount2`, `pivot_root`, `chroot`, `open_tree`, `move_mount`, `fsopen`/`fsconfig`/`fsmount`/`fspick`, `mount_setattr`), swap, reboot, kexec, module loading, ptrace, cross-process memory access, `unshare` and file-handle opening, on every thread including threads created later, while `setns` stays allowed; in the broker namespace `mount` works before the filter and is `EPERM` after it | Decision 5 (`netd` has no mount capability) | `harden.TestSeccompDeniesDangerousCallsOnEveryThread`, `TestExecWithCapsAndNoMountAuthority`, `TestProgramLayout`, `TestEveryDeniedCallIsDistinctAndTheTableIsComplete` | M75, M76, M79 | fast + security |
| 1.6 | The engine process, re-executed with a reduced bounding set (this works in cgo builds, where per-thread capability changes do not), keeps exactly `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` (effective, permitted and bounding), no inheritable or ambient capabilities, on every one of its threads | Decision 5 | `harden.TestExecWithCapsAndNoMountAuthority` | M77, M78 | security |
| 1.6, 1.7 | On the real kernel, through a real session: the sandbox sees only `lo` and the managed `tap0`; IPv6 is disabled (no IPv6 address anywhere); `/etc/resolv.conf` names only the gateway; a name lookup is answered by the host resolver; TCP to a public address is forwarded; an unknown name does not resolve | Spec: Outbound TCP to the internet; DNS resolution; Isolation from host networking | `daemon.TestSandboxNetworkEndToEnd` | M80, M81, M82, M86 | security |
| 1.6 | The sandbox cannot reach private, LAN, CGNAT, metadata, gateway (other than DNS) or host-loopback addresses, nor an address its own DNS answer named, nor the host's own address | Spec: Private and local ranges blocked; Isolation from host networking | `daemon.TestSandboxCannotReachPrivateLocalOrMetadataAddresses`, `netd.TestTheEnginePolicyRefusesTheHostsOwnAddresses` | M85 | security + fast |
| 1.6 | A closed upstream port is a refused connect inside the sandbox (not a connect that succeeds and then resets), quickly | Spec: Connection semantics | `daemon.TestClosedUpstreamPortIsRefusedNotAccepted` | M66 | security |
| 1.6 | The sandbox holds no network capability: bringing `tap0` down, setting an address, raw and packet sockets are all refused | Spec: Enforcement outside the sandbox | `daemon.TestSandboxCannotChangeItsNetwork` | n/a (the sandbox's capabilities are dropped; see M02/M03 family) | security |
| 1.6 | The engine process runs hardened on every thread: exactly `CAP_NET_ADMIN`+`CAP_SYS_ADMIN` (permitted, effective, bounding; nothing inheritable or ambient), `no_new_privs`, a seccomp filter; its pid does not exist inside the sandbox and a `kill -9 -1` from the sandbox leaves it and the network working | Decision 5; Spec: Enforcement outside the sandbox | `daemon.TestEngineProcessIsHardenedAndSurvivesSandboxSignals` | M83, M84 | security |
| 1.6 | A dead engine is reported by `status` (`network: down: ...`) without ending the session; an engine that fails to start (here: a bad flag) fails the whole session start with its error text and leaves no process behind | Decision 5 | `daemon.TestEngineDeathIsReportedAndDoesNotEndTheSession`, `daemon.TestFailingEngineFailsTheStartAndLeavesNothing` | n/a | security |
| 1.6 | The sandbox is held (`--block-fd`) after its namespaces exist and released only after the engine reports ready: no sandbox process runs before its network is hardened and up | Decision 5 (start order) | every daemon session test (the init shim answers only after release); `daemon.TestSandboxNetworkEndToEnd` | M86 | security |
| 1.2, 1.9 | A hot mount is visible, `.isolait` is masked, a read-only mount is never writable and cannot be remounted; a protected path or any ancestor is refused by dev+inode (also through symlinks, and a path swapped for a symlink after validation); a busy mount is reported with its processes and `--force` detaches it; a mismatch with the plan after a change is rolled back | Decisions 2, 3, 5 | `mounts.TestDenyList*`, `TestOpenSourceDescriptorIsStable`, `daemon.TestHotMount*`, `TestRemoveBusyForcedAndSwitch`, `TestUnplannedMountIsRolledBack`, `cli.TestMountAndUnmountCommands` | M87 to M94 | fast and security |
| 1.7 | A port grant is a listener on the sandbox loopback forwarded to host `127.0.0.1` only: refused before `allow` and after `deny`, live connections end on `deny`, a partial range closes only what is open, a service bound to a non-loopback host address is unreachable, UDP and oversized ranges are rejected | Decision 5 | `netd.TestParsePorts`, `TestForwardingAndClosing`, `daemon.TestPortGrant*`, `TestPortRangeGrantAndPartialClose`, `cli.TestAllowAndDenyPortCommands` | M95 to M99 | fast and security |
| 1.3, 1.5, 1.7 | The isolation gate: from inside a live session no capabilities (effective and bounding sets empty, no_new_privs), mounting fails, a nested user namespace fails, only `lo` and the managed `tap0` exist, the host home, runtime, state and the control and attach sockets are invisible, host secrets are absent, uid is the caller's | Decisions 1, 4, 7 | `daemon.TestIsolationRegressionSuite` plus the tests named in `scripts/isolation.sh` | M100 to M102 | security (gate) |
| workflow | The whole user workflow works in one sequence: start, detach, attach (agent state kept), exec, mount, port grant, unmount, agent exit ends the session, prepare a detached shell (mount) then attach, stop leaves nothing | Spec: all | `cli.TestFullWorkflow` | n/a | security |
| netlink | The rtnetlink messages (link up, address, default route) are well formed and kernel errors are parsed | Decision 5 | `netd.TestNetlinkMessagesAreWellFormed`, `TestAckErrorParsing` | n/a | fast |
| audit F1 | The sandbox shares no kernel keyring access with the host user: `keyctl`, `add_key`, `request_key`, `syslog`, `perf_event_open`, `process_vm_readv` are refused with EPERM from inside, `io_uring_setup` with ENOSYS, ordinary `ptrace` of a child still works | `audit-findings-hardening` D1 (seccomp deny list) | `sandbox.TestSeccompDenyListInTheSession` | M110 (no `--seccomp`), M112 (keyring group missing) | security |
| audit F1 | Host canary keys are unreadable, unrevokable and unlisted from inside (`/proc/keys` masked, `keyctl` refused) and unchanged afterwards; each mechanism is asserted alone | D1, D2 (proc masks), D4 | `sandbox.TestKeyringsAreNotSharedWithTheHost` | M111 (mask dropped), M110 | security |
| audit F1 | The program denies a foreign architecture and the x32 ABI, honours a per-call errno, allows everything else; every table name resolves or is marked absent for the architecture | D1 | `harden.TestDenyProgram`, `sandbox.TestEveryDeniedSyscallResolves`, `sandbox.TestMisspeltSyscallIsAnError` | M113 (x32 check removed) | fast |
| audit F2 | Foreign host mounts below system directories (WSL driver store, GPU overlays, fuse) are hidden by an empty read-only directory; real partitions are kept; the mount check accepts the mask and still catches a missing one | D3 | `sandbox.TestForeignSubmounts`, `sandbox.TestForeignSubmountsAreMasked`, `plan.TestRoTmpfsRendersAReadOnlyRemount` | M114 (no masks), M115 (fuse not recognised) | fast, security |
| audit | Kernel log and kernel addresses are not readable from inside (`dmesg` refused, no `/dev/kmsg`, `/proc/kallsyms` shows zeros) and common developer tools (git, node, python3, go, strace when installed) run under the filter | D1, task 3.1 | `sandbox.TestKernelLogAndAddressesAreNotReadable`, `sandbox.TestDeveloperToolsRunUnderTheFilter` | M110 | security |
| audit | The probes the audit tools run, on every security-tier pass: no capabilities (effective, bounding, ambient), `NoNewPrivs`, a seccomp filter installed, no `/run`, `/mnt`, `/init`, `/dev/kvm` or docker socket, no socket outside `/usr`, user namespaces and `mount` refused, only the session's processes visible | security-audit-tests 2.1 | `sandbox.TestAuditProbes` | M110 (no filter), M101, M102 | security |

## Host-assumption canaries

| Spike | Host behaviour | Canary | Control that proves it can fail | Tier |
|---|---|---|---|---|
| tools | bwrap is at least 0.8 and still documents every flag the sandbox argv uses (`--disable-userns`, `--as-pid-1`, `--info-fd`, `--block-fd`, `--unshare-cgroup-try`, `--uid`, `--gid`, ...) | `canary.TestCanaryBwrapFeatures` | n/a: it reads the tool | security |
| 1.1, 1.3 | A mount the broker makes under the stage appears in the sandbox; the sandbox's `/workspaces` is a slave (nothing leaks back, nothing is shared); an unmount reaches the sandbox | `canary.TestCanaryMountPropagation` | n/a: propagation is the positive result | security |
| 1.2 | Even with capabilities the sandbox cannot remount a propagated read-only mount read-write (`MNT_LOCKED`) | `canary.TestCanaryMountsAreLocked` | n/a | security |
| 1.4 | An `open_tree` + `mount_setattr` + `move_mount` clone is never writable from its first visible instant | `canary.TestCanaryReadOnlyCloneIsNeverWritable` | `mount --bind` + `remount,ro` lets all 300 writes through (verified 3 of 3) | security |
| 1.5 | Nested user namespaces are blockable with `--disable-userns` under the broker's own nesting, even with capabilities | `canary.TestCanaryNestedUsernsBlocked` | the same probe without the flag reports the nested userns allowed (the test asserts this control) | security |
| 1.6, 1.7 | A tap device can be created in a private network namespace and stays invisible outside it | `canary.TestCanaryTapInPrivateNetns` | skips without `/dev/net/tun` | security |
| S1 | A systemd user scope applies `TasksMax` and `MemoryMax`, keeps a process that forked away from its launcher, and `cgroup.kill` is writable by the user and removes it | `canary.TestCanaryCgroupScope` | skips without a user manager | security |

## Mutations (`make mutations`)

Each mutation is applied by `scripts/mutations.py` to a scratch copy; the named tests must fail. Verified caught
(102 of 102) on 2026-11-17.

| Id | Regression | Must fail |
|---|---|---|
| M01 | Broker without `CLONE_NEWNS` | `broker.TestCommandRecipe`, `TestBrokerNamespace` |
| M02 | No `--disable-userns` | `sandbox.TestHardeningFlags`, `TestBaselineIsolation`, `TestNestedUsernsOptIn` |
| M03 | No `--unshare-net` | `sandbox.TestHardeningFlags`, `TestBaselineIsolation` |
| M04 | No `--die-with-parent` | `sandbox.TestHardeningFlags` |
| M05 | Environment inherited by default | `sandbox.TestBuildEnv` |
| M06 | `--inherit-path` always on | `sandbox.TestInheritPathFilter`, `TestAgentBehindSymlink` |
| M07 | Agent install root never exposed | `sandbox.TestAgentBehindSymlink`, `TestBinaryExposure` |
| M08 | Workspace clone without the read-only attribute | `mounts.TestWorkspaceMountPrimitive` |
| M09 | Recursive clone (host submounts carried along) | `mounts.TestWorkspaceMountPrimitive` |
| M10 | `.isolait` mask skipped | `mounts.TestWorkspaceMountPrimitive` |
| M11 | Mount verification skipped at launch | `sandbox.TestStartVerificationAbortsOnMisconfiguration` |
| M12 | Mount flag checks disabled | `mountcheck.TestMismatchesAreReported`, `TestWorkspaceAndMaskEntries` |
| M13 | Workspace config applied without trust | `config.TestUntrustedWorkspaceConfigIgnoredEntirely`, `TestTrustAppliesAndModificationRevokes` |
| M14 | Workspace config symlinks followed | `config.TestWorkspaceSymlinksRefused` |
| M15 | Path-like session ids accepted | `daemon.TestResolveTarget` |
| M16 | `start` workdir guard disabled | `cli.TestCheckWorkdir` |
| M17 | Runtime dir with group/other access accepted | `session.TestEnsurePrivateDirRefusals` |
| M18 | Duplicate plan destinations accepted | `plan.TestAddRejects` |
| M19 | Scope without `TasksMax` | `daemon.TestScopeArgs` |
| M20 | Memory limit never passed to the scope | `daemon.TestScopeArgs` |
| M21 | Init shim never reaps or reports exits | `initshim.TestSpawnExitCodeAndOutput` |
| M22 | Daemon leaves its runtime dir behind | `daemon.TestSessionLifecycle` |
| M23 | Every OSC forwarded (clipboard, titles) | `term.TestSanitizeTable`, `TestRandomStreamsNeverLeakForbiddenSequences` |
| M24 | `CSI ... t` window manipulation forwarded | same |
| M25 | DCS, APC, PM and SOS forwarded | same |
| M26 | Bracketed-paste toggles forwarded to the terminal | `term.TestSanitizeTable`, `TestModesAreTracked` |
| M27 | A partly received sequence is forgotten between reads | `term.TestSplitReadsGiveTheSameOutput`, `TestRandomStreamsNeverLeakForbiddenSequences` |
| M28 | An unattended agent is no longer drained (it would block on a full PTY) | `daemon.TestUnattendedAgentNeverBlocksOnOutput` |
| M29 | A second client can attach to an attached agent | `daemon.TestSecondAgentClientIsRejected` |
| M30 | Reattach does not restore the agent's alternate-screen mode | `daemon.TestDetachKeepsAgentRunningAndReattachRestoresModes` |
| M31 | An exec process outlives its client | `daemon.TestExecDoesNotOutliveItsClient` |
| M32 | `TERM` from the client is passed on unchecked | `daemon.TestTermIsSanitizedAndSizeClamped` |
| M33 | Window size from the client is not clamped | `daemon.TestTermIsSanitizedAndSizeClamped` |
| M34 | The exit frame is never sent | `daemon.TestAgentExitIsReportedAndEndsTheSession` |
| M35 | The leader key is recognised inside a bracketed paste | `term.TestLeaderInsidePasteIsNeverRecognised`, `TestRandomPastesNeverTriggerTheLeader` |
| M36 | Paste markers forwarded to an agent that did not ask for them | `term.TestLeaderInsidePasteIsNeverRecognised` |
| M37 | A held lone Escape is never released | `term.TestLoneEscapeIsReleasedByFlush` |
| M38 | Leader twice does not send a literal leader | `term.TestLeaderCommands` |
| M39 | A paste does not cancel a pending leader | `term.TestPasteCancelsAPendingLeader` |
| M40 | Agent output reaches the terminal unsanitized | `relay.TestOutputIsSanitizedAndInputForwarded` |
| M41 | Bracketed paste is not enabled on the real terminal | `relay.TestRealTerminalRawModePasteModeSizeAndRestore` |
| M42 | The terminal is not restored on exit | same |
| M43 | The agent's bracketed-paste request is not tracked | `relay.TestPasteMarkersAreStrippedUnlessTheAgentAsked` |
| M44 | Window-size changes are not forwarded | `relay.TestRealTerminalRawModePasteModeSizeAndRestore` |
| M45 | A held lone Escape is never released | `relay.TestLoneEscapeReachesTheAgent` |
| M46 | Detach is not sent to the daemon | `relay.TestLeaderDetaches` |
| M47 | Attach is not recorded as use (the session's recency is not updated) | `daemon.TestAttachAndDetachRecordUseButExecDoesNot` |
| M104 | Sessions are not ordered by recency (targeting and `list` ignore it) | `daemon.TestResolveTargetFollowsTmuxSequence`, `daemon.TestListOrdersByRecency` |
| M105 | `attach` does not prefer an unattached session | `daemon.TestAttachPrefersTheNewestUnattachedSession` |
| M106 | `kill-server` stops only one of several sessions | `cli.TestKillServer`, `cli.TestKillServerEndToEnd` |
| M107 | The session survives its agent's exit (no teardown) | `daemon.TestAgentExitIsReportedAndEndsTheSession`, `daemon.TestAgentExitEndsTheSession` |
| M108 | A start whose agent fails at once is not reported as failed (session left behind, no status or output) | `daemon.TestWaitStartupReportsAnImmediateFailure`, `daemon.TestStartupFailureLeavesNothing` |
| M109 | `start -d` does not start the agent | `daemon.TestDetachedShellRunsAndEndingItEndsTheSession`, `daemon.TestPrepareThenRun` |
| M48 | The agent's exit status is not propagated | same |
| M49 | An exec'd process's exit status is not propagated | `cli.TestExecOnATerminal` |
| M50 | `start` on a terminal does not attach | `cli.TestStartAttachDetachReattachExit` |
| M51 | `attach` and `exec` run without a terminal | `cli.TestAttachAndExecNeedATerminal` |
| M52 | Agent output is not held while the prompt is open | `relay.TestPromptOnANormalScreenIsAnOverlayThatRestoresTheScreen` |
| M53 | The prompt never uses the alternate-screen overlay | same |
| M54 | No repaint after the prompt overwrote an alternate-screen app's bottom row | `relay.TestPromptOverAnAlternateScreenAppRepaintsIt` |
| M55 | A command's output is shown with its control characters | `relay.TestPromptResultCannotInjectEscapeSequences` |
| M56 | Escape does not dismiss the prompt | `relay.TestEditor` |
| M57 | The prompt accepts `attach`, `start`, `exec` | `cli.TestPromptRunnerTargetsTheCurrentSessionAndRefusesAttaching` |
| M58 | A hidden cursor is not restored after the prompt | `relay.TestPromptOverAnAlternateScreenAppRepaintsIt` |
| M59 | The key typed after the leader is swallowed when no prompt exists | `relay.TestWithoutAPromptCallbackTheLeaderColonDoesNothing` |
| M60 | The dial-time policy hook allows everything | `netd.TestControlRefusesAtDialTimeAfterNameResolution` |
| M61 | IPv4-mapped IPv6 addresses are not judged as IPv4 | `netd.TestPolicyTable` |
| M62 | The carrier-grade NAT range is cut short | `netd.TestPolicyTable`, `TestPolicyAgreesWithAReferenceOnRandomAddresses` |
| M63 | The host's own addresses are allowed | `netd.TestPolicyTable` |
| M64 | The metadata address is no longer named as such | `netd.TestPolicyTable` |
| M65 | IPv6 destinations are allowed | `netd.TestPolicyTable` |
| M66 | A refused upstream completes the guest's handshake | `netd.TestRefusedUpstreamIsARefusedGuestConnect` |
| M67 | The engine skips the policy check before dialing | `netd.TestBlockedDestinationsNeverReachTheDialer` |
| M68 | The gateway accepts TCP on any port | `netd.TestGatewayAcceptsOnlyDNS` |
| M69 | UDP to anywhere is treated as DNS | `netd.TestNonDNSUDPIsDropped` |
| M70 | ICMP is no longer dropped | `netd.TestICMPIsDropped` |
| M71 | DNS messages are not validated | `netd.TestMalformedDNSIsDropped` |
| M72 | The connection limit is not enforced | `netd.TestConnectionLimit` |
| M73 | The engine's dialer has no dial-time policy | `netd.TestDefaultDialerRefusesLoopbackAtDialTime` |
| M74 | A TCP DNS query is sent upstream over UDP | `netd.TestDNSOverTCPIsAnswered` |
| M75 | `mount` is missing from the seccomp denylist | `harden.TestExecWithCapsAndNoMountAuthority` |
| M76 | The filter is installed on the calling thread only | `harden.TestSeccompDeniesDangerousCallsOnEveryThread` |
| M77 | Inheritable capabilities survive the re-exec | `harden.TestExecWithCapsAndNoMountAuthority` |
| M78 | The bounding set is not reduced | same |
| M79 | The filter's default for denied calls is allow | `harden.TestProgramLayout`, `TestSeccompDeniesDangerousCallsOnEveryThread` |
| M80 | IPv6 is not disabled in the sandbox's netns | `daemon.TestSandboxNetworkEndToEnd` |
| M81 | The sandbox gets no default route | same |
| M82 | The sandbox's resolver is not the gateway | same |
| M83 | The engine does not install its seccomp filter | `daemon.TestEngineProcessIsHardenedAndSurvivesSandboxSignals` |
| M84 | The engine keeps its full capabilities (no re-exec with a reduced set) | same |
| M85 | The engine's policy ignores the host's own addresses | `netd.TestTheEnginePolicyRefusesTheHostsOwnAddresses` |
| M86 | The sandbox runs without a network engine | `daemon.TestSandboxNetworkEndToEnd`, `TestEngineProcessIsHardenedAndSurvivesSandboxSignals` |
| M87 | A protected directory itself can be mounted | `mounts.TestDenyList` |
| M88 | A directory containing a protected one (home's parent, `/`) can be mounted | same |
| M89 | A directory inside an excluded one (state, runtime) can be mounted | same |
| M90 | The filesystem root can be mounted | same |
| M91 | Hot mounts skip the deny list | `daemon.TestHotMountRefusals` |
| M92 | Removing a busy mount ignores the blocking processes | `daemon.TestRemoveBusyForcedAndSwitch` |
| M93 | An unplanned mount after a hot mount is not detected | `daemon.TestUnplannedMountIsRolledBack` |
| M94 | Remove leaves the mount in place | `daemon.TestRemoveBusyForcedAndSwitch` |
| M95 | The grant's listener is created in the host's network namespace, not the sandbox's | `daemon.TestPortGrantReachableOnlyAfterAllowAndRefusedAfterDeny` |
| M96 | `deny` leaves live connections open | `netd.TestForwardingAndClosing` |
| M97 | UDP notation is not recognised as UDP | `netd.TestParsePorts` |
| M98 | The per-grant port cap is off by one | same |
| M99 | Opening an open port creates a second listener | `netd.TestForwardingAndClosing` |
| M100 | The sandbox keeps its capabilities (`--cap-drop ALL` removed) | `daemon.TestIsolationRegressionSuite` |
| M101 | Nested user namespaces are allowed (`--disable-userns` dropped) | same |
| M102 | The sandbox shares the host's network namespace | same |
| M103 | Launcher scripts' targets are not exposed (a wrapper in a system directory cannot run its binary) | `sandbox.TestLauncherInSystemDirRunsInSandbox` |

Not mutated on purpose: the `os.Getpid() == 1` guard before `kill(-1)` in the init shim (outside a PID namespace
it would signal every process the user owns; `initshim.TestShutdownLeavesUnrelatedProcessesAlone` guards it). Not
testable here: the control socket's peer-uid check (needs a second user; `ctl.TestPeerUIDIsChecked` covers the
credential read, and the 0700 runtime directory is the primary defence).

## Pending: assumptions whose code is not written yet

| Spike | Assumption | Design decision | Lands with | Guard test (planned) |
|---|---|---|---|---|
| 1.6 | A real agent reaching its real API through the engine | Decision 5 | 5.6 (manual, `e2e.md`) | n/a |
| 1.8 | A real Claude Code and OpenCode through the relay | Decision 4 | manual, `docs/manual-checks.md` | n/a |
| S2 to S4 | Landlock ceiling | `sandbox-hardening` D2 and D3 | deferred to Phase 2 | S2 to S4 spikes remain in the store; revisit triggers in the design |

## Security audit

The sandbox has been audited from the inside with public container-escape and privilege-escalation tools, not only with
its own tests. Each tool ran as the agent of a throwaway isolait session (separate runtime, state and config
directories), with the tool mounted read-only. Last run: 2026-11-18, WSL2 kernel 6.18.58.1, isolait at the
`session-ux-pickups` commits.

| Tool (as downloaded, sha256 prefix) | What it checks | Result |
|---|---|---|
| [linpeas](https://github.com/peass-ng/PEASS-ng) `linpeas.sh` (`07c54b206a3c0483`) | privilege-escalation vectors, capabilities, protections, container and cloud detection, sockets, network, kernel exploit registry | no capabilities, `NoNewPrivs` set, no container runtime socket, no kernel exploit matched, no cloud metadata, only `lo` and `tap0`; nothing notable in the system, process, network and user sections |
| [deepce](https://github.com/stealthcopter/deepce) `deepce.sh` (`a99f9dfe6509facc`) | Docker enumeration, escalation and escape | no Docker socket, user not in the docker group, escape CVE checks negative |
| [botb](https://github.com/brompwnie/botb) `botb-linux-amd64` (`3aae4a2bf41aedaa`) | break-out-the-box: container sockets, metadata services, Kubernetes secrets, recon | no Docker socket, no metadata service reachable, no Kubernetes secrets. Its "valid socket" report was a false positive: the sockets were created inside the sandbox by linpeas's own `gpg` run |
| hand probes | capabilities, namespaces, host paths, mounts, sockets, keyrings | host home, `/run`, `/mnt`, `/init`, `/dev/kvm`, docker sockets absent; user namespaces and `mount` blocked; PID namespace shows only the session's processes |
| home-profiles 2.1 | A `profile.toml` cannot set a global-only key (`leader`, `allow_userns`, `inherit_env`, `max_port_range`, `allow_sensitive_link`, `hints`) or select a profile; its keys and values are checked; `extends` cannot cycle or name a missing profile | Decision 6 (profile tier, key placement) | `config.TestProfileTomlRejectsKeysItMayNotSet`, `config.TestExtendsChainIsOrderedAndChecked` | accept global-only keys in `profile.toml` (M116) | fast |
| home-profiles 2.2 | A trusted workspace config may select an existing profile but cannot define links, merges or profiles (named error); an untrusted one is ignored, so it cannot select a profile either | Decision 6 (workspace may select, not define) | `config.TestWorkspaceMayNotDefineProfileContent`, `config.TestUntrustedWorkspaceConfigCannotSelectAProfile`, `config.TestHostileUntrustedWorkspaceIsIgnored` | accept `[[link]]`/`[[merge]]`/`extends` from a workspace config (M117); apply an untrusted workspace config's profile (M118) | fast |
| home-profiles 2.3 | Seeding never overwrites a file that exists in the live home; the declared part is read only when a home is first seeded (the manifest marks it)  | Decision 1 (declared and live parts), Decision 3 | `profile.TestSeedOrderKeepsLiveFilesAndWritesTheManifest`, `profile.TestSeededHomeNeverReadsTheDeclaredPartAgain`, `daemon.TestSessionHomeShowsTheSeededDeclaredFiles` | overwrite an existing live file on seed (M119); re-read the declared part of a seeded home (M120) | fast + security |
| home-profiles 3.1 | A link is copied only through the path policy: credential locations and credential-looking names are refused unless the exact path is in `allow_sensitive_link`; dangling, looping and special targets fail the start naming the link; a copied link is a regular file and the host file is untouched | Links (profile spec, section 3) | `profile.TestLinkRefusalsNameTheLink`, `profile.TestDanglingAndLoopingLinksFail`, `profile.TestChezmoiStyleTreeResolves`, `daemon.TestLinkedFileIsACopyTheAgentCanEdit`, `daemon.TestCredentialLinkRefusesTheStart` | drop the credential-location rule (M121); stop resolving home symlinks (M122) | fast + security |
| home-profiles 3.2 | merge-json writes only the managed top-level keys; other keys of a live file are kept; a missing file is created with only the managed keys; formatting and key order do not matter | merge-json (profile spec, section 3) | `profile.TestMergeKeepsLiveKeys`, `profile.TestMergeCreatesWithOnlyTheManagedKeys`, `profile.TestMergeIsFormattingAndOrderIndependent` | write only the managed keys over an existing live file (M123) | fast |
| home-profiles 4.2 | Push never overwrites a live-only edit, nor a conflict unless `--prefer` says so; a dry run writes nothing; every row of the decision table is as specified | Drift (profile spec, section 4) | `profile.TestDecideEveryRow`, `profile.TestSyncCopyFileScenarios`, `profile.TestSyncMergeKeyScenarios` | apply a live-only edit (M124); apply a conflict without `--prefer` (M125) | fast |
| home-profiles 4.3 | Pull refuses credential-looking names and files over 1 MiB unless `--force`; a declared link is never written through | Drift (profile spec, section 4) | `profile.TestPullRefusesCredentialLookingFiles`, `profile.TestPullRefusesEscapesAndLinks` | accept a credential-looking name without `--force` (M127) | fast |
| home-profiles 4.4 | Reset is refused while a session uses the profile (no `--yes`, no reset); a reset keeps the listed paths and reseeds from the declared part | Drift (profile spec, section 4) | `cli.TestProfileResetGuards`, `cli.TestResetRefusedWhileRunningThenKeepsPaths` (real kernel) | run reset while a session uses the profile (M126) | fast + security |
| home-profiles 4.5 | The profile commands are refused in a running session's leader prompt (they edit the host's configuration and profile homes) | Leader prompt (session spec) | `cli.TestPromptRunnerTargetsTheCurrentSessionAndRefusesAttaching` | allow `profile` in the prompt (M128) | fast |
| home-profiles 4.7 | The reminder to push is printed only when the declared part (a file, a link target or a `profile.toml`) changed since the last push; it reads no content; `hints = false` silences it; a push clears it | Reminder (profile spec, section 8) | `profile.TestReminderFingerprintSeesDeclaredChanges`, `profile.TestReminderIsQuietWhenNothingChanged`, `cli.TestPushReminderAndHintsSwitch` | print the reminder whatever the fingerprint says (M129) | fast |
| home-profiles 5.1 | An ephemeral session seeds its home from the declared part into its runtime directory, writes nothing under the state directory, and its home is gone when the session ends | Ephemeral homes (profile spec, section 5) | `daemon.TestEphemeralSessionLeavesNoTraceOnTheState`, `cli.TestEphemeralStartThroughTheBinary` (real kernel) | an ephemeral session writes to the persistent live home (M130) | security |
| home-profiles review fix | The host side (push, diff, pull, reset) never follows a symlink the agent planted in the live home, nor a declared symlink when pulling into it: each operation refuses naming the link, and the host file behind it is untouched | Live home is the agent's (profile spec, sections 1 and 4) | `profile.TestAgentPlantedLinksAreNeverFollowed` | drop the symlink refusal in `CheckNoLinks` (M131) | fast |
| egress-policy 1.1 | Allow and deny entries are strict: a host name (exact or leading `*.`), an IPv4 address or an IPv4 CIDR range; schemes, ports, paths, IPv6, uppercase, trailing dots and malformed wildcards are errors naming the entry; a wildcard under a user-content platform or over a top-level domain is refused unless `egress_allow_wildcards_ok` names it | Allow and deny lists (egress-policy spec, sections 3 and 4) | `netd.TestParseRuleRejects`, `netd.TestParseRuleAccepts`, `netd.TestUserContentWildcardsAreRefused` | accept a scheme-prefixed entry (M133); drop the user-content refusal (M132) | fast |
| egress-policy 1.2 | At every level the gateway, the host's own addresses, loopback, metadata, multicast and reserved space are refused; private ranges only at level `lan` or by an explicit address allow entry; a public address at `tool` and `safe` is refused as a direct address; deny wins over allow and over every level | Egress levels and evaluation order (egress-policy design, sections 1 and 3) | `netd.TestLevelMatrix`, `netd.TestLanLiftsOnlyThePrivateRanges`, `netd.TestDenyWinsAtEveryLevel`, `netd.TestAddressAllowAtToolAndSafe` | deny entries ignored (M134); `lan` also lifts metadata and host blocks (M135); direct IP permitted at `tool` (M136) | fast |
| egress-policy 2.1 | The DNS question is read exactly (one question, no compression pointer, labels and name within limits, no character a host name cannot carry); a name the policy refuses is answered NXDOMAIN by the gateway and the upstream is never asked; a denied name is refused at every level; at `tool` and `safe` an unreadable query is dropped | DNS filter (egress-policy design, section 2) | `netd.TestParseQuestionRejects`, `netd.TestToolRefusesUnlistedNamesWithoutAskingTheUpstream`, `netd.TestDeniedNameIsRefusedAtEveryLevelWithoutTheUpstream`, `netd.TestUnreadableQueryIsDroppedAtToolAndForwardedAtInternet` | forward unlisted names at `tool` (M137); refuse denied names only at `tool` (M138); accept a 64-byte label (M139) | fast |
| egress-policy 2.2 | The reply is read exactly (id, response bit, one question for the name asked, bounded records, CNAME chain of at most 8, no compression loop or forward pointer); records off the question's chain grant nothing; a grant lasts the TTL with a 300 s floor and 30 s slack, and only new connects are checked against it | Granted-address table (egress-policy design, section 2) | `netd.TestParseAnswerRejectsMalformedReplies`, `netd.TestParseAnswerIgnoresRecordsOffTheChain`, `netd.TestParseAnswerFollowsCNAMEChainInAnyOrder`, `netd.TestGrantLifetimeFloorAndExpiry`, `netd.TestGrantsAccumulateNamesAndAreBounded` | a backward-pointer check removed (M140); the TTL floor removed (M141); a lapsed grant still permitted (M142); a record off the chain accepted (M143) | fast |
| egress-policy 2.3 | At `tool` a connect reaches only an address granted for a live, allowed name, never a direct or private address; an explicit address allow entry reaches exactly that address; a grant lapsing does not cut an established connection but refuses a new connect | Connect only to resolved allowed names (egress-policy spec) | `netd.TestToolConnectsOnlyToAddressesGrantedForAllowedNames`, `netd.TestToolDirectAddressAllowEntry`, `netd.TestLongLivedConnectionSurvivesGrantLapse` | the allowed-name requirement dropped from the grant check (M144) | fast |
| egress-policy 2.4 | The DNS question and answer parsers never panic and never return out-of-bounds results on hostile input (fuzzed for 10 s each in `make test`; the seed corpora run in every plain test run) | DNS parsing is attack surface (egress-policy design, risks) | `netd.FuzzParseQuestion`, `netd.FuzzParseAnswer` | none: a fuzz target has no single guard line; the parser rejection tests (`netd.TestParseAnswerRejectsMalformedReplies`) are the guards | fast |
| egress-policy 3.1 | A workspace config can never set the level `lan` (refused naming the file and key, and an untrusted one is ignored); the user-content wildcard refusal is checked in every tier, the global config's `egress_allow_wildcards_ok` the only override; lists extend across tiers, the scalar level follows flags > workspace > profile > global | Configuration keys (egress-policy spec, configuration) | `config.TestWorkspaceLanIsRefusedThroughLoadAndNamedInTrust`, `config.TestUserContentWildcardsAreCheckedPerTier`, `config.TestEgressLevelPrecedenceForEveryCombination`, `config.TestEgressListsExtendAcrossEveryTier`, `cli.TestStartRefusesABadEgressFlagBeforeAnythingStarts` | accept `lan` from a workspace config (M145); skip the per-tier wildcard check (M146); lists replaced instead of extended (M147) | fast |
| egress-policy 3.2 | `isolait trust` prints the workspace file and then a block of its security-relevant keys (egress, egress_allow, egress_deny, profile, tools, env) before recording trust, and refuses a file the loader would refuse | Trust (configuration spec, who may widen) | `cli.TestTrustPrintsTheSecurityKeysBeforeTrusting`, `cli.TestTrustRefusesWorkspaceLanAndRecordsNothing` | hide the block (M148) | fast |
| egress-policy 3.3 | The session's policy reaches the engine as validated arguments and the engine validates them again (a bad policy fails the start before any namespace work); the start line states the effective policy and says when the sandbox has no network; a session at the default level with nothing selected has no route: names do not resolve and a direct connect is refused | Start line and the policy reaching the engine (egress-policy spec, sections 4 and 5) | `netd.TestEngineRefusesABadPolicyBeforeAnythingElse`, `cli.TestEgressStartLine`, `daemon.TestSessionAtToolWithNothingSelectedHasNoNetwork` (real kernel) | engine accepts a bad policy (M149); start line hides the no-network case (M150); the daemon drops the policy so the internet-level session loses its route (M151, real kernel) | fast + security |
| egress-policy 2.5 | A process at level tool that leaks data in the labels of queries for names outside the tool set gets NXDOMAIN for each query (UDP and TCP), and the upstream resolver, the only path off the host, is never asked; the name the tool set allows still resolves and connects | DNS exfiltration (egress-policy spec, network-egress: DNS exfiltration attempt) | `netd.TestDNSExfiltrationRegression` (engine), `daemon.TestDNSExfiltrationInASession` (real kernel, session) | pass-through at `tool` (M137 engine, M152 real kernel) | fast + security |
| egress-policy 4.2 | `allow egress` and `deny egress` change a running session without a restart (a level raises or lowers one step; host and CIDR entries add to the lists); a denied name closes the connection open through it and its name stops resolving; the daemon logs each change and `status` shows the policy and the changes | Runtime changes (egress-policy spec, runtime egress changes) | `daemon.TestAllowAndDenyEgressInARunningSession` (real kernel), `daemon.TestEgressLevelRules`, `cli.TestAllowAndDenyEgressWithoutArgumentsPrintHelp` | none of its own: the engine-side guards are rows 4.1 and 4.3 | fast + security |
| egress-policy 5.1 | The engine's refusal table is bounded (256 entries; the least recently seen is dropped), counts each refusal with first and last time, and gives the command that would allow it (none for a deny or an always-blocked address); a refused name fails fast as NXDOMAIN and a refused connect as a refused connection, both timed on the client; status shows the five most recent with their commands | Denial visibility (egress-policy spec, refusals are visible) | `netd.TestRefusalTableIsBoundedAndDropsTheLeastRecentlySeen`, `netd.TestRefusalsFailFastAndAreRecorded`, `netd.TestConnectFixOnlyWhereAnAllowWouldHelp`, `cli.TestStatusShowsTheRefusalsWithTheirFix`, `daemon.TestDenialsAreVisibleInStatus` (real kernel) | unbounded table (M156); evicting the most recent (M157); refused connects not recorded (M158) | fast + security |
| egress-policy 4.1 and 4.3 | The engine validates every runtime change itself (a bad level, entry or verb is refused and the policy is unchanged); a narrowing closes every established connection the new policy no longer permits, and a lapsed grant does not; the control channel that carries the changes is not reachable from the sandbox (no session socket anywhere it can see) | Runtime changes (egress-policy spec: runtime egress changes; "who may widen") | `netd.TestInvalidRuntimeArgumentsAreRefused`, `netd.TestNarrowingClosesAnEstablishedConnection`, `netd.TestConcurrentChangesAndConnects`, `daemon.TestAttachAndExecInTheRealSandbox` (no socket visible in the sandbox) | narrowing does not close established connections (M153); the engine accepts an unvalidated entry (M154); a control socket visible in the sandbox (M155) | fast + security |
| egress-providers 1.1 | Shipped provider sets and user additions are valid: host names in the list grammar, no user-content platform (exact or wildcard), no wildcard over a public suffix, a description, no provider named as a level | Design: provider endpoint sets (`egress-providers` Decision 1) | `netd.TestShippedProvidersAreValid`, `netd.TestProviderRulesRefuseBadDefinitions` | M159 (accept a user-content host into a provider) | fast |

**Findings of the first audit, now fixed** (change `audit-findings-hardening`): kernel keyrings shared with the host user (seccomp
deny list and `/proc/keys` mask; `TestKeyringsAreNotSharedWithTheHost`), the WSL2 driver store carried into `/usr` (foreign submounts masked;
`TestForeignSubmountsAreMasked`), and no seccomp filter (now installed; `TestSeccompDenyListInTheSession`). The table above is the 2026-11-18 manual run;
the repeatable run is `make audit` (see Running).

These tools are heuristics: a clean report is not proof of safety, and the audit found a real gap that the tools did not
flag (it came from a hand probe). A repeatable audit (pinned tools, deterministic probes on every push, the full tool run on release
tags) is specified in the change `security-audit-tests`; this section will be regenerated from its results.

### Supply-chain rules for the audit tools

- The tools are untrusted third-party code: they run only inside an isolait session, are never piped to a shell and never run in CI with secrets (the audit workflow has `contents: read` only).
- `scripts/audit/tools.lock` pins name, version, URL, sha256 and size; `make audit-fetch` verifies the checksum before anything else touches a file and refuses on a mismatch. `latest` URLs are not pins.
- Pins change only through a reviewed pull request, using the output of `make audit-update`.
- `internal/audit/testdata/audit/known-findings.txt` lists understood findings (id, reason, owner); an entry that no longer occurs is reported so the list shrinks. The "created during the run" rule: a socket reported by a tool that is not in the pre-run listing is the tool's own side effect (the gpg-agent case), one that was there before is a host leak.

### Release checklist

1. `make check test security canary isolation e2e mutations` green.
2. Push the tag `vX.Y.Z`: the `audit` workflow runs; the release is published only after it is green.
3. After a kernel or bubblewrap upgrade, run the audit on demand: GitHub Actions, `audit`, "Run workflow", or `make audit-fetch audit` locally.
4. Refresh the README "Security audit" blurb from `build/audit/<date>/summary.md`.

## Provider data

The shipped provider sets (`internal/netd/providers.toml`) are the hosts a tool needs at level `tool`. They are checked
by the validation test (`netd.TestShippedProvidersAreValid`) for form and policy: the list grammar, no user-content
platform, no wildcard over a public suffix, a description. Whether a host is the right one is a fact about the
provider, and it is checked by capture, not by review of the table alone.

**Method (maintainer, before a release):**

1. In a throwaway profile (`isolait profile create capture`), run each supported tool once through a real login and one
   real request: `isolait start --egress learn --profile capture <tool>` (learn mode: egress-providers task 3.1).
2. Save the recording: `isolait egress log --learn --json` (task 3.2), or `--egress-record FILE` at start. The file lists the
   DNS names asked, with counts.
3. Review the names by hand as plain text. Every name must belong to the tool's provider, to a documented provider
   (`isolait egress providers`), or be an address-only connect that is not a name. Anonymous-write and user-content
   names are not added to any provider; they are reported by `egress suggest` as refused.
4. Keep the reviewed list as `internal/netd/testdata/captures/<tool>.txt` (one name per line, a header with the
   date and the tool version). The release check (egress-providers task 4.2) asserts that every name is covered by
   the provider set the tool maps to.

**Status (2026-11-29): no host is verified.** The table in `providers.toml` is the design's starting point, and every
host there carries an `UNVERIFIED` comment. No capture exists yet, so no fixture is committed: a fixture written by
hand would only restate the table and prove nothing. Task 1.2 (the recording) is a manual step that stays open until
the captures are taken on the maintainer's machine; the capture refresh is repeated before each release.
