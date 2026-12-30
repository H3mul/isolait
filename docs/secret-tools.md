# Tools that need your credential

`gh`, `kubectl` and `ssh` need something the agent should not have: a token, a cluster's credentials, your SSH agent. With

```
isolait allow tool gh
```

the agent can run `gh` in its sandbox, but the token never gets there. The command goes to a second sandbox, which has the
token, the same project directories and only the tool's own hosts. Its output comes back.

At the first use you are asked. Your yes holds until the session ends; then the second sandbox ends and the token is forgotten. A resumed session has
the same tools and asks again.

## How often a tool asks

| Setting | Meaning |
|---|---|
| `ask` | once in a session (the default) |
| `ask-always` | for each command, which the question shows. A no refuses this command; three in a row refuse the tool |
| `no-ask` | never |

- **For one tool:** `isolait allow tool gh --ask-always`, with `--save` for the project, or `tool_access = { gh = "ask-always" }` in the
  global config.
- **For all tools:** `default` in `[tool_rules]`, in the global config. With `no-ask` or `ask-always` the agent gets a known tool that it
  requests without a question. A new or changed definition always asks.
- **Until a time:** `idle = "15m"` ends a yes when the tool is not used for that long, `max = "8h"` in any case. They go into `[tool_rules]` or
  into the definition of a tool.

## Answering

- The question appears at the bottom of the session's terminal. For the first 5 seconds (`answer_delay` in the global config) it ignores every key, so that nothing you
  are typing answers it. Then `n` or Escape denies and `y` allows.
- Without an attached terminal: `isolait approve request` shows the same question in another one, or `isolait approve gh`
  answers it at once. `approve gh` before the first use unlocks in advance, `approve gh --no` refuses until you approve.
- When you do not answer within 60 seconds, the command fails with status 75 and a text that tells the agent to go on with
  other work. It may try again later; after 20 questions in a row
  without an answer, nothing is asked for 5 minutes.

isolait only ever asks for a yes. **Never type a password into the session's own terminal:** the agent draws that screen. If
the token is in a store with a password, such as `pass` or KeePassXC, that store asks in its own window.

## When the agent asks for a tool

The agent can request a tool that it needs: `isolait request tool gh`, or with settings for one that isolait does not know. You see the
whole definition, where it is kept, and the program. A yes writes it to `~/.config/isolait/tools/NAME`, for every project, and allows the
tool in this session. A no writes nothing.

The question is the only gate: isolait shows what a definition says and does not judge it. Before a yes, look at:

- **The program.** One that runs whatever it is told, such as a shell or `curl`, gives the agent its login.
- **The hosts.** Each of them can receive the login and what the tool reads in the project. They should belong to the service.
- **Lines with `runs on this machine`.** These commands run outside of every sandbox, with your rights, now and in later sessions.
- **The files.** The tool gets copies. If the service replaces the login when the tool renews it, the login on your machine ends; then use a
  token of its own.
- **`refuse`.** The commands that print the login should be there.

To take a definition back, delete the file. To turn requests off, set `agent_requests = false`; to keep one tool from being asked for, turn it `off`.

## The treatments

| Treatment | Who has the credential | You are asked | Logged, `refuse` applies |
|---|---|---|---|
| `isolait allow tool gh` (`ask`) | the tool's own sandbox | once | yes |
| `isolait allow tool gh --ask-always` | the tool's own sandbox | for each command | yes |
| `isolait allow tool gh --no-ask` | the tool's own sandbox | no | yes |
| `isolait allow tool gh --direct` | **the agent** | no | no |
| `isolait deny tool gh` (`off`) | nobody | | |

You can change it at any time in a running session; a command that runs is ended. `--direct` puts the tool and the credential
into the agent's sandbox and opens the tool's hosts for everything in it. It is the way out when a tool does not work from a
sandbox of its own. The agent may keep the credential, so after `--direct` only a new credential takes it back.

`--for 1h` allows a tool for a time; after it the treatment from before holds again. If that needs a credential that cannot be read then,
the tool is off, `isolait status` says why, and isolait tries again each minute. `idle` and `max` are something else: they end your
yes, and you are asked again.

To start sessions with a tool, add `--save` to the command, or set it in the global config or, for one project, in `isolait workspace edit`:

```toml
tool_access = { gh = "ask", ssh = "no-ask" }
```

The project overrides the global config, and a command overrides both. A repository's own `.isolait/config` can only say `off`.

## Adding a tool

One command is enough. It tries the definition, writes it to `~/.config/isolait/tools/glab` and allows the tool in this session:

```
isolait allow tool glab 'secret_env = { GITLAB_TOKEN = "pass show work/gitlab" }' 'egress_allow = ["gitlab.example.com"]' 'refuse = ["auth", "config"]'
```

A key that you name replaces its value; the others stay. You can write the same as a table in the global config, whose keys win:

```toml
[secret_tool.glab]
secret_env = { GITLAB_TOKEN = "pass show work/gitlab" }
egress_allow = ["gitlab.example.com"]
refuse = ["auth", "config"]
```

| Key | Meaning |
|---|---|
| `secret_env` | variable and the command on your machine that prints its value. It is split at spaces and runs without a shell |
| `files` | single files below your home that the tool needs, such as `"~/.kube/config"`. They are copied, so changes are lost |
| `ssh_agent` | `true` gives the tool, and no other, your SSH agent |
| `egress_allow`, `egress_providers` | what the tool may reach, with the same entries as the keys of that name in [config.md](config.md) |
| `refuse` | words the tool refuses: a subcommand such as `auth`, or an option such as `--kubeconfig`. In your own list a word counts wherever it stands, so `auth` also stops `issue list --label auth` |
| `idle`, `max`, `answer` | other times for this tool than in `tool_rules` |

A key that you set for `gh`, `kubectl`, `ssh` or `docker` replaces the shipped value; the others stay. Shipped are:

- `gh`: the token from `gh auth token`; hosts of GitHub; refuses `auth`, `alias`, `extension` and `config`.
- `kubectl`: a copy of `~/.kube/config`; refuses `config`, `proxy` and `--kubeconfig`. It reaches nothing until you name your
  cluster: `isolait allow tool kubectl 'egress_allow = ["10.0.0.5"]'`. A `~/.kube/config` that starts a helper program needs
  that program under `/usr`.
- `ssh`: your SSH agent and `~/.ssh/known_hosts`; reaches `github.com`. `git` uses it, so `git push` over ssh works. Your
  `~/.ssh/config` is not copied.

- `docker`: no login, and a container engine of its own; see [Containers](#containers).

The program must be installed on your machine. The tool's sandbox gets the terminal type and the language of your terminal, and no other
variables of the agent.

## Containers

`isolait allow tool docker` lets the agent build images and run containers. `docker` needs no credential of yours; what you do not want to
give away is your Docker, which is root on your machine for whoever may use it. So the tool gets an engine of its own: `dockerd` in
[gVisor](https://gvisor.dev), a program that stands between the containers and your kernel. It sees the session's project directories, with
the same read-only parts and held folders, and nothing else of your machine or your Docker.

**What has to be installed**, all of it below `/usr`. The engine starts none of it as root:

- Docker (`docker`, `dockerd`, `containerd`, `runc`), `iptables-legacy`, and `passt` of 2024-07-26 or newer. The Docker service need not run.
  On Ubuntu the AppArmor profile of its package stops `/usr/bin/passt` in a sandbox; one in `/usr/local/bin` works and is found first.
- gVisor: `runsc` with the folder `gvisor-bin` beside it, for example both in `/usr/local/bin`
  ([how](https://gvisor.dev/docs/user_guide/install/)). Tested with release 20261230.0.
- **For now, also an older `runc`.** The present ones (1.6.1, 1.5.4, 1.4.5 and later) cannot mount folders in gVisor. When yours is one of
  them, the engine does not start, and `isolait status` prints the command that installs 1.6.0 as `/usr/local/lib/isolait/runc`. Only this
  tool uses it. isolait tests what your gVisor can do, so your own `runc` is used as soon as a fixed gVisor is installed.

**What to expect:**

- The engine starts with the first command, in a few seconds, and ends with the tool: when the session ends, when you turn `docker` off or its
  `idle` or `max` time is over, and when a directory is mounted into the session or taken out. **Images, containers, volumes and build cache are
  gone then.** The next command starts a new engine and says so. Each session has its own; nothing is shared.
- It may store up to 20 GB, or half of the free disk if that is less (`docker_storage` in [config.md](config.md)). Nothing is reserved. A build
  that needs more fails.
- Pulls, builds and containers reach Docker Hub, the registries of npm, PyPI, crates and Go, GitHub, and the package servers of Debian, Ubuntu
  and Alpine. When a command fails at another host, it says which. To add one: `isolait allow tool docker 'egress_allow = ["ghcr.io"]'`. A key
  that you name replaces the shipped list, so take over what you need of it.
- `-p` opens a port inside the engine only, not on your machine or in the agent's sandbox. Test a service with `docker exec`, or from a second
  container in the same network.
- `docker run -it` and Ctrl-C work as usual. Ctrl-C ends a build, and containers in the background go on.
- `-v` takes paths of the project directories. Files that a container makes there belong to you; `chown` to somebody else fails there.
- gVisor is not Linux. Builds with many small files take about five times as long; `io_uring`, most `nftables` rules and limits for one
  container do not work. An image that works here should work elsewhere; one that fails here can still be good.
- Logins are refused, also in a definition: every container could read them. So only public images can be pulled.

### Using the Docker of this machine

`docker_sandbox = "off"`, in the global config or for one project in `isolait workspace edit`, gives the tool your own Docker instead: all
images are there, builds have full speed, and gVisor is not needed.

**With it the agent has root on your machine.** A container can mount any path, also what isolait holds back or guards, and no network rule
holds for it. isolait says so whenever `docker` is allowed. A project, a definition of a tool and a request cannot set it. A change holds from
the next session.

Your Docker knows your paths, not `/workspaces/NAME`. isolait translates the source of `-v`, `--volume` and `--mount`, and relative paths
work. An absolute `/workspaces/...` in another place, such as a compose file, does not.

## Log

Each command is a line in `~/.local/state/isolait/tools.log`: time, session, project, tool, arguments, what was decided and the exit
status. The credential is taken out. Arguments can still hold private things, so the file is readable for you only. Uses with
`--direct` are not in it. At 10 MB it starts anew, and the one before is kept as `tools.log.1`.

## What this does not stop

- **A determined agent can get the credential of a tool that you unlocked.** `refuse` stops the plain ways, such as
  `gh auth token`, and is not a wall. A tool that runs a program of the agent's choice can print its token. It gets that tool's credential
  and nothing else: not your machine, not another tool's.
- **An unlocked tool does everything its credential allows**, also when text from a web page or an issue misleads the agent: delete a
  repository, read a cluster's secrets, carry data out.
- **Use a credential with narrow rights.** For `gh`: a fine-grained token for the repositories you work on, without
  administration, kept in a store and named in `secret_env`. For `kubectl`: a service account limited to one namespace.
- **An image is code of strangers**, and isolait does not check it. In a container it can change the project directories that are writable, and
  carry what it reads there to the hosts of the tool. A gap in gVisor leads into the tool's sandbox, which has no login.
- Ctrl-Z stops the waiting command in the agent's sandbox, not the tool itself.
- The tool does not see the agent's `/tmp` or what the agent wrote into folders that are held in the sandbox. Pass such data
  over standard input, or put it into the project.
