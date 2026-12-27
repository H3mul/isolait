# Tools that need your credential

`gh`, `kubectl` and `ssh` need something the agent should not have: a token, a cluster's credentials, your SSH agent. With

```
isolait allow tool gh
```

the agent can run `gh` in its sandbox, but the token never gets there. The command goes to a second sandbox, which has the
token, the same project directories and only the tool's own hosts. Its output comes back.

At the first use you are asked. Your yes holds until the tool is unused for 15 minutes, or for 8 hours at most. After that
the second sandbox ends and the token is forgotten.

## Answering

- The question appears at the bottom of the session's terminal. For the first 5 seconds it ignores every key, so that nothing you
  are typing answers it. Then `n` or Escape denies and `y` allows.
- Without an attached terminal: `isolait approve request` shows the same question in another one, or `isolait approve gh`
  answers it at once. `approve gh` before the first use unlocks in advance, `approve gh --no` refuses until you approve.
- When you do not answer within 60 seconds, the command fails with status 75 and a text that tells the agent to go on with
  other work. It may try again later; after 20 questions in a row
  without an answer, nothing is asked for 5 minutes.

isolait only ever asks for a yes. **Never type a password into the session's own terminal:** the agent draws that screen. If
the token is in a store with a password, such as `pass` or KeePassXC, that store asks in its own window.

## Four treatments

| Treatment | Who has the credential | You are asked | Logged, `refuse` applies |
|---|---|---|---|
| `isolait allow tool gh` (`ask`) | the tool's own sandbox | yes | yes |
| `isolait allow tool gh --no-ask` | the tool's own sandbox | no | yes |
| `isolait allow tool gh --direct` | **the agent** | no | no |
| `isolait deny tool gh` (`off`) | nobody | | |

You can change it at any time in a running session; a command that runs is ended. `--direct` puts the tool and the credential
into the agent's sandbox and opens the tool's hosts for everything in it. It is the way out when a tool does not work from a
sandbox of its own. The agent may keep the credential, so after `--direct` only a new credential takes it back.

To start sessions with a tool, add `--save` to the command, or set it in the global config or, for one project, in `isolait workspace edit`:

```toml
tool_access = { gh = "ask", ssh = "no-ask" }
```

The project overrides the global config, and a command overrides both. A repository's own `.isolait/config` can only say `off`.

## Adding a tool

A table in the global config is enough:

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
| `refuse` | words the tool refuses: a subcommand such as `auth`, or an option such as `--kubeconfig` |
| `idle`, `max`, `answer` | other times for this tool than in `tool_rules` |

A key that you set for `gh`, `kubectl` or `ssh` replaces the shipped value; the others stay. Shipped are:

- `gh`: the token from `gh auth token`; hosts of GitHub; refuses `auth`, `alias`, `extension` and `config`.
- `kubectl`: a copy of `~/.kube/config`; refuses `config`, `proxy` and `--kubeconfig`. It reaches nothing until you name your
  cluster: `[secret_tool.kubectl]` with `egress_allow = ["10.0.0.5"]`. A `~/.kube/config` that starts a helper program needs
  that program under `/usr`.
- `ssh`: your SSH agent and `~/.ssh/known_hosts`; reaches `github.com`. `git` uses it, so `git push` over ssh works. Your
  `~/.ssh/config` is not copied.

The program must be installed on your machine. The tool's sandbox gets the terminal type and the language of your terminal, and no other
variables of the agent.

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
- Ctrl-Z stops the waiting command in the agent's sandbox, not the tool itself.
- The tool does not see the agent's `/tmp` or what the agent wrote into folders that are held in the sandbox. Pass such data
  over standard input, or put it into the project.
