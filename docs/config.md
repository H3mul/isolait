# Configuration

isolait reads TOML from two tiers. Precedence, highest first:

1. command-line flags
2. `<workspace>/.isolait/config` (the directory you start the session in), **only if trusted**
3. the profile's `profile.toml` (see [Profiles](#profiles)), with its parent profiles first
4. `$XDG_CONFIG_HOME/isolait/config` (default `~/.config/isolait/config`)
5. built-in defaults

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
| `allow_userns` | bool | `false` | Allow nested user namespaces inside the sandbox (weakens isolation) |
| `max_port_range` | int | `1024` | Largest port range one `allow port` may open (1 to 65535) |
| `limits.pids` | int | `4096` | Most processes and threads in the whole session (16 to 4194304) |
| `limits.memory` | string | unset | Memory cap for the whole session: a size such as `"8G"` or a percentage such as `"50%"` |
| `limits.cpu` | string | unset | CPU quota for the whole session, e.g. `"200%"` (two cores) |
| `allow_sensitive_link` | list of paths | none | Exact host paths a profile link may copy despite the credential rules (global config only; see the profile docs) |
| `hints` | bool | `true` | Print a one-line reminder at `start` (and after `profile edit` or `pull`) when a profile's declared part changed since its last push (global config only) |
| `limits.required` | bool | `false` | Fail `start` instead of warning when limits cannot be applied |
| `egress` | string | `tool` | Network level: `tool` (only the endpoints the tool needs), `safe`, `internet` or `lan`; `lan` only from flags, the global config or a profile |
| `egress_allow` | list of entries | none | Extra destinations: host names (`example.com`, `*.example.com`), addresses and CIDR ranges; no schemes, ports or paths |
| `egress_deny` | list of entries | none | Destinations never reached, at any level; deny wins over every allow |
| `egress_allow_wildcards_ok` | list of entries | none | Wildcard entries under user-content platforms that the global config accepts (global config only) |

Example with every key:

```toml
profile = "default"
leader = "ctrl-\\"
tools = ["/opt/toolchain"]
env = ["TERM", "LANG"]
inherit_env = false
inherit_path = false
allow_userns = false
max_port_range = 1024
allow_sensitive_link = []
hints = true
egress = "tool"
egress_allow = ["api.example.com", "*.example.org", "203.0.113.0/24"]
egress_deny = ["tracker.example.net"]
egress_allow_wildcards_ok = []

[limits]
pids = 4096
memory = "8G"
cpu = "200%"
required = false
```

## Profiles

The profile a session runs in is chosen, highest first, by `--profile NAME`, by `profile = "NAME"` in the trusted
workspace config, by `profile = "NAME"` in the global config, and otherwise `default`. The profile must already exist
(`isolait profile create NAME`); the start line names it and where the choice came from.

A profile's settings live in `$XDG_CONFIG_HOME/isolait/profiles/NAME/profile.toml` (optional). It is read from the
global config directory only, so a repository can never define one:

- `extends = "NAME"`: one parent profile, whose declared files and settings apply first (no cycles);
- `env`, `tools`, `inherit_path` and `limits.*`: the same keys as in the global config, between the global config and
  the trusted workspace config;
- `[[link]]` with `src` (an absolute path, or `~/...`) and `dst` (relative to the home), and `[[merge]]` with `path`
  and `keys`: see the README's Profiles section for what they do and what they refuse.

These keys are global-only, and a `profile.toml` that sets one is an error naming it: `leader`, `allow_userns`,
`inherit_env`, `max_port_range`, `allow_sensitive_link` and `hints`. A profile cannot select a profile either.

A trusted workspace config may select a profile (`profile = "work"`) but may not define profiles, `[[link]]` or
`[[merge]]` entries, or `extends`; any of them is an error naming the key. `allow_sensitive_link` and `hints` are
accepted only in the global config.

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
Identical content in another workspace is trusted too. `isolait start` prints a warning when it ignores an
untrusted config. `trust` refuses a file that would not load.

## Isolation of the config itself

The global config directory, isolait's state and runtime directories and every `.isolait` directory are never
visible to the sandbox. A workspace `.isolait` that is a symlink, or whose `config` is a symlink, is refused.
