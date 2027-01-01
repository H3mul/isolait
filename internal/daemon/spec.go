// Package daemon runs one session: the broker process that owns the sandbox for its whole life and serves
// the control socket, plus the client side the CLI uses to start, list, query and stop sessions.
package daemon

import (
	"time"

	"github.com/H3mul/isolait/internal/agentenv"
	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/netd"
)

// Spec is everything the daemon needs, written by the launcher and read from a pipe at startup. It never
// touches disk because HostEnv can hold secrets.
type Spec struct {
	ID                 string
	RuntimeBase        string   // parent of the session's runtime directory
	GlobalDir          string   // isolait's global config directory (never mountable)
	StateDir           string   // isolait's global state directory; the profiles' live homes live below it
	Profile            string   // the profile whose live home the sandbox mounts as its home
	ProfileSource      string   // where the profile was selected from (for status)
	Ephemeral          bool     // the home is seeded into the runtime directory and removed with the session
	AllowSensitiveLink []string // exact host paths a profile link may copy despite the credential rules
	Workdir            string   // the starting workspace on the host
	Name               string   // its name under /workspaces
	RO                 bool
	Detached           bool     // start -d (or no terminal): the agent starts at once, without a client
	Term               string   // the starting terminal's TERM, for an agent started without a client
	Agent              []string // the agent command and its arguments (Agent[0] is resolved on HostPath)
	HostEnv            []string // host variables available to the allowlist (see sandbox.BuildEnv)
	EnvNames           []string // variables to forward (--env and config env)
	InheritEnv         bool
	InheritPath        bool
	Tools              []string
	Git                string              // path to git, to read core.hooksPath; empty when there is none
	GuardFiles         []string            // more workspace paths to make read-only
	GuardOpen          []string            // workspace paths to leave writable
	Hold               Hold                // the starting workspace's folders that keep what is written in them
	Egress             config.EgressConfig // the session's egress policy, validated by the CLI and again by the engine
	AllowUserns        bool
	DockerSandbox      string        // docker_sandbox at the start; it holds for the whole session
	Leader             string        // the leader key as configured, for the commands the agent is told
	NoAgentNotes       bool          // agent_notes = false: no instructions for agents under /etc
	Requests           bool          // agent_requests: the agent may ask the user for a port, a host name, a held folder, or a file or folder
	AnswerDelay        time.Duration // answer_delay: how long a question ignores keys and clicks
	NoTitles           bool          // agent_status = false: the window title of the agent does not reach the terminal
	NoClipboard        bool          // clipboard = false: nothing in the sandbox sets the clipboard
	HostHome           string
	HostPath           string
	User               string
	UID, GID           int
	Limits             Limits   // resource limits for the session
	SystemdRun         string   // path to systemd-run, empty when there is no systemd user manager
	LimitsNote         string   // set by the launcher when limits could not be applied: why
	Bwrap              string   // path to bwrap, resolved by the launcher (the daemon runs with an empty environment)
	InitExe            string   // host path of the isolait binary, run inside the sandbox as the init shim
	InitArgs           []string // arguments after the shim path (default: init); tests use their own
	Toolbox            *Toolbox // set for the sandbox of a secret tool
	RogueMount         bool     // tests only: mount something unplanned during each hot mount, to exercise the rollback
	NetTest            *NetTest // tests only: route the sandbox's traffic to local fixtures
	Started            time.Time
}

// Hold names the folders of a workspace that git ignores: what is written into them stays in a private layer.
type Hold struct {
	Dir     string   `json:"dir"`     // where the layers are; empty: nothing is held
	Folders []string `json:"folders"` // relative to the workspace

	// what an earlier run of the session changed in this workspace: stronger than guard_files and guard_open
	Guard []string `json:"guard,omitempty"` // read-only
	Open  []string `json:"open,omitempty"`  // writable, and not held
	Shut  []string `json:"shut,omitempty"`  // guarded or held although guard_open names it
	ro    bool
}

// MountInfo is one workspace mount for status output.
type MountInfo struct {
	Path string `json:"path"` // inside the sandbox
	Src  string `json:"src"`
	Mode string `json:"mode"` // rw or ro

	// in the answer to a mount
	Notes   []string `json:"notes,omitempty"`   // what the user should know, such as listed files that could not be guarded
	Was     string   `json:"was,omitempty"`     // its mode before; empty: it is new
	Already bool     `json:"already,omitempty"` // it was so before, and nothing was done
	Late    string   `json:"late,omitempty"`    // it is read-only now, and these programs can still write to it
}

// ToolStatus is one secret tool as status and whoami show it.
type ToolStatus struct {
	Name  string `json:"name"`
	How   string `json:"how"`            // ask, ask-always, no-ask or direct
	State string `json:"state"`          // locked, waiting, unlocked, or refused with the reason
	Last  string `json:"last,omitempty"` // the last problem, for the user
	Note  string `json:"note,omitempty"` // what the user should not forget about it
}

// KeeperStatus is what the keeper of a session says about itself.
type KeeperStatus struct {
	Tools    []ToolStatus `json:"tools"`
	Requests string       `json:"requests"`        // on, or why not
	Known    []string     `json:"known,omitempty"` // the tools that have a definition
	Off      []string     `json:"off,omitempty"`   // those that the settings or the user turned off

	Timed []agentenv.Timed `json:"timed,omitempty"` // tools that are allowed for a time
	Ended []agentenv.Timed `json:"ended,omitempty"` // and those whose time is over
}

// RequestsOn is the state in which the agent may ask.
const RequestsOn = "on"

// Status is what `isolait status` and `isolait list` show.
type Status struct {
	ID             string           `json:"id"`
	State          string           `json:"state"` // attached or detached: a session lives only while its agent runs
	Profile        string           `json:"profile"`
	ProfileSource  string           `json:"profile_source,omitempty"`
	Ephemeral      bool             `json:"ephemeral,omitempty"`
	PID            int              `json:"pid"` // the daemon
	Started        time.Time        `json:"started"`
	Workdir        string           `json:"workdir"`
	Mounts         []MountInfo      `json:"mounts"`
	Roots          []string         `json:"roots"`           // tool roots exposed read-only
	Ports          []int            `json:"ports"`           // open port grants
	Timed          []agentenv.Timed `json:"timed,omitempty"` // the grants that end by themselves
	EnvNames       []string         `json:"env"`             // variable names passed in (never values)
	Warnings       []string         `json:"warnings"`        // start-time warnings, e.g. dangling links
	Links          []string         `json:"links,omitempty"` // linked files in the home: "path <- host path"
	Limits         LimitsStatus     `json:"limits"`
	Masked         []string         `json:"masked,omitempty"` // host submounts under system directories hidden by an empty read-only directory
	Guard          GuardStatus      `json:"guard"`
	Egress         EgressStatus     `json:"egress"`             // the egress policy now, and the changes since start
	Tools          []ToolStatus     `json:"tools,omitempty"`    // the secret tools that are allowed
	RequestsWanted bool             `json:"requests_wanted"`    // agent_requests
	AnswerDelay    time.Duration    `json:"answer_delay"`       // how long a question ignores keys and clicks
	DockerSandbox  string           `json:"docker_sandbox"`     // whose engine `docker` uses
	NoTitles       bool             `json:"no_titles"`          // agent_status = false
	NoClipboard    bool             `json:"no_clipboard"`       // clipboard = false
	Requests       string           `json:"requests"`           // whether the agent may ask the user: on, or why not
	Refusals       []netd.Refusal   `json:"refusals,omitempty"` // the most recent names and addresses the policy refused
	Network        string           `json:"network"`            // up, or down with the reason
	NetPID         int              `json:"net_pid,omitempty"`  // the network engine process, for debugging
}
