package config

import (
	"encoding/json"
	"maps"
)

// AtReload are the keys that a reload applies to a running session, and WhenUsed those that are read each time they are
// used. Every other key holds from the next start: see AtStart.
var (
	AtReload = []string{"leader", "answer_delay", "clipboard", "agent_status", "agent_requests"}
	WhenUsed = []string{"hints", "secret_tool", "tool_rules", "docker_storage"}
)

// AtStart has the value of every key that only a start applies, as the files have it, without the flags.
func (r Result) AtStart() map[string]string {
	var files []Layer
	profile, tools := "", map[string]string{}
	var providers []string
	byTool, own := map[string][]string{}, map[string]ProviderLayer{}
	for _, t := range r.tiers {
		if t.file == flagsFile {
			continue
		}
		files = append(files, t.layer)
		if t.layer.Profile != nil {
			profile = *t.layer.Profile
		}
		providers = extend(providers, t.layer.EgressProviders)
		maps.Copy(byTool, t.layer.EgressToolProviders)
		maps.Copy(own, t.layer.EgressProvider)
		maps.Copy(tools, t.layer.ToolAccess)
	}
	c := Resolve(files...)
	r.Saved.takeAway(&c)
	out := map[string]string{}
	for k, v := range map[string]any{
		"profile": profile, "tools": c.Tools, "env": c.Env, "inherit_env": c.InheritEnv, "inherit_path": c.InheritPath, "allow_userns": c.AllowUserns,
		"limits.pids": c.Limits.Pids, "limits.memory": c.Limits.Memory, "limits.cpu": c.Limits.CPU, "limits.required": c.Limits.Required,
		"allow_sensitive_link": c.AllowSensitiveLink, "guard_files": c.GuardFiles, "guard_open": c.GuardOpen, "ports": c.Ports, "mounts": c.Mounts,
		"snapshots": c.Snapshots, "snapshots_auto_limit": c.SnapshotsAutoLimit, "agent_notes": c.AgentNotes, "docker_sandbox": c.DockerSandbox,
		"egress": c.Egress.Level, "egress_allow": c.Egress.Allow, "egress_deny": c.Egress.Deny, "egress_allow_wildcards_ok": c.Egress.WildcardsOK,
		"egress_providers": providers, "egress_tool_providers": byTool, "egress_provider": own, "tool_access": tools,
	} {
		b, _ := json.Marshal(v)
		out[k] = string(b)
	}
	return out
}
