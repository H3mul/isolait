package daemon

import (
	"slices"
	"testing"
)

// shell-agents 1.1: which sessions get the agents that isolait knows.
func TestAgentsBesideTheCommand(t *testing.T) {
	for _, c := range []struct {
		spec Spec
		want bool
	}{
		{Spec{Agent: []string{"bash", "-l"}}, true},
		{Spec{Agent: []string{"/usr/bin/claude"}}, false},
		{Spec{Agent: []string{"gh"}, Toolbox: &Toolbox{}}, false},
	} {
		got, err := agentsBeside(c.spec)
		if err != nil || slices.Contains(got, "claude") != c.want || slices.Contains(got, "opencode") != c.want {
			t.Errorf("%v: %v, %v", c.spec.Agent, got, err)
		}
	}
}
