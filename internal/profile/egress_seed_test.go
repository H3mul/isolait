package profile

import (
	"strings"
	"testing"
)

// The seed is valid profile.toml content for the keys it sets, and it is the list a new profile is created with.
func TestSeedTextSelectsTheDefaults(t *testing.T) {
	if !strings.Contains(string(SeedText()), `egress_providers = ["anthropic", "openrouter"]`) {
		t.Errorf("seed: %q", SeedText())
	}
}
