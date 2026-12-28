package relay

import (
	"testing"

	"github.com/atotto/clipboard"
)

// The package that the input imports for its paste key would look for programs in the PATH at each start of isolait, also
// for each use of a tool in a sandbox. See third_party/clipboard.
func TestTheClipboardPackageIsOurs(t *testing.T) {
	if _, err := clipboard.ReadAll(); err == nil || err.Error() != "isolait does not use the clipboard" {
		t.Errorf("isolait can read the clipboard: %v", err)
	}
}
