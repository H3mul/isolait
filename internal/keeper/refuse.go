package keeper

import (
	"slices"
	"strings"
)

// refused returns the word of list that args run into, or "". An option matches anywhere before "--", also as
// --option=value. A word matches as the subcommand, the first word that is not an option. The word after an option may
// be the option's value, so it is checked and passed over, and the next one is checked too. This stops the plain ways
// to print a secret; it is not a wall (docs/secret-tools.md). With deep, every word that is not an option counts: a tool can
// have commands below commands.
func refused(list, args []string, deep bool) string {
	afterOption, options, words := false, true, true
	for _, a := range args {
		switch {
		case a == "--" && options:
			options, afterOption = false, false
		case options && len(a) > 1 && a[0] == '-':
			name, _, value := strings.Cut(a, "=")
			if slices.Contains(list, name) {
				return name
			}
			afterOption = !value
		case words:
			if slices.Contains(list, a) {
				return a
			}
			words = afterOption || deep
			afterOption = false
		}
	}
	return ""
}
