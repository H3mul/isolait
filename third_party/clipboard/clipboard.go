// Package clipboard stands in for github.com/atotto/clipboard, which charm.land/bubbles/v2/textinput imports for its paste key.
// isolait does not have that key. The original looks for programs in the whole PATH whenever isolait starts, inside a
// sandbox too; with the folders of Windows in the PATH that takes more than half a second. And isolait has no code this
// way that can read the clipboard of the host.
package clipboard

import "errors"

var errNone = errors.New("isolait does not use the clipboard")

func ReadAll() (string, error) { return "", errNone }

func WriteAll(string) error { return errNone }
