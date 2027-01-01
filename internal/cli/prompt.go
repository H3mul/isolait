package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
)

// notInPrompt are commands that make no sense typed into a running session's prompt: they attach, start
// another session or are internal. profile and workspace edit the host's configuration, and review decides what counts
// as reviewed, which a session must not reach through its own prompt.
var notInPrompt = map[string]bool{"start": true, "resume": true, "attach": true, "exec": true, "daemon": true, "_spawn": true, "_tools": true, "_tool": true, "_engine": true, "request": true, "init": true, "preflight": true, "profile": true, "workspace": true, "review": true}

// promptRunner returns the function behind the leader prompt: it runs a line of the isolait command grammar in
// this process with the given session as the target, and returns its output (or its error) as text.
func promptRunner(d deps, id string) func(line string) string {
	d.prompt = true
	return func(line string) string {
		args, err := tokenize(line)
		if err != nil {
			return "error: " + err.Error()
		}
		if len(args) > 0 && args[0] == "isolait" {
			args = args[1:]
		}
		if len(args) == 0 {
			return ""
		}
		if notInPrompt[args[0]] {
			return fmt.Sprintf("%s is not available in the prompt; run it from a shell", args[0])
		}
		root := rootWith(d)
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetIn(strings.NewReader(""))
		root.SetArgs(append(args, "--sid", id))
		if err := root.Execute(); err != nil {
			var ee *ExitError
			if !errors.As(err, &ee) {
				return strings.TrimSpace(out.String()+" ") + " error: " + err.Error()
			}
		}
		return strings.TrimSpace(out.String())
	}
}

const maxHistory = 200 // commands of the leader prompt that a session remembers

// historyFile is next to the record of the session, which file names, and is there as long as that one: the sandbox does not
// have it, and a resumed session goes on with it.
func historyFile(file string) string { return strings.TrimSuffix(file, ".json") + ".history" }

// promptHistory returns the commands of the leader prompt in the session of the record, the last one at the end.
func promptHistory(record string) (out []string) {
	if record == "" { // the name would be one in the current directory, where the agent can write
		return nil
	}
	b, _ := os.ReadFile(historyFile(record))
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && (len(out) == 0 || out[len(out)-1] != l) {
			out = append(out, l)
		}
	}
	return out[max(len(out)-maxHistory, 0):]
}

// remembering writes each command down before it runs, since it may end the session. Without a record nothing would delete
// the file, so there is none.
func remembering(record string, run func(string) string) func(string) string {
	return func(line string) string {
		if _, err := os.Stat(record); err == nil {
			if f, err := os.OpenFile(historyFile(record), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				f.WriteString(strings.TrimSpace(line) + "\n")
				f.Close()
			}
			if _, err := os.Stat(record); err != nil { // the session ended in between
				os.Remove(historyFile(record))
			}
		}
		return run(line)
	}
}

// tokenize splits a command line like a shell would for simple cases: spaces separate words, single and double
// quotes group, a backslash escapes the next character outside single quotes, and ~ or ~/ at the start of a word is the
// user's home.
func tokenize(line string) ([]string, error) {
	words, _, err := split(line)
	return words, err
}

// split is tokenize, and says at which byte of the line the last word starts: at its end when no word has begun there.
func split(line string) (words []string, last int, err error) {
	var cur strings.Builder
	inWord := false
	var quote rune
	runes := []rune(line)
	at := func(i int) int { return len(string(runes[:i])) }
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if !inWord && r != ' ' && r != '\t' {
			last = at(i)
		}
		switch {
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case quote == '"':
			switch {
			case r == '"':
				quote = 0
			case r == '\\' && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\'):
				i++
				cur.WriteRune(runes[i])
			default:
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == '\\':
			if i+1 >= len(runes) {
				return nil, 0, errors.New("a backslash at the end of the line")
			}
			i++
			cur.WriteRune(runes[i])
			inWord = true
		case r == ' ' || r == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		case r == '~' && !inWord && (i+1 == len(runes) || strings.ContainsRune("/ \t", runes[i+1])):
			inWord = true
			if home, err := os.UserHomeDir(); err == nil {
				cur.WriteString(home)
			} else {
				cur.WriteRune(r)
			}
		default:
			cur.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, 0, errors.New("unterminated quote")
	}
	if inWord {
		words = append(words, cur.String())
	} else {
		last = len(line)
	}
	return words, last, nil
}
