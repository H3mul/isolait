package keeper

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

type answer int

const (
	unanswered answer = iota // nobody there, or no way to ask
	yes
	no
)

// pinentry asks for a yes on the user's display. It is the question of pinentry, never its field for a password. When
// it cannot ask, the question stays open for `isolait approve`.
func pinentry(ctx context.Context, title, text string) answer {
	if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		<-ctx.Done()
		return unanswered
	}
	cmd := exec.CommandContext(ctx, "pinentry")
	in, err := cmd.StdinPipe()
	if err != nil {
		return unanswered
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return unanswered
	}
	if cmd.Start() != nil {
		<-ctx.Done()
		return unanswered
	}
	defer cmd.Wait()
	defer in.Close()
	quote := strings.NewReplacer("%", "%25", "\n", "%0A", "\r", "%0D").Replace
	fmt.Fprintf(in, "SETTITLE isolait\nSETDESC %s\nSETOK Allow\nSETCANCEL Refuse\nCONFIRM\n", quote(title+"\n\n"+text))
	got := unanswered
	for sc, n := bufio.NewScanner(out), 0; sc.Scan(); {
		word, rest, _ := strings.Cut(sc.Text(), " ")
		if word != "OK" && word != "ERR" {
			continue
		}
		if n++; n < 6 { // the greeting and the four settings
			continue
		}
		if word == "OK" {
			got = yes
		} else if num, _, _ := strings.Cut(rest, " "); num != "" {
			code, _ := strconv.Atoi(num)
			if c := code & 0xffff; c == 99 || c == 114 { // cancelled, not confirmed
				got = no
			}
		}
		break
	}
	if got == unanswered { // it could not show anything: leave the question open
		<-ctx.Done()
	}
	return got
}
