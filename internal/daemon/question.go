package daemon

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/H3mul/isolait/internal/attach"
	"github.com/H3mul/isolait/internal/ctl"
	"github.com/H3mul/isolait/internal/session"
)

// openQuestion is the question of the keeper that waits for the user. There is one at a time.
type openQuestion struct {
	attach.Question
	got chan Answer
}

// Answer is what became of a question.
type Answer string

const (
	NoAnswer Answer = "" // not in time, or it was taken back
	Yes      Answer = "yes"
	No       Answer = "no"
	Unshown  Answer = "unshown" // it does not fit the terminal
)

// ask shows q to the attached client, now or when one attaches, and waits for the answer.
func (t *terminals) ask(q attach.Question, wait time.Duration) Answer {
	o := &openQuestion{q, make(chan Answer, 1)}
	t.mu.Lock()
	if t.takenBack == q.ID {
		t.mu.Unlock()
		return NoAnswer
	}
	t.question = o // one of a keeper that is gone has no one to answer to
	c := t.attached
	t.mu.Unlock()
	if c != nil {
		t.sendJSON(c, attach.Ask, q)
	}
	select {
	case a := <-o.got: // closed when it was taken back
		return a
	case <-time.After(wait):
		t.takeBack(q.ID)
	}
	select {
	case a := <-o.got: // answered in the last moment, or closed
		return a
	default:
		return NoAnswer
	}
}

func (t *terminals) sendJSON(c *client, typ byte, v any) {
	if b, err := json.Marshal(v); err == nil {
		c.send(attach.Frame{Type: typ, Payload: b})
	}
}

// answer settles the question id. Only the first answer counts.
func (t *terminals) answer(id string, a Answer) bool {
	t.mu.Lock()
	o, c := t.question, t.attached
	if o == nil || o.ID != id {
		t.mu.Unlock()
		return false
	}
	t.question = nil
	o.got <- a
	t.mu.Unlock()
	if c != nil { // it may have been answered elsewhere
		t.sendJSON(c, attach.Ask, attach.Question{})
	}
	return true
}

// takeBack ends the question id without an answer, also when it is still on its way here.
func (t *terminals) takeBack(id string) {
	t.mu.Lock()
	t.takenBack = id
	o, c := t.question, t.attached
	if o == nil || o.ID != id {
		t.mu.Unlock()
		return
	}
	t.question = nil
	close(o.got)
	t.mu.Unlock()
	if c != nil {
		t.sendJSON(c, attach.Ask, attach.Question{})
	}
}

func (t *terminals) openQuestion() *attach.Question {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.question == nil {
		return nil
	}
	return &t.question.Question
}

// Ask puts a question to the user of a session, in its terminal, and waits for the answer.
func Ask(base, id string, q attach.Question, wait time.Duration) (Answer, error) {
	b, err := json.Marshal(q)
	if err != nil {
		return NoAnswer, err
	}
	resp, err := ctl.CallWait(session.SocketPath(base, id), ctl.Request{Op: "ask", Args: []string{string(b), wait.String()}}, wait+10*time.Second)
	if err != nil {
		return NoAnswer, err
	}
	var a Answer
	return a, json.Unmarshal(resp.Data, &a)
}

// TakeBack ends a question that nobody needs an answer to any more.
func TakeBack(base, id, question string) error {
	_, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "ask-end", Args: []string{question}})
	return err
}

// OpenQuestion is the question of a session that waits for its user, or nil.
func OpenQuestion(base, id string) (*attach.Question, error) {
	resp, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "ask-open"})
	if err != nil || len(resp.Data) == 0 {
		return nil, err
	}
	var q *attach.Question
	return q, json.Unmarshal(resp.Data, &q)
}

// AnswerQuestion answers a question from another terminal than the session's own.
func AnswerQuestion(base, id, question string, yes bool) error {
	a := "no"
	if yes {
		a = "yes"
	}
	_, err := ctl.Call(session.SocketPath(base, id), ctl.Request{Op: "ask-answer", Args: []string{question, a}})
	return err
}

// questionOp serves the operations above.
func (t *terminals) questionOp(r ctl.Request) (any, error) {
	switch {
	case r.Op == "ask" && len(r.Args) == 2: // args: the question, how long to wait
		var q attach.Question
		if err := json.Unmarshal([]byte(r.Args[0]), &q); err != nil {
			return nil, err
		}
		wait, err := time.ParseDuration(r.Args[1])
		if err != nil || q.ID == "" {
			return nil, fmt.Errorf("ask needs a question and a time")
		}
		return t.ask(q, wait), nil
	case r.Op == "ask-end" && len(r.Args) == 1:
		t.takeBack(r.Args[0])
		return "ok", nil
	case r.Op == "ask-open":
		return t.openQuestion(), nil
	case r.Op == "ask-answer" && len(r.Args) == 2:
		a := No
		if r.Args[1] == "yes" {
			a = Yes
		}
		if !t.answer(r.Args[0], a) {
			return nil, fmt.Errorf("the question is no longer open")
		}
		return "ok", nil
	}
	return nil, fmt.Errorf("bad request %q", r.Op)
}
