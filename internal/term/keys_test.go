package term

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// The keys that isolait uses, as a terminal sends them: plain, with modifyOtherKeys, and in the kitty protocol.
var encodings = map[string][]string{
	leader:  {"\x1c", "\x1b[27;5;92~", "\x1b[92;5u", "\x1b[92:124;5u", "\x1b[92;5:1u"},
	"d":     {"d", "\x1b[27;1;100~", "\x1b[100u", "\x1b[100;1:1u"},
	":":     {":", "\x1b[27;2;58~", "\x1b[59:58;2u", "\x1b[58u", "\x1b[59;2;58u"},
	"\x1b":  {"\x1b[27u", "\x1b[27;1;27~"},
	"\r":    {"\r", "\x1b[13u", "\x1b[57414u"},
	"\x7f":  {"\x7f", "\x1b[127u", "\x1b[27;1;127~"},
	"\x03":  {"\x03", "\x1b[99;5u", "\x1b[27;5;99~"},
	"Y":     {"Y", "\x1b[121;2u", "\x1b[121:89;2u", "\x1b[27;2;89~", "\x1b[89;2u"},
	"1":     {"1", "\x1b[49u", "\x1b[57400u"},
	"é":     {"é", "\x1b[233u"},
	"\x1by": {"\x1by", "\x1b[121;3u"},
}

// leader-key-encodings 1.2, 1.3.
func TestKeysInEveryEncoding(t *testing.T) {
	for _, l := range encodings[leader] {
		for _, d := range encodings["d"] {
			if got := run(NewInputFilter(0x1c), "a"+l+d+"b"); got != "[D:a]<detach>[D:b]" {
				t.Errorf("%q %q: %s", l, d, got)
			}
			if got := run(NewInputFilter(0x1c), "\x1b[200~"+l+d+"\x1b[201~"); strings.Contains(got, "<") {
				t.Errorf("a paste of %q %q: %s", l, d, got)
			}
		}
		for _, c := range encodings[":"] {
			for plain, forms := range encodings {
				for _, k := range forms {
					f := NewInputFilter(0x1c)
					var got []byte
					prompt := false
					for _, b := range []byte(l + c + k) { // cut everywhere
						for _, e := range f.Write([]byte{b}) {
							prompt = prompt || e.Kind == EvPrompt
							got = append(got, e.Data...)
						}
					}
					for _, e := range f.Flush() {
						got = append(got, e.Data...)
					}
					if !prompt || string(got) != plain {
						t.Errorf("%q %q, then %q in the prompt: %q, want %q", l, c, k, got, plain)
					}
				}
			}
		}
		f := NewInputFilter(0x1c)
		var twice []byte
		for _, e := range f.Write([]byte(l + l)) {
			twice = append(twice, e.Data...)
		}
		if string(twice) != l {
			t.Errorf("%q twice: %q", l, twice)
		}
	}
	for _, forms := range encodings { // without the leader each key reaches the agent as it came
		for _, k := range forms {
			if k == "\x1c" || strings.Contains(k, "92") {
				continue
			}
			var got []byte
			f := NewInputFilter(0x1c)
			for _, e := range append(f.Write([]byte(k)), f.Flush()...) {
				got = append(got, e.Data...)
			}
			if string(got) != k {
				t.Errorf("%q became %q", k, got)
			}
		}
	}
	// releases and Shift by itself between the two keys; the agent does not get the end of a key it never saw
	if got := run(NewInputFilter(0x1c), "\x1b[57442;5u\x1b[92;5u\x1b[92;5:2u\x1b[92;5:3u\x1b[57441;2u\x1b[58;2u\x1b[58;2:3u"); got != `[D:\x1b[57442;5u\x1b[57441;2u]<prompt>` {
		t.Error(got)
	}
	f := NewInputFilter(0x1c)
	f.Capture(true)
	if evs := f.Write([]byte("\x1b[27u\x1b[121u\x1b[121;1:3u")); len(evs) != 2 || string(evs[0].Data) != "\x1b" || string(evs[1].Data) != "y" {
		t.Errorf("Escape and y look like Alt-y, or a release like a key: %+v", evs)
	}
}

// 1.4: what an agent switched on is undone, no more and no less.
func TestTheKeyEncodingIsFollowed(t *testing.T) {
	for in, want := range map[string][2]string{ // on again, off
		"":                                  {"", ""},
		"\x1b[<u\x1b[>5u\x1b[>4;2m":         {"\x1b[>5u\x1b[>4;2m", "\x1b[<1u\x1b[>4m"},
		"\x1b[>5u\x1b[>4;2m\x1b[>4m\x1b[<u": {"", ""},
		"\x1b[>1u\x1b[>5u\x1b[=2;2u":        {"\x1b[>1u\x1b[>7u", "\x1b[<2u"},
		"\x1b[=1u":                          {"\x1b[=1u", "\x1b[=0u"},
		"\x1b[>1u\x1b[<99999999999999u\x1b[<5u\x1b[>4;2m\x1bc": {"", ""},
		"\x1b[?u\x1b[>0q\x1b[>4;99999999999999m":               {"", ""},
	} {
		var s Sanitizer
		out := string(s.Write([]byte(in)))
		if out != in {
			t.Errorf("%q became %q", in, out)
		}
		if m := s.Modes(); m.Keys.On(false) != want[0] || m.Keys.Off(false) != want[1] {
			t.Errorf("%q: on %q off %q", in, m.Keys.On(false), m.Keys.Off(false))
		}
	}
	var s Sanitizer
	s.Write([]byte("\x1b[>1u\x1b[?1049h\x1b[>5u" + strings.Repeat("\x1b[>8u", 1000)))
	k := s.Modes().Keys
	if k.On(false) != "\x1b[>1u" || k.Off(true) != "\x1b[<16u" {
		t.Errorf("the two screens: %q %q", k.On(false), k.Off(true))
	}
}

// clipboard-write 1.2: text may be put there; nothing can be read, and nothing else gets through.
func TestWhatMaySetTheClipboard(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	big := strings.Repeat("x", maxClip)
	allow := map[string]string{
		"c;" + b64("hi"): "hi", ";" + b64("two\r\nlines\t日本"): "two\r\nlines\t日本", "p;aGk": "hi", "s0;" + b64("a"): "a", "c;" + b64(big): big,
	}
	refuse := []string{"c;?", ";?", "p;?", "?;?", "cps;?", "c;", "c", "", "x;" + b64("a"), "c;!!", "c;" + b64("\x1b[31m"), "c;" + b64("a\x00"), "c;" + b64("\u009b1m"), "c;" + b64("\xff"), "c;" + b64(big+"y"), "c;aGk=;aGk="}
	for _, end := range []string{"\x07", "\x1b\\"} {
		for body, text := range allow {
			in, want := "a\x1b]52;"+body+end+"b", "a\x1b]52;c;"+b64(text)+"\ab"
			s := Sanitizer{Clipboard: func() bool { return true }}
			got := bytes.Clone(s.Write([]byte(in[:len(in)/2])))
			got = append(got, s.Write([]byte(in[len(in)/2:]))...)
			if string(got) != want {
				t.Errorf("%.40q: %.60q", in, got)
			}
			for _, off := range []*Sanitizer{{}, {Clipboard: func() bool { return false }}} {
				if got := string(off.Write([]byte(in))); got != "ab" {
					t.Errorf("not allowed now: %.60q", got)
				}
			}
		}
		for _, body := range refuse {
			s := Sanitizer{Clipboard: func() bool { return true }}
			if got := string(s.Write([]byte("a\x1b]52;" + body + end + "b"))); got != "ab" {
				t.Errorf("%.40q: %.60q", body, got)
			}
		}
	}
	s := Sanitizer{Clipboard: func() bool { return true }}
	s.Write([]byte("\x1b]52;c;" + strings.Repeat("a", 10<<20)))
	if len(s.buf) > 200<<10 {
		t.Errorf("an endless one is kept: %d", len(s.buf))
	}
	if got := string(s.Write([]byte("\x1b[1mon"))); got != "\x1b[1mon" {
		t.Errorf("after an unfinished one: %q", got)
	}
}

// 1.3: what the agent can make the terminal send is not the user.
func TestAnswersOfTheTerminalAreNotTyped(t *testing.T) {
	for in, want := range map[string]bool{
		"a": true, "\r": true, "\x1b[A": true, "\x1bOP": true, "\x1b[121u": true, "\x1b[27;5;99~": true, "\x1b[<0;1;1M": true, "\x1b[<32;1;1M": true, "\x1b[<65;1;1M": true, "\x1b[<35;1;1M": false, "\x1b[<51;1;1M": false, "\x1b[200~x\x1b[201~": true,
		"\x1b[?62;22c": false, "\x1b[>1;2;3c": false, "\x1b[12;5R": false, "\x1b[0n": false, "\x1b[?1u": false, "\x1b[?2004;1$y": false, "\x1b[I": false,
		"\x1bP>|kitty(0.4)\x1b\\": false, "\x1b]11;rgb:0/0/0\x1b\\": false, "\x1b]11;rgb:0/0/0\x07": false, "\x1b]11;x\x07y": true, "\x1bP1$r\x1b\\y": true,
	} {
		for _, cut := range []int{0, 1, len(in) - 1} {
			if cut > 0 && in[0] == 0x1b && in[1] == '[' {
				continue // held until it is whole
			}
			f := NewInputFilter(0x1c)
			f.Write([]byte(in[:cut]))
			f.Flush()
			f.Write([]byte(in[cut:]))
			f.Flush()
			if got := f.TookTyped(); got != want {
				t.Errorf("%q cut at %d: %v", in, cut, got)
			}
			if f.TookTyped() {
				t.Error("counted twice")
			}
		}
	}
	f := NewInputFilter(0x1c)
	f.Capture(true)
	f.Write([]byte("yes"))
	if f.TookTyped() {
		t.Error("what a popup got counts as typed in the session")
	}
}

// 1.2: a pause in the middle of a sequence changes nothing; without this a paste would never end, and no key of isolait's would
// work again.
func TestAPauseInsideASequence(t *testing.T) {
	flushed := func(f *InputFilter, parts ...string) string {
		var all []Event
		for _, p := range parts {
			all = append(all, f.Write([]byte(p))...)
			all = append(all, f.Flush()...)
		}
		return render(all)
	}
	for _, l := range encodings[leader][1:] {
		for cut := 3; cut < len(l); cut++ {
			if got := flushed(NewInputFilter(0x1c), l[:cut], l[cut:]+"d"); got != "<detach>" {
				t.Errorf("%q cut at %d: %s", l, cut, got)
			}
		}
	}
	for cut := 1; cut < len(pasteEnd); cut++ {
		f := NewInputFilter(0x1c)
		if got := flushed(f, "\x1b[200~x"+string(pasteEnd[:cut]), string(pasteEnd[cut:])+leader+"d"); got != "[D:x]<detach>" {
			t.Errorf("end of a paste cut at %d: %s", cut, got)
		}
	}
	if got := flushed(NewInputFilter(0x1c), "\x1b", "\x1b[", "a"); got != `[D:\x1b\x1b[a]` {
		t.Errorf("Escape and Alt-[ are held: %s", got)
	}
}

// clipboard-write 1.2: whatever a program prints, the clipboard gets only what clipText accepts, in isolait's own words.
func FuzzClipboard(f *testing.F) {
	f.Add([]byte("a\x1b]52;c;aGk=\x07b"), 3)
	f.Add([]byte("\x1b]52;c;?\x1b\\"), 5)
	f.Add([]byte("\x1b]8;;x\x1b]52;c;aGk\x07"), 9)
	f.Fuzz(func(t *testing.T, in []byte, cut int) {
		cut = max(0, min(cut, len(in)))
		s := Sanitizer{Clipboard: func() bool { return true }}
		out := bytes.Clone(s.Write(in[:cut]))
		out = append(out, s.Write(in[cut:])...)
		for _, p := range bytes.Split(out, []byte("\x1b]"))[1:] {
			body, _, ended := bytes.Cut(p, []byte("\a"))
			if !bytes.HasPrefix(p, []byte("8;")) && (!ended || !bytes.HasPrefix(body, []byte("52;c;")) || clipText(body) == nil) {
				t.Fatalf("%q lets %q through", in, p)
			}
		}
	})
}
