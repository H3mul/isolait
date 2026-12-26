package review

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// neutral switches off everything in git that could run a program or change how files are read. The record's own
// configuration is empty, and neither the user's nor the project's is loaded.
var neutral = []string{"-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "core.hooksPath=/dev/null", "-c", "core.attributesFile=/dev/null",
	"-c", "core.quotePath=false", "-c", "core.fileMode=true", "-c", "core.symlinks=true", "-c", "core.protectNTFS=false", "-c", "core.protectHFS=false",
	"-c", "core.commitGraph=false", "-c", "core.multiPackIndex=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "index.threads=0"}

// attributes takes back every attribute that would convert files or pick a diff program; the record's info/attributes
// wins over any .gitattributes.
const attributes = "* !text !eol !crlf !ident !filter !working-tree-encoding !diff !merge !export-subst\n"

func (s *Store) command(env []string, stdin io.Reader, args ...string) ([]byte, string, error) {
	cmd := s.prepared(env, args...)
	cmd.Stdin = stdin
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		err = failed(args[0], err, &errb)
	}
	return out.Bytes(), errb.String(), err
}

// prepared is a git command with neutral settings and nothing of the caller's environment.
func (s *Store) prepared(env []string, args ...string) *exec.Cmd {
	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, s.git, append(append([]string{}, neutral...), args...)...)
	if s.ctx != nil {
		ownGroup(cmd)
	}
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1", "GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "GIT_LITERAL_PATHSPECS=1"}, env...)
	cmd.Dir = "/"
	if s.state.Top != "" {
		cmd.Dir = s.state.Top
	}
	return cmd
}

// plain runs git outside any repository.
func (s *Store) plain(stdin io.Reader, args ...string) ([]byte, string, error) {
	return s.command([]string{"GIT_DIR=/nonexistent"}, stdin, args...)
}

// run runs git on the record, with index as its index file, and the project's files as the working tree.
func (s *Store) run(index string, stdin io.Reader, args ...string) ([]byte, string, error) {
	return s.command([]string{"GIT_DIR=" + s.file("repo"), "GIT_WORK_TREE=" + s.state.Top, "GIT_INDEX_FILE=" + index}, stdin, args...)
}

func (s *Store) out(stdin io.Reader, args ...string) ([]byte, error) {
	b, _, err := s.run(s.file("none.index"), stdin, args...)
	return b, err
}

// prepare creates the record's repository.
func (s *Store) prepare() error {
	repo := s.file("repo")
	if _, err := os.Stat(filepath.Join(repo, "ready")); err == nil {
		return nil
	}
	if err := os.RemoveAll(repo); err != nil {
		return err
	}
	format := "sha1"
	if s.state.SHA256 {
		format = "sha256"
	}
	if _, _, err := s.command(nil, nil, "init", "-q", "--bare", "--template=", "--object-format="+format, repo); err != nil {
		return err
	}
	files := map[string]string{"info/attributes": attributes}
	if !s.content {
		files["objects/info/alternates"] = filepath.Join(s.state.CommonDir, "objects") + "\n"
	}
	if b, err := readSmall(filepath.Join(s.state.CommonDir, "shallow")); err == nil && !s.content {
		files["shallow"] = string(b) // where a shallow clone ends, as it was before the agent ran
	}
	files["ready"] = ""
	for _, f := range []string{"objects/info/alternates", "info/attributes", "shallow", "ready"} {
		if c, ok := files[f]; ok {
			os.MkdirAll(filepath.Dir(filepath.Join(repo, f)), 0o700)
			if err := os.WriteFile(filepath.Join(repo, f), []byte(c), 0o600); err != nil {
				return err
			}
		}
	}
	_, err := s.out(strings.NewReader(""), "hash-object", "-w", "--stdin") // the empty file, to compare a new one with
	return err
}

func (s *Store) hash() hash.Hash {
	if s.state.SHA256 {
		return sha256.New()
	}
	return sha1.New()
}

func (s *Store) emptyBlob() string {
	h := s.hash()
	h.Write([]byte("blob 0\x00"))
	return hex.EncodeToString(h.Sum(nil))
}

// have returns which of the objects ids exist, with their sizes.
func (s *Store) have(ids []string) (map[string]int64, error) {
	b, err := s.out(strings.NewReader(strings.Join(ids, "\n")+"\n"), "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)")
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[1] != "missing" {
			n, _ := strconv.ParseInt(f[2], 10, 64)
			out[f[0]] = n
		}
	}
	return out, nil
}

// wrong returns which of the objects ids have content that does not match their name. git does not check that when it
// reads an object.
func (s *Store) wrong(ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	b, err := s.out(strings.NewReader(strings.Join(ids, "\n")+"\n"), "cat-file", "--batch")
	if err != nil { // git stops at an object it cannot unpack: find it
		if len(ids) == 1 {
			return ids, nil
		}
		a, err := s.wrong(ids[:len(ids)/2])
		if err != nil {
			return nil, err
		}
		b, err := s.wrong(ids[len(ids)/2:])
		return append(a, b...), err
	}
	var bad []string
	r := bufio.NewReader(bytes.NewReader(b))
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return bad, nil
		}
		f := strings.Fields(l)
		if len(f) != 3 {
			continue
		}
		n, _ := strconv.ParseInt(f[2], 10, 64)
		h := s.hash()
		fmt.Fprintf(h, "%s %d\x00", f[1], n)
		if _, err := io.CopyN(h, r, n); err != nil {
			return nil, err
		}
		r.Discard(1)
		if hex.EncodeToString(h.Sum(nil)) != f[0] {
			bad = append(bad, f[0])
		}
	}
}

// objectFiles lists the project's object files with what changes when one is replaced; a process cannot set the change
// time.
func (s *Store) objectFiles() map[string]string {
	out := map[string]string{}
	root := filepath.Join(s.state.CommonDir, "objects")
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		st := fi.Sys().(*syscall.Stat_t)
		rel, _ := filepath.Rel(root, p)
		out[rel] = fmt.Sprintf("%d %d %d.%d %d.%d", fi.Size(), st.Ino, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec)
		return nil
	})
	return out
}

func (s *Store) loadObjects(name string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(s.file(name + ".objects"))
	if err != nil {
		return out
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(z)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "\t"); ok {
			out[k] = v
		}
	}
	return out
}

func (s *Store) saveObjects(name string, m map[string]string) error {
	f, err := os.OpenFile(s.file(name+".objects"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	z, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
	for k, v := range m {
		if !strings.ContainsAny(k, "\t\n") {
			fmt.Fprintf(z, "%s\t%s\n", k, v)
		}
	}
	return z.Close()
}

// checkObjects verifies the object files that are new or changed since old, and returns those whose content does not
// match their name. They are taken out of now, so that they are checked and named again until they are gone.
func (s *Store) checkObjects(old, now map[string]string) (bad, notes []string) {
	root := filepath.Join(s.state.CommonDir, "objects")
	if fi, err := os.Lstat(root); err != nil || !fi.IsDir() {
		return []string{root + " is no longer a directory"}, nil
	}
	packs := map[string]bool{}
	for f, id := range now {
		if old[f] == id {
			continue
		}
		dir, base := filepath.Split(f)
		switch {
		case len(dir) == 3 && len(base) >= 38:
			if err := s.checkLoose(filepath.Join(root, f), dir[:2]+base); err != nil {
				bad = append(bad, "object "+dir[:2]+base+": "+err.Error())
				delete(now, f)
			}
		case dir == "pack/" && (strings.HasSuffix(base, ".pack") || strings.HasSuffix(base, ".idx")):
			packs[strings.TrimSuffix(strings.TrimSuffix(base, ".pack"), ".idx")] = true
		case dir == "pack/" && base == "multi-pack-index":
			if _, _, err := s.command([]string{"GIT_DIR=" + s.file("repo")}, nil, "-c", "core.multiPackIndex=true", "multi-pack-index", "--object-dir="+root, "verify", "--no-progress"); err != nil {
				bad = append(bad, "pack/multi-pack-index: "+err.Error())
				delete(now, f)
			}
		case f == "info/alternates":
			notes = append(notes, "git now also reads objects from the places named in .git/objects/info/alternates")
		case strings.HasPrefix(f, "info/commit-graph"):
			if _, err := s.out(nil, "-c", "core.commitGraph=true", "commit-graph", "verify", "--object-dir="+root, "--no-progress"); err != nil {
				bad = append(bad, f+": "+err.Error())
				delete(now, f)
			}
		}
	}
	for p := range packs {
		if _, ok := now["pack/"+p+".idx"]; !ok {
			continue // git does not read a pack without its index
		}
		if _, err := s.out(nil, "index-pack", "--verify", filepath.Join(root, "pack", p+".pack")); err != nil {
			bad = append(bad, "pack/"+p+": "+err.Error())
			delete(now, "pack/"+p+".pack")
			delete(now, "pack/"+p+".idx")
		}
	}
	sort.Strings(bad)
	return bad, notes
}

func (s *Store) checkLoose(path, name string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil // packed or removed meanwhile
	}
	if err != nil {
		return errors.New("cannot be read")
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.New("is not a regular file")
	}
	z, err := zlib.NewReader(f)
	if err != nil {
		return errors.New("cannot be unpacked")
	}
	h := s.hash()
	if _, err := io.Copy(h, z); err != nil {
		return errors.New("cannot be unpacked")
	}
	if hex.EncodeToString(h.Sum(nil)) != name {
		return errors.New("its content does not match its name")
	}
	return nil
}

// refs reads the branches, tags and HEAD as files: git would first read the project's settings.
func (s *Store) refs() (map[string]string, string) {
	c := s.state.CommonDir
	if _, err := os.Lstat(filepath.Join(c, "reftable")); err == nil {
		return nil, "branches and tags were not compared: the repository keeps them in the reftable format"
	}
	out := map[string]string{}
	b, err := readFile(filepath.Join(c, "packed-refs"), 64<<20)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, "branches and tags were not compared: " + err.Error()
	}
	for _, l := range strings.Split(string(b), "\n") {
		if id, name, ok := strings.Cut(l, " "); ok && l[0] != '#' && l[0] != '^' {
			out[name] = id
		}
	}
	read := func(p, name string) {
		if b, err := readSmall(p); err == nil {
			out[name] = strings.TrimSpace(string(b))
		} else {
			out[name] = "unreadable"
		}
	}
	filepath.WalkDir(filepath.Join(c, "refs"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasSuffix(p, ".lock") {
			name, _ := filepath.Rel(c, p)
			read(p, name)
		}
		return nil
	})
	read(filepath.Join(s.state.GitDir, "HEAD"), "HEAD")
	return out, ""
}

// prune deletes the record's objects that neither st nor a state still shown needs.
func (s *Store) prune(st State) {
	keep := map[string]bool{s.emptyBlob(): true}
	for _, t := range []string{st.Tree, st.Staged} {
		if t == "" {
			continue
		}
		b, err := s.out(nil, "ls-tree", "-r", "-t", "-z", t)
		if err != nil {
			return // keeping too much is harmless
		}
		keep[t] = true
		for _, e := range strings.Split(string(b), "\x00") {
			if f := strings.Fields(e); len(f) > 2 {
				keep[f[2]] = true
			}
		}
	}
	for _, g := range st.Guard {
		if _, id, ok := strings.Cut(g, " "); ok {
			keep[id] = true
		}
	}
	root := filepath.Join(s.file("repo"), "objects")
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if dir := filepath.Base(filepath.Dir(p)); len(dir) == 2 && !keep[dir+filepath.Base(p)] {
				os.Remove(p)
			}
		}
		return nil
	})
}
