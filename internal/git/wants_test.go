package git

import (
	"bytes"
	"compress/gzip"
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const (
	oidA = "1111111111111111111111111111111111111111"
	oidB = "2222222222222222222222222222222222222222"
	oid2 = "3333333333333333333333333333333333333333333333333333333333333333" // SHA-256
)

func pkts(lines ...string) string {
	var b strings.Builder
	for _, l := range lines {
		switch l {
		case "0000", "0001", "0002":
			b.WriteString(l)
		default:
			b.WriteString(pktLine(l))
		}
	}
	return b.String()
}

func TestParseWants(t *testing.T) {
	v0 := pkts("want "+oidA+" multi_ack_detailed side-band-64k ofs-delta\n", "want "+oidB+"\n", "want "+oidA+"\n", "0000",
		"have "+oidB+"\n", "done\n")
	v2 := pkts("command=fetch\n", "agent=git/2.56\n", "0001", "thin-pack\n", "want "+oid2+"\n",
		"want-ref refs/heads/main\n", "have "+oidA+"\n", "done\n", "0000")
	ssh2 := pkts("command=ls-refs\n", "0001", "ref-prefix refs/heads/\n", "0000") + v2
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(v0))
	_ = zw.Close()

	for _, c := range []struct {
		name  string
		data  []byte
		gzip  bool
		oids  []string
		refs  []string
		isErr bool
	}{
		{name: "v0 with capabilities, deduplicated", data: []byte(v0), oids: []string{oidA, oidB}},
		{name: "v2 with want-ref and SHA-256", data: []byte(v2), oids: []string{oid2}, refs: []string{"refs/heads/main"}},
		{name: "v2 over SSH: ls-refs, then fetch", data: []byte(ssh2), oids: []string{oid2}, refs: []string{"refs/heads/main"}},
		{name: "gzip", data: gz.Bytes(), gzip: true, oids: []string{oidA, oidB}},
		{name: "gzip cut short", data: gz.Bytes()[:len(gz.Bytes())-8], gzip: true, oids: []string{oidA, oidB}},
		{name: "cut inside a packet", data: []byte(v0[:len(v0)-3]), oids: []string{oidA, oidB}},
		{name: "not a pkt-line stream", data: []byte("GET / HTTP/1.1\r\n"), isErr: true},
		{name: "not an object name", data: []byte(pkts("want HEAD\n", "want "+strings.ToUpper("ab"+oidA[2:])+"\n")), oids: nil},
	} {
		w, err := ParseWants(c.data, c.gzip)
		if (err != nil) != c.isErr || !slices.Equal(w.OIDs, c.oids) || !slices.Equal(w.Refs, c.refs) {
			t.Errorf("%s: %+v, %v", c.name, w, err)
		}
	}
}

func TestPackSniffer(t *testing.T) {
	for _, c := range []struct {
		name string
		resp string
		pack bool
	}{
		{"v2 fetch with a pack", pkts("acknowledgments\n", "ready\n", "0001", "packfile\n", "\x02Enumerating objects\n", "\x01PACK....", "0000"), true},
		{"v2 negotiation round", pkts("acknowledgments\n", "NAK\n", "0000"), false},
		{"v2 ls-refs", pkts(oidA+" refs/heads/main\n", "0000"), false},
		{"v0 advertisement then side-band pack", pkts(oidA+" HEAD\x00side-band-64k\n", "0000", "NAK\n", "\x01PACK...."), true},
		{"v0 without side-band", pkts("NAK\n") + "PACK\x00\x00\x00\x02", true},
		{"v0 up to date", pkts(oidA+" HEAD\n", "0000"), false},
	} {
		whole := &PackSniffer{}
		whole.Observe([]byte(c.resp))
		bytewise := &PackSniffer{}
		for i := range len(c.resp) {
			bytewise.Observe([]byte{c.resp[i]})
		}
		if whole.SawPack() != c.pack || bytewise.SawPack() != c.pack {
			t.Errorf("%s: whole %v, byte by byte %v; want %v", c.name, whole.SawPack(), bytewise.SawPack(), c.pack)
		}
	}
}

// The capture keeps the first MaxCapture bytes and never fails a write.
func TestCapture(t *testing.T) {
	c := &Capture{}
	big := bytes.Repeat([]byte("x"), MaxCapture-10)
	if n, err := c.Write(big); n != len(big) || err != nil {
		t.Fatal(n, err)
	}
	if n, err := c.Write(make([]byte, 100)); n != 100 || err != nil {
		t.Fatal(n, err)
	}
	b, cut := c.Bytes()
	if len(b) != MaxCapture || !cut {
		t.Errorf("kept %d, cut %v", len(b), cut)
	}
}

// ServedTips: branches, annotated tags by tag object and by commit; hidden
// and refs/tulli/ refs are left out.
func TestServedTips(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(cmd.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-q", "--bare", "-b", "main")
	tree := run("hash-object", "-t", "tree", "-w", "--stdin")
	c1 := run("commit-tree", "-m", "one", tree)
	c2 := run("commit-tree", "-m", "two", "-p", c1, tree)
	run("update-ref", "refs/heads/main", c2)
	run("update-ref", "refs/heads/evil", c1)
	run("update-ref", "refs/tulli/incoming/refs/heads/main", c1)
	run("tag", "-a", "-m", "v1", "v1", c1)
	tagObj := run("rev-parse", "refs/tags/v1")
	if err := SetHiddenRefs(ctx, dir, []string{"refs/heads/evil"}); err != nil {
		t.Fatal(err)
	}

	tips, err := ServedTips(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := tips[c2]; len(got) != 1 || got[0] != (Tip{Ref: "refs/heads/main", Commit: c2}) {
		t.Errorf("main: %+v", got)
	}
	want := Tip{Ref: "refs/tags/v1", Commit: c1}
	if got := tips[tagObj]; len(got) != 1 || got[0] != want {
		t.Errorf("tag object: %+v", got)
	}
	if got := tips[c1]; len(got) != 1 || got[0] != want {
		t.Errorf("c1 (hidden evil and staging must not show): %+v", got)
	}
}
