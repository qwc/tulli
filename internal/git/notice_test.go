package git

import (
	"bytes"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	flushPkt = "0000"
	delimPkt = "0001"
)

var noticeLines = []string{"tulli: your access ends on 2027-01-13 (no sign-in for 23 days).", "tulli: sign in at https://t.example/login to keep git working."}

func noticePkt() string {
	return pktLine("\x02" + strings.Join(noticeLines, "\n") + "\n")
}

func v2Request() *http.Request {
	r := httptest.NewRequest("POST", "/repos/example.com/o/r/git-upload-pack", nil)
	r.Header.Set("Git-Protocol", "version=2")
	return r
}

// v2Fetch is the shape of a protocol v2 fetch response that carries a pack.
func v2Fetch(sections ...string) string {
	var b strings.Builder
	for _, s := range sections {
		b.WriteString(s)
		b.WriteString(delimPkt)
	}
	b.WriteString(pktLine("packfile\n"))
	b.WriteString(pktLine("\x02Enumerating objects: 3, done.\n"))
	b.WriteString(pktLine("\x01PACK\x00\x00\x00\x02\x00\x00\x00\x03" + strings.Repeat("\xff", 300)))
	b.WriteString(pktLine("\x02Total 3 (delta 0), reused 0 (delta 0)\n"))
	b.WriteString(pktLine("\x01" + strings.Repeat("z", 20)))
	b.WriteString(flushPkt)
	return b.String()
}

func withNotice(resp string) string {
	return resp[:len(resp)-4] + noticePkt() + flushPkt
}

type respHead struct {
	code     int
	ctype    string
	encoding string
}

var okHead = respHead{code: 200, ctype: "application/x-git-upload-pack-result"}

// run feeds resp to a NoticeWriter in the given chunks and returns what the
// client received and whether Finish inserted the notice.
func run(t *testing.T, r *http.Request, head respHead, lines []string, chunks []string) (string, bool) {
	t.Helper()
	rec := httptest.NewRecorder()
	nw := NewNoticeWriter(rec, r, lines)
	nw.Header().Set("Content-Type", head.ctype)
	if head.encoding != "" {
		nw.Header().Set("Content-Encoding", head.encoding)
	}
	nw.WriteHeader(head.code)
	for _, c := range chunks {
		if n, err := nw.Write([]byte(c)); err != nil || n != len(c) {
			t.Fatalf("Write = %d, %v; want %d", n, err, len(c))
		}
	}
	ok, err := nw.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return rec.Body.String(), ok
}

// splits are the ways each case is written: whole, byte by byte, and random
// chunks, so a pkt length or payload split across writes is covered.
func splits(s string) [][]string {
	out := [][]string{{s}}
	var bytewise []string
	for i := range len(s) {
		bytewise = append(bytewise, s[i:i+1])
	}
	out = append(out, bytewise)
	rng := rand.New(rand.NewSource(int64(len(s))))
	for range 20 {
		var cs []string
		for rest := s; rest != ""; {
			k := min(1+rng.Intn(9), len(rest))
			cs = append(cs, rest[:k])
			rest = rest[k:]
		}
		out = append(out, cs)
	}
	return out
}

func TestNoticeWriter_InsertsBeforeFinalFlush(t *testing.T) {
	cases := map[string]string{
		"pack only":             v2Fetch(),
		"after acknowledgments": v2Fetch(pktLine("acknowledgments\n") + pktLine("ACK 1234\n") + pktLine("ready\n")),
		"shallow clone":         v2Fetch(pktLine("shallow-info\n") + pktLine("shallow 0123456789012345678901234567890123456789\n")),
		"wanted-refs":           v2Fetch(pktLine("wanted-refs\n") + pktLine("0123456789012345678901234567890123456789 refs/heads/main\n")),
		"packfile-uris":         v2Fetch(pktLine("packfile-uris\n") + pktLine("abc https://cdn.example/p.pack\n")),
		"all sections": v2Fetch(pktLine("acknowledgments\n")+pktLine("ready\n"),
			pktLine("shallow-info\n")+pktLine("unshallow 0123456789012345678901234567890123456789\n"),
			pktLine("wanted-refs\n")+pktLine("0123456789012345678901234567890123456789 refs/heads/x\n")),
	}
	for name, resp := range cases {
		for i, chunks := range splits(resp) {
			got, ok := run(t, v2Request(), okHead, noticeLines, chunks)
			if !ok || got != withNotice(resp) {
				t.Fatalf("%s (split %d): inserted=%v\n got %q\nwant %q", name, i, ok, got, withNotice(resp))
			}
		}
	}
}

// Every case that is not exactly a v2 fetch with a pack goes out byte for
// byte as the backend wrote it.
func TestNoticeWriter_PassesThroughAnythingElse(t *testing.T) {
	full := v2Fetch()
	body := map[string]string{
		"ls-refs":                     pktLine("0123456789012345678901234567890123456789 HEAD\n") + flushPkt,
		"negotiation round, no pack":  pktLine("acknowledgments\n") + pktLine("NAK\n") + flushPkt,
		"ERR":                         pktLine("ERR upload-pack: not our ref\n") + flushPkt,
		"protocol v0 response":        pktLine("NAK\n") + pktLine("\x01PACK") + flushPkt,
		"band 3 error":                pktLine("packfile\n") + pktLine("\x01PACK") + pktLine("\x03fatal: oops\n") + flushPkt,
		"band 4":                      pktLine("packfile\n") + pktLine("\x04x") + flushPkt,
		"delim in pack":               pktLine("packfile\n") + pktLine("\x01PACK") + delimPkt + flushPkt,
		"response-end in pack":        pktLine("packfile\n") + pktLine("\x01PACK") + "0002",
		"empty pkt in pack":           pktLine("packfile\n") + "0004" + flushPkt,
		"bad length":                  pktLine("packfile\n") + "zz1x" + flushPkt,
		"length 3":                    pktLine("packfile\n") + "0003" + flushPkt,
		"unknown section":             pktLine("acknowledgments\n") + delimPkt + pktLine("surprise\n") + delimPkt + pktLine("packfile\n") + pktLine("\x01P") + flushPkt,
		"double delim":                pktLine("acknowledgments\n") + delimPkt + delimPkt + pktLine("packfile\n") + pktLine("\x01P") + flushPkt,
		"sideband-all headers":        pktLine("\x01packfile\n") + pktLine("\x01P") + flushPkt,
		"bytes after the final flush": full + flushPkt,
		"a pkt after the final flush": full + pktLine("\x02more\n"),
		"truncated before the flush":  full[:len(full)-4],
		"truncated inside the flush":  full[:len(full)-2],
		"truncated inside a payload":  full[:len(full)-14],
		"truncated inside a length":   full[:len(full)-4-len(pktLine("\x01"+strings.Repeat("z", 20)))+2],
		"empty":                       "",
	}
	for name, resp := range body {
		for i, chunks := range splits(resp) {
			if got, ok := run(t, v2Request(), okHead, noticeLines, chunks); ok || got != resp {
				t.Fatalf("%s (split %d): inserted=%v\n got %q\nwant %q", name, i, ok, got, resp)
			}
		}
	}

	// A full v2 fetch response, but the request or the response head is not
	// the one the writer may touch.
	v0 := v2Request()
	v0.Header.Del("Git-Protocol")
	v1 := v2Request()
	v1.Header.Set("Git-Protocol", "version=1")
	get := httptest.NewRequest("GET", "/repos/example.com/o/r/git-upload-pack", nil)
	get.Header.Set("Git-Protocol", "version=2")
	infoRefs := httptest.NewRequest("POST", "/repos/example.com/o/r/info/refs", nil)
	infoRefs.Header.Set("Git-Protocol", "version=2")
	reqs := map[string]*http.Request{"v0": v0, "v1": v1, "GET": get, "info/refs": infoRefs}
	for name, r := range reqs {
		if got, ok := run(t, r, okHead, noticeLines, []string{full}); ok || got != full {
			t.Errorf("request %s: inserted=%v", name, ok)
		}
	}
	heads := map[string]respHead{
		"500":           {code: 500, ctype: okHead.ctype},
		"advertisement": {code: 200, ctype: "application/x-git-upload-pack-advertisement"},
		"gzip":          {code: 200, ctype: okHead.ctype, encoding: "gzip"},
	}
	for name, h := range heads {
		if got, ok := run(t, v2Request(), h, noticeLines, []string{full}); ok || got != full {
			t.Errorf("response %s: inserted=%v", name, ok)
		}
	}
	if got, ok := run(t, v2Request(), okHead, nil, []string{full}); ok || got != full {
		t.Errorf("no lines: inserted=%v", ok)
	}
	long := []string{strings.Repeat("x", maxNotice)}
	if got, ok := run(t, v2Request(), okHead, long, []string{full}); ok || got != full {
		t.Errorf("an over-long notice: inserted=%v", ok)
	}
}

// The writer streams: pack data reaches the client as it is written; only
// the four bytes of a pkt length in the pack section wait.
func TestNoticeWriter_Streams(t *testing.T) {
	full := v2Fetch()
	rec := httptest.NewRecorder()
	nw := NewNoticeWriter(rec, v2Request(), noticeLines)
	nw.Header().Set("Content-Type", okHead.ctype)
	nw.WriteHeader(200)
	for i := range len(full) {
		_, _ = nw.Write([]byte{full[i]})
		if held := i + 1 - rec.Body.Len(); held < 0 || held > 4 {
			t.Fatalf("after %d bytes the client has %d", i+1, rec.Body.Len())
		}
	}
	if rec.Body.String() != full[:len(full)-4] {
		t.Fatal("before Finish the client should have everything but the final flush")
	}
}

// A line cannot forge more lines or overwrite git's output.
func TestNoticeWriter_OneLinePerLine(t *testing.T) {
	got, ok := run(t, v2Request(), okHead, []string{"a\nremote: forged\rb"}, []string{v2Fetch()})
	want := pktLine("\x02a remote: forged b\n") + flushPkt
	if !ok || !strings.HasSuffix(got, want) {
		t.Errorf("got %q", got[len(got)-len(want):])
	}
}

func TestIsV2UploadPack(t *testing.T) {
	r := v2Request()
	r.Header.Set("Git-Protocol", "object-format=sha1:version=2")
	if !IsV2UploadPack(r) {
		t.Error("version=2 among other keys not recognised")
	}
	r.Header.Set("Git-Protocol", "version=20")
	if IsV2UploadPack(r) {
		t.Error("version=20 taken for version=2")
	}
}

// Whatever the backend writes, the client gets exactly that, or that with the
// notice inserted before a final flush, and the split into writes does not
// matter.
func FuzzNoticeWriter(f *testing.F) {
	f.Add([]byte(v2Fetch()), uint8(3))
	f.Add([]byte(v2Fetch(pktLine("acknowledgments\n")+pktLine("ready\n"))), uint8(1))
	f.Add([]byte(pktLine("acknowledgments\n")+pktLine("NAK\n")+flushPkt), uint8(5))
	f.Add([]byte(pktLine("packfile\n")+"0000"), uint8(2))
	f.Fuzz(func(t *testing.T, resp []byte, step uint8) {
		var chunks []string
		k := int(step%16) + 1
		for rest := string(resp); rest != ""; {
			n := min(k, len(rest))
			chunks = append(chunks, rest[:n])
			rest = rest[n:]
		}
		got, ok := run(t, v2Request(), okHead, noticeLines, chunks)
		whole, okWhole := run(t, v2Request(), okHead, noticeLines, []string{string(resp)})
		if got != whole || ok != okWhole {
			t.Fatalf("depends on the split: %q vs %q", got, whole)
		}
		switch {
		case !ok && got != string(resp):
			t.Fatalf("changed without inserting:\n got %q\nwant %q", got, resp)
		case ok && (!bytes.HasSuffix(resp, []byte(flushPkt)) || got != withNotice(string(resp))):
			t.Fatalf("inserted somewhere else:\n got %q\n in %q", got, resp)
		}
	})
}
