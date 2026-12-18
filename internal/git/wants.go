package git

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// Reading along a fetch (spec §5.9, #4): which objects and refs a client
// asked upload-pack for, and whether it got a pack. Nothing here changes a
// byte of the stream; it reads copies.

// MaxCapture is how much of a client's request is kept for parsing. The wants
// come before the haves, so this holds them for any real repo.
const MaxCapture = 4 << 20

// Capture keeps the first MaxCapture bytes written to it and drops the rest.
// It never fails a write, so it can sit in an io.TeeReader.
type Capture struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	full bool
}

func (c *Capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := MaxCapture - c.buf.Len(); room > 0 {
		c.buf.Write(p[:min(room, len(p))])
	}
	if c.buf.Len() >= MaxCapture {
		c.full = true
	}
	return len(p), nil
}

// Bytes is what was kept; cut says whether more was written than kept.
func (c *Capture) Bytes() (b []byte, cut bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.buf.Bytes()), c.full
}

// FetchWants is what a fetch took, for the audit (spec §5.9): the wants in
// the captured request when the response carried a pack, else nil (a
// negotiation round, ls-refs, an up-to-date fetch). A request that does not
// parse gives nil and the error; the fetch itself is never affected.
func FetchWants(c *Capture, p *PackSniffer, gzipped bool) (*Wants, error) {
	if c == nil || p == nil || !p.SawPack() {
		return nil, nil
	}
	data, _ := c.Bytes()
	w, err := ParseWants(data, gzipped)
	if err != nil {
		return nil, err
	}
	if len(w.OIDs) == 0 && len(w.Refs) == 0 {
		return nil, nil
	}
	return &w, nil
}

// Wants is what a client asked upload-pack for.
type Wants struct {
	OIDs []string // want <oid>, deduplicated, in order
	Refs []string // want-ref <ref> (protocol v2)
}

// ParseWants reads the pkt-lines a client sent to upload-pack (an HTTP
// request body, gzip-encoded if gzipped, or the stdin of an SSH session) and
// returns its wants. It works for protocol v0/v1 (`want <oid> <caps>`) and v2
// (`want <oid>`, `want-ref <ref>`, also several commands in one SSH
// session). A stream cut short (the capture limit, a gzip body cut with it)
// still yields the wants before the cut; garbage yields an error.
func ParseWants(data []byte, gzipped bool) (Wants, error) {
	if gzipped {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return Wants{}, fmt.Errorf("wants: gzip: %w", err)
		}
		data, _ = io.ReadAll(zr) // a cut body ends in ErrUnexpectedEOF; keep what decoded
	}
	var w Wants
	seen := map[string]bool{}
	for len(data) >= 4 {
		n, err := strconv.ParseUint(string(data[:4]), 16, 16)
		if err != nil {
			return w, fmt.Errorf("wants: bad pkt-line length %q", data[:4])
		}
		if n < 4 { // flush 0000, delim 0001, response-end 0002
			data = data[4:]
			continue
		}
		if int(n) > len(data) {
			break // cut in the middle of a packet
		}
		line := strings.TrimSuffix(string(data[4:n]), "\n")
		data = data[n:]
		switch {
		case strings.HasPrefix(line, "want-ref "):
			if ref := strings.TrimPrefix(line, "want-ref "); strings.HasPrefix(ref, "refs/") && !seen[ref] {
				seen[ref] = true
				w.Refs = append(w.Refs, ref)
			}
		case strings.HasPrefix(line, "want "):
			oid, _, _ := strings.Cut(strings.TrimPrefix(line, "want "), " ")
			if isOID(oid) && !seen[oid] {
				seen[oid] = true
				w.OIDs = append(w.OIDs, oid)
			}
		}
	}
	return w, nil
}

// isOID: a SHA-1 or SHA-256 object name in lower-case hex.
func isOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// PackSniffer watches upload-pack's output for pack data: a side-band band-1
// packet (protocol v2, and v0/v1 with side-band) or a raw PACK stream (v0
// without side-band). Negotiation answers (ACK/NAK, acknowledgments, ready)
// and ref advertisements are text and never start with byte 1. Feed it every
// byte of the response in order; it stops looking once it saw a pack.
type PackSniffer struct {
	mu     sync.Mutex
	saw    bool
	hdr    []byte // bytes of the pkt length being read
	remain int    // payload bytes of the current packet still to skip
	first  bool   // the next payload byte is the first of a packet
	broken bool   // not a pkt-line stream any more; give up
}

// Observe feeds the next bytes of the response.
func (p *PackSniffer) Observe(b []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(b) > 0 && !p.saw && !p.broken {
		if p.remain > 0 {
			if p.first {
				p.first = false
				if b[0] == 1 {
					p.saw = true
					return
				}
			}
			k := min(p.remain, len(b))
			p.remain -= k
			b = b[k:]
			continue
		}
		need := 4 - len(p.hdr)
		k := min(need, len(b))
		p.hdr = append(p.hdr, b[:k]...)
		b = b[k:]
		if len(p.hdr) < 4 {
			return
		}
		h := string(p.hdr)
		p.hdr = p.hdr[:0]
		if h == "PACK" {
			p.saw = true
			return
		}
		n, err := strconv.ParseUint(h, 16, 16)
		if err != nil {
			p.broken = true
			return
		}
		if n >= 4 {
			p.remain, p.first = int(n)-4, n > 4
		}
	}
}

// SawPack reports whether the response carried pack data.
func (p *PackSniffer) SawPack() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.saw
}

// Tip is a served ref and the commit it stands for.
type Tip struct {
	Ref    string
	Commit string // the ref's commit (an annotated tag peeled)
}

// ServedTips maps each object a client may want (a ref's target, and an
// annotated tag's commit) to the served refs pointing at it. Refs hidden from
// upload-pack (uploadpack.hideRefs: quarantined and staged, spec §6.4, §8.9)
// are left out, as are refs/tulli/.
func ServedTips(ctx context.Context, repoPath string) (map[string][]Tip, error) {
	hidden, err := hiddenRefs(ctx, repoPath)
	if err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, "git", "-C", repoPath, "for-each-ref",
		"--format=%(objectname) %(*objectname) %(refname)").Output()
	if err != nil {
		return nil, fmt.Errorf("for-each-ref: %w", err)
	}
	tips := map[string][]Tip{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		oid, peeled, ref := f[0], "", f[len(f)-1]
		if len(f) == 3 {
			peeled = f[1]
		}
		if strings.HasPrefix(ref, "refs/tulli/") || isHidden(ref, hidden) {
			continue
		}
		commit := oid
		if peeled != "" {
			commit = peeled
		}
		t := Tip{Ref: ref, Commit: commit}
		tips[oid] = append(tips[oid], t)
		if peeled != "" {
			tips[peeled] = append(tips[peeled], t)
		}
	}
	return tips, nil
}

// isHidden applies uploadpack.hideRefs prefix matching: an entry hides the
// ref itself and everything below it.
func isHidden(ref string, hidden []string) bool {
	for _, h := range hidden {
		h = strings.TrimSuffix(h, "/")
		if ref == h || strings.HasPrefix(ref, h+"/") {
			return true
		}
	}
	return false
}
