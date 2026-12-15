package git

import (
	"net/http"
	"strconv"
	"strings"
)

// NoticeWriter adds one band-2 (progress) packet to the response of a
// protocol v2 `fetch` command, just before its final flush packet; git shows
// band 2 as `remote:` lines (spec §5.4, §3.3). It knows only the pkt-line
// framing, never the pack itself:
//
//	acknowledgments / shallow-info / wanted-refs / packfile-uris sections,
//	each started by its header pkt and separated by delim (0001), then the
//	"packfile" section, whose every pkt is side-band data (band 1, 2 or 3),
//	and a final flush (0000).
//
// It writes every byte it is given at once except the four bytes of a pkt
// length in the packfile section, which it holds until it knows whether they
// are the final flush. Anything else (not a v2 fetch, a response that is not
// a 200 upload-pack result, a negotiation round without a pack, a band-3
// error, a malformed length, bytes after the flush, or a stream that ends
// before the flush) puts it in pass-through: the response then goes out byte
// for byte as the backend wrote it.
//
// Wrap the ResponseWriter before the hand-off and call Finish once the
// backend has returned.
type NoticeWriter struct {
	w      http.ResponseWriter
	notice []byte // the band-2 pkt to insert; nil = pass-through from the start

	headerDone bool
	st         noticeState
	hdr        []byte // bytes of the pkt length being read (held in stPack)
	remain     int    // payload bytes still to come in the current pkt
	payload    []byte // start of the current payload, up to maxPeek bytes
	afterDelim bool   // the current pkt is a section header (first pkt or after 0001)
}

type noticeState int

const (
	stSections noticeState = iota // v2 fetch response before the packfile section
	stPack                        // inside the packfile section
	stHeld                        // the final flush is held back
	stPass                        // pass-through, nothing will be inserted
)

// maxPeek is enough for the longest section header ("acknowledgments\n").
const maxPeek = 32

// maxNotice keeps the band-2 pkt well under the 65520-byte pkt-line limit
// (git's own progress messages are short; ours are a few lines).
const maxNotice = 1000

var v2Sections = map[string]bool{
	"acknowledgments\n": true,
	"shallow-info\n":    true,
	"wanted-refs\n":     true,
	"packfile-uris\n":   true,
	"packfile\n":        true,
}

// NewNoticeWriter wraps w for the response to r. lines go out as one band-2
// packet, each line ending in a newline. With no lines, or when r is not a
// protocol v2 POST to git-upload-pack, the writer passes everything through.
func NewNoticeWriter(w http.ResponseWriter, r *http.Request, lines []string) *NoticeWriter {
	nw := &NoticeWriter{w: w, st: stPass}
	if len(lines) == 0 || !IsV2UploadPack(r) {
		return nw
	}
	var b strings.Builder
	b.WriteByte(2)
	for _, l := range lines {
		// A newline inside a line would let a caller forge extra lines;
		// a CR would let it overwrite git's own output.
		l = strings.Map(func(c rune) rune {
			if c == '\n' || c == '\r' {
				return ' '
			}
			return c
		}, l)
		b.WriteString(l)
		b.WriteByte('\n')
	}
	if b.Len() > maxNotice {
		return nw
	}
	nw.notice = []byte(pktLine(b.String()))
	nw.st = stSections
	nw.afterDelim = true
	return nw
}

// IsV2UploadPack reports whether r is a git-upload-pack POST in protocol v2,
// the only request whose response NoticeWriter changes.
func IsV2UploadPack(r *http.Request) bool {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/"+VerbUploadPack) {
		return false
	}
	for _, v := range r.Header.Values("Git-Protocol") {
		for _, kv := range strings.Split(v, ":") {
			if strings.TrimSpace(kv) == "version=2" {
				return true
			}
		}
	}
	return false
}

func (n *NoticeWriter) Header() http.Header { return n.w.Header() }

func (n *NoticeWriter) WriteHeader(code int) {
	if !n.headerDone {
		n.checkHeader(code)
	}
	n.w.WriteHeader(code)
}

// checkHeader turns the writer to pass-through unless the response is a
// plain 200 upload-pack result.
func (n *NoticeWriter) checkHeader(code int) {
	n.headerDone = true
	h := n.w.Header()
	if code != http.StatusOK || h.Get("Content-Type") != "application/x-git-upload-pack-result" ||
		h.Get("Content-Encoding") != "" {
		n.st = stPass
	}
}

func (n *NoticeWriter) Write(b []byte) (int, error) {
	if !n.headerDone {
		n.checkHeader(http.StatusOK)
	}
	if n.st == stPass {
		return n.w.Write(b)
	}
	// out is what may go out now; whatever the parser holds stays in n.hdr.
	out := make([]byte, 0, len(b)+8)
	for i := 0; i < len(b); {
		switch {
		case n.st == stPass:
			out = append(out, b[i:]...)
			i = len(b)
		case n.st == stHeld:
			// Bytes after the final flush: not the response we know.
			out = append(out, n.hdr...)
			n.hdr = nil
			n.st = stPass
		case n.remain > 0:
			k := min(n.remain, len(b)-i)
			if len(n.payload) < maxPeek {
				n.payload = append(n.payload, b[i:i+min(k, maxPeek-len(n.payload))]...)
			}
			out = append(out, b[i:i+k]...)
			i += k
			n.remain -= k
			if n.remain == 0 {
				n.endPayload()
			}
		default: // reading a pkt length
			n.hdr = append(n.hdr, b[i])
			i++
			if n.st == stSections {
				// Only the packfile section holds its lengths back.
				out = append(out, n.hdr[len(n.hdr)-1])
			}
			if len(n.hdr) == 4 {
				out = n.endLength(out)
			}
		}
	}
	if len(out) == 0 {
		return len(b), nil
	}
	if _, err := n.w.Write(out); err != nil {
		n.st = stPass
		return 0, err
	}
	return len(b), nil
}

// endLength handles a complete 4-byte pkt length in n.hdr and returns out
// with whatever may go out now.
func (n *NoticeWriter) endLength(out []byte) []byte {
	hdr := n.hdr
	held := n.st == stPack
	n.hdr = nil
	size, err := strconv.ParseUint(string(hdr), 16, 16)
	release := func() []byte {
		if held {
			return append(out, hdr...)
		}
		return out
	}
	switch {
	case err != nil || size == 2 || size == 3 || size > 65520:
		n.st = stPass
		return release()
	case size == 0: // flush
		if n.st == stPack {
			n.hdr = hdr // hold it: this may be the final flush
			n.st = stHeld
			return out
		}
		// A flush before the packfile section ends a negotiation round:
		// no side-band here.
		n.st = stPass
		return release()
	case size == 1: // delim
		if n.st == stSections && !n.afterDelim {
			n.afterDelim = true
			return release()
		}
		n.st = stPass
		return release()
	case size == 4: // an empty data pkt: never in a fetch response
		n.st = stPass
		return release()
	}
	n.remain = int(size) - 4
	n.payload = n.payload[:0]
	return release()
}

// endPayload checks a complete data pkt against the framing.
func (n *NoticeWriter) endPayload() {
	p := string(n.payload)
	switch n.st {
	case stSections:
		if n.afterDelim {
			n.afterDelim = false
			if !v2Sections[p] {
				n.st = stPass
				return
			}
			if p == "packfile\n" {
				n.st = stPack
			}
		}
	case stPack:
		// Band 1 is pack data, band 2 progress; band 3 is a fatal error,
		// after which a notice would only add noise.
		if p[0] != 1 && p[0] != 2 {
			n.st = stPass
		}
	}
}

// Finish ends the response: if the final flush of a v2 fetch is held, the
// notice goes out before it. It reports whether the notice was inserted.
// Call it once, after the backend has returned.
func (n *NoticeWriter) Finish() (bool, error) {
	if n.st == stHeld {
		buf := append(append([]byte{}, n.notice...), n.hdr...)
		n.hdr = nil
		n.st = stPass
		if _, err := n.w.Write(buf); err != nil {
			return false, err
		}
		return true, nil
	}
	held := n.st == stPack // in stSections, length bytes went out as they came
	n.st = stPass
	hdr := n.hdr
	n.hdr = nil
	if held && len(hdr) > 0 {
		// The stream ended inside a pkt length: send what came, as it came.
		_, err := n.w.Write(hdr)
		return false, err
	}
	return false, nil
}

// Flush sends what has been written; a held flush pkt stays held.
func (n *NoticeWriter) Flush() {
	if f, ok := n.w.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (n *NoticeWriter) Unwrap() http.ResponseWriter { return n.w }
