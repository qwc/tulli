// Package httpsrv is the HTTP door onto the core hallway: it resolves identity
// (a no-op in stage 1), parses the path, calls the gate, hands off to
// git-http-backend when allowed, and records the fetch. It depends on the
// Gate/Handoff interfaces (not concrete types) so the routing can be tested with
// fakes.
package httpsrv

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/core"
	"codeberg.org/qwc/tulli/internal/git"
	"codeberg.org/qwc/tulli/internal/settings"
)

// Gate is the hallway seam (implemented by *core.Gatekeeper).
type Gate interface {
	Admit(ctx context.Context, ref git.RepoRef, verb string, id auth.Identity) (core.Admission, error)
	FinishAudit(ctx context.Context, a core.Access)
}

// Handoff serves the bytes for an admitted request (implemented by *git.Backend).
type Handoff interface {
	Serve(w http.ResponseWriter, r *http.Request, repoPath, verb string)
}

// Notices carry the sign-in window into git's output (spec §5.4,
// implemented by *oidc.Notices).
type Notices interface {
	// StaleByToken: the explanation for a token whose owner the window
	// disabled.
	StaleByToken(ctx context.Context, token string) (msg string, ok bool)
	// GitWarning: lines for userID before the window closes; nil for none.
	// Over HTTP they ride a band-2 packet in a protocol v2 fetch response
	// (git.NoticeWriter).
	GitWarning(ctx context.Context, userID int64) []string
}

// AnonymousPolicy is how anonymous HTTP fetching is treated (spec §5.9;
// implemented by *settings.Layered).
type AnonymousPolicy interface {
	AnonymousFetch() string              // open, warn or refuse
	AnonymousFetchRefuseFrom() time.Time // when warn turns into refuse; zero = never
	PublicWebURL() string                // where the warning sends people
}

type Server struct {
	gate    Gate
	authr   auth.Authenticator
	backend Handoff
	log     *slog.Logger
	health  func(ctx context.Context) error // optional readiness check (WithHealth)
	notices Notices                         // nil = none
	anon    AnonymousPolicy                 // nil = open
	now     func() time.Time
}

// WithAnonymousPolicy sets how anonymous fetching is treated (spec §5.9).
func (s *Server) WithAnonymousPolicy(p AnonymousPolicy) *Server {
	s.anon = p
	return s
}

// anonymous is the effective mode for an anonymous request: warn turns into
// refuse at anonymous_fetch_refuse_from.
func (s *Server) anonymous() (mode string, refuseFrom time.Time) {
	if s.anon == nil {
		return settings.AnonymousFetchOpen, time.Time{}
	}
	mode, refuseFrom = s.anon.AnonymousFetch(), s.anon.AnonymousFetchRefuseFrom()
	if mode == settings.AnonymousFetchWarn && !refuseFrom.IsZero() && !s.now().Before(refuseFrom) {
		mode = settings.AnonymousFetchRefuse
	}
	return mode, refuseFrom
}

// anonymousWarning is the line git shows on an anonymous fetch in warn mode.
func (s *Server) anonymousWarning(refuseFrom time.Time) string {
	msg := "tulli: please fetch with a token; anonymous fetching will stop."
	if !refuseFrom.IsZero() {
		when := refuseFrom.UTC().Format("2006-01-02 15:04 UTC")
		if refuseFrom.UTC().Equal(refuseFrom.UTC().Truncate(24 * time.Hour)) {
			when = refuseFrom.UTC().Format(time.DateOnly)
		}
		msg = "tulli: anonymous fetching stops on " + when + "."
	}
	if base := s.anon.PublicWebURL(); base != "" {
		return msg + " Get a git token: " + strings.TrimRight(base, "/") + "/setup"
	}
	return msg + " Get a git token on tulli's setup page."
}

// WithNotices adds the sign-in window explanation (spec §5.4).
func (s *Server) WithNotices(n Notices) *Server {
	s.notices = n
	return s
}

// staleError is a token whose owner the sign-in window disabled.
type staleError struct{ msg string }

func (e staleError) Error() string { return e.msg }

func New(gate Gate, authr auth.Authenticator, backend Handoff, log *slog.Logger) *Server {
	return &Server{gate: gate, authr: authr, backend: backend, log: log, now: time.Now}
}

// WithHealth adds a readiness check to GET /healthz (e.g. a database ping).
// Returns the server for chaining.
func (s *Server) WithHealth(check func(ctx context.Context) error) *Server {
	s.health = check
	return s
}

// healthz is the liveness/readiness probe for compose healthchecks and the
// homelab update script (#33): 200 "ok" when the process serves and its
// dependencies answer within 5 seconds, 503 otherwise.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if s.health != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := s.health(ctx); err != nil {
			s.log.Warn("health check failed", "err", err)
			http.Error(w, "unhealthy: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
	}
	_, _ = w.Write([]byte("ok\n"))
}

// errInvalidToken marks a present-but-unresolvable credential (surfaced as 401);
// a missing credential is anonymous, not an error.
var errInvalidToken = errors.New("invalid credentials")

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.Handle("/repos/", http.HandlerFunc(s.serveRepos))
	return mux
}

func (s *Server) serveRepos(w http.ResponseWriter, r *http.Request) {
	ref, verb, err := git.ParseRequest(r.URL.Path)
	if err != nil {
		switch {
		case errors.Is(err, git.ErrUnsupported):
			http.Error(w, "tulli serves the git smart protocol only", http.StatusNotFound)
		default:
			http.Error(w, "bad repo path", http.StatusBadRequest)
		}
		return
	}

	// Read-only: refuse push at the door (defense-in-depth with core.Admit).
	if verb == git.VerbReceivePack || r.URL.Query().Get("service") == git.VerbReceivePack {
		http.Error(w, "tulli is read-only; push is not supported", http.StatusForbidden)
		return
	}

	// Identity is optional over HTTP: an anonymous fetch of a public repo is
	// allowed; a present-but-invalid token is rejected rather than silently
	// downgraded (a typo'd token shouldn't read as anonymous).
	id, err := s.authenticate(r)
	var stale staleError
	if errors.As(err, &stale) {
		// Not 401: git would tell the credential helper to erase the token,
		// and signing in again makes the same token work (spec §5.4). Like a
		// block, git shows the text only as an ERR pkt-line at info/refs.
		if verb == git.VerbInfoRefs {
			git.WriteBlock(w, stale.msg)
		} else {
			http.Error(w, stale.msg, http.StatusForbidden)
		}
		return
	}
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="tulli"`)
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	// Anonymous fetching may be refused (spec §5.9). A 401 is what makes git
	// send credentials or ask its helper; git shows none of this text.
	if id.IsAnonymous() {
		if mode, _ := s.anonymous(); mode == settings.AnonymousFetchRefuse {
			w.Header().Set("WWW-Authenticate", `Basic realm="tulli"`)
			http.Error(w, "tulli: anonymous fetching is off; fetch with a git token from the tulli setup page", http.StatusUnauthorized)
			return
		}
	}
	// A token must carry the git scope (spec §5.1): an API token leaked into
	// a build log is not also a fetch credential, and vice versa.
	if !id.Allows(auth.ScopeGit) {
		http.Error(w, "this token has no git scope; create a git token on the tulli setup page", http.StatusForbidden)
		return
	}

	adm, err := s.gate.Admit(r.Context(), ref, verb, id)
	if err != nil {
		s.log.Error("admit failed", "ref", ref.String(), "verb", verb, "err", err)
		http.Error(w, "upstream mirror unavailable", http.StatusBadGateway)
		return
	}
	if !adm.Allowed {
		// A real git client reads the block only as an ERR pkt-line at info/refs
		// (spec §3.3); a plain 403 there is swallowed as a generic HTTP error. For
		// the git-upload-pack POST (or a browser) a 403 with the text is right.
		if verb == git.VerbInfoRefs {
			git.WriteBlock(w, adm.BlockMsg)
		} else {
			http.Error(w, adm.BlockMsg, http.StatusForbidden)
		}
		return
	}

	s.log.Info("serve", "ref", ref.String(), "verb", verb, "service", r.URL.Query().Get("service"))
	cw := &countingWriter{ResponseWriter: w}
	// Read along (spec §5.9): a copy of what the client asks for, and
	// whether the answer carried a pack. Neither touches the stream.
	var capture *git.Capture
	if verb == git.VerbUploadPack && r.Body != nil {
		capture, cw.sniff = &git.Capture{}, &git.PackSniffer{}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.TeeReader(r.Body, capture), r.Body}
	}
	nw := git.NewNoticeWriter(cw, r, s.gitWarning(r, verb, id, adm.Notices))
	s.backend.Serve(nw, r, adm.RepoPath, verb)
	if _, err := nw.Finish(); err != nil {
		s.log.Debug("notice write failed", "ref", ref.String(), "err", err)
	}
	gzipped := strings.Contains(r.Header.Get("Content-Encoding"), "gzip")
	wants, err := git.FetchWants(capture, cw.sniff, gzipped)
	if err != nil {
		s.log.Debug("wants unreadable; fetch not attributed", "ref", ref.String(), "err", err)
	}
	s.gate.FinishAudit(r.Context(), core.Access{
		RepoID:   adm.RepoID,
		UserID:   adm.UserID,
		SourceIP: clientIP(r),
		Status:   cw.status(),
		Bytes:    cw.n,
		Scan:     adm.Scan,
		Wants:    wants,
		RepoPath: adm.RepoPath,
	})
}

// gitWarning is the lines git shows with this fetch, if it can carry them:
// only a protocol v2 upload-pack POST has a response with side-band
// (git.NoticeWriter). A person may get the sign-in window warning (§5.4),
// an anonymous fetch the anonymous-fetch warning (§5.9); everyone the
// gate's notices (held-back refs, §5.9). Checked first so other requests
// cost no lookup.
func (s *Server) gitWarning(r *http.Request, verb string, id auth.Identity, gate []string) []string {
	if verb != git.VerbUploadPack || !git.IsV2UploadPack(r) {
		return nil
	}
	var lines []string
	if id.IsAnonymous() {
		if mode, from := s.anonymous(); mode == settings.AnonymousFetchWarn {
			lines = append(lines, s.anonymousWarning(from))
		}
	} else if s.notices != nil {
		lines = append(lines, s.notices.GitWarning(r.Context(), id.UserID)...)
	}
	return append(lines, gate...)
}

// authenticate resolves the request's optional credential to an identity. No
// Authorization header → anonymous (allowed for public fetch). A present token
// (bearer, or the password field of git's basic auth) that does not resolve →
// errInvalidToken.
func (s *Server) authenticate(r *http.Request) (auth.Identity, error) {
	tok, ok := requestToken(r)
	if !ok {
		return auth.Anonymous, nil
	}
	id, ok, err := s.authr.ByToken(r.Context(), tok)
	if err != nil {
		return auth.Anonymous, err
	}
	if !ok {
		if s.notices != nil {
			if msg, stale := s.notices.StaleByToken(r.Context(), tok); stale {
				return auth.Anonymous, staleError{msg}
			}
		}
		return auth.Anonymous, errInvalidToken
	}
	return id, nil
}

// requestToken extracts a token from the Authorization header: a bearer token,
// or the password of HTTP basic auth (how a git client presents a token).
func requestToken(r *http.Request) (string, bool) {
	if h := r.Header.Get("Authorization"); h != "" {
		if t, ok := strings.CutPrefix(h, "Bearer "); ok {
			return t, true
		}
	}
	if _, pass, ok := r.BasicAuth(); ok && pass != "" {
		return pass, true
	}
	return "", false
}

// countingWriter records the response status and byte count for the audit trail
// while transparently forwarding to the underlying writer (including Flush, so
// git's streaming response isn't buffered).
type countingWriter struct {
	http.ResponseWriter
	code  int
	n     int64
	sniff *git.PackSniffer // nil = not watched
}

func (c *countingWriter) WriteHeader(code int) {
	if c.code == 0 {
		c.code = code
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *countingWriter) Write(b []byte) (int, error) {
	if c.code == 0 {
		c.code = http.StatusOK
	}
	if c.sniff != nil {
		c.sniff.Observe(b)
	}
	n, err := c.ResponseWriter.Write(b)
	c.n += int64(n)
	return n, err
}

func (c *countingWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap lets http.ResponseController reach the underlying writer's optional
// interfaces (Flusher/Hijacker) through the wrapper.
func (c *countingWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

func (c *countingWriter) status() int {
	if c.code == 0 {
		return http.StatusOK
	}
	return c.code
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
