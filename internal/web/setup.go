package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"

	"codeberg.org/qwc/tulli/internal/auth"
	"codeberg.org/qwc/tulli/internal/settings"
)

// WithSettings sets the operator settings the setup page reads (public URLs,
// upstream hosts). Returns the server for chaining.
func (s *Server) WithSettings(p settings.Provider) *Server {
	s.settings = p
	return s
}

// setupView is the /setup page (#20).
type setupView struct {
	SSH        bool
	BypassText string
	Problems   []string

	Config        string // the .gitconfig fragment, starting with its revision marker
	Revision      string // short content hash of the fragment (§5.3)
	DownloadQuery string // query string reproducing this fragment
	RefreshCmd    string // shell one-liner that re-downloads the fragment (§5.3)

	// HTTPS credential step.
	CredProtocol, CredHost, CredUser string
	Token                            string // a git token just created here (shown once)
	TokenName                        string
	TokenError                       string
	CanMint                          bool // a stored account (not the bootstrap admin)

	Hosts        []string
	AnyHost      bool // operator allows any host; Hosts is commonHosts
	NoHosts      bool // no host is allowed at all (production, unset); no config
	BaseMissing  bool // the needed public URL is not configured; Config uses a placeholder
	IsAdmin      bool
	ExampleClone string
	Privacy      *privacyNote // what tulli keeps about fetches (§5.9)
}

// buildSetup computes the page and the download from the request's query:
// transport=ssh|https (default https) and bypass=<list>. GET only, no state.
func (s *Server) buildSetup(r *http.Request, me auth.Identity) setupView {
	q := r.URL.Query()
	if r.Method == http.MethodPost {
		q = r.Form // the token form carries transport and bypass along
	}
	v := setupView{
		SSH:        q.Get("transport") == "ssh",
		BypassText: strings.TrimSpace(q.Get("bypass")),
		IsAdmin:    roleRank(me.Role) >= roleRank(auth.RoleAdmin),
		CredUser:   me.Login,
		CanMint:    me.UserID != 0,
	}
	var p settings.Provider = settings.Static{}
	if s.settings != nil {
		p = s.settings
	}
	policy := p.UpstreamHosts()
	switch {
	case policy.Any:
		v.AnyHost = true
		v.Hosts = commonHosts
	case policy.None():
		v.NoHosts = true
		return v
	default:
		v.Hosts = policy.Hosts
	}

	base := p.PublicGitURL()
	if v.SSH {
		base = p.PublicSSH()
	}
	if base == "" {
		v.BaseMissing = true
		base = placeholderGitURL
		if v.SSH {
			base = placeholderSSH
		}
	}

	bypass, problems := parseBypass(v.BypassText, v.Hosts)
	v.Problems = problems
	body := renderGitConfig(gitConfigOpts{SSH: v.SSH, Base: base, Hosts: v.Hosts, Bypass: bypass})
	v.Revision = configRevision(body)
	v.Config = revisionMarker(v.Revision, v.Hosts, v.AnyHost) + body
	if !v.SSH {
		v.CredProtocol, v.CredHost = credentialHost(base)
	}

	dq := url.Values{}
	if v.SSH {
		dq.Set("transport", "ssh")
	}
	if v.BypassText != "" {
		dq.Set("bypass", v.BypassText)
	}
	v.DownloadQuery = dq.Encode()
	v.ExampleClone = "https://" + v.Hosts[0] + "/"
	v.RefreshCmd = refreshCommand(s.webBase(r), v.DownloadQuery, v.SSH, v.CredProtocol, v.CredHost)
	return v
}

// configRevision is the first 12 hex digits of the SHA-256 of the fragment
// (without its marker line): the same inputs give the same revision, so it
// needs no storage, and any change to hosts, addresses or bypasses shows.
func configRevision(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])[:12]
}

// revisionMarker is the fragment's first line, for comparing a saved copy with
// the setup page.
func revisionMarker(rev string, hosts []string, anyHost bool) string {
	list := strings.Join(hosts, ", ")
	if anyHost {
		list = "any host (covering " + list + ")"
	}
	return "# tulli.gitconfig revision " + rev + "; hosts: " + list + "\n"
}

// refreshCommand re-downloads the fragment over the saved copy. It reads the
// token from git's credential helper (where the HTTPS step put it); over SSH
// there is none, so it takes $TULLI_TOKEN, a token with the git scope. curl
// -f fails on a refused token, and the copy is replaced only after a complete
// download.
func refreshCommand(webBase, query string, ssh bool, credProtocol, credHost string) string {
	token := `$TULLI_TOKEN`
	if !ssh && credHost != "" {
		token = `$(printf 'url=` + credProtocol + `://` + credHost + `\n\n' | GIT_TERMINAL_PROMPT=0 git credential fill | sed -n 's/^password=//p')`
	}
	u := webBase + "/setup/tulli.gitconfig"
	if query != "" {
		u += "?" + query
	}
	return `f="$HOME/.config/git/tulli.gitconfig"; curl -fsS -H "Authorization: Bearer ` + token + `" \` + "\n" +
		`  '` + u + `' -o "$f.new" && mv "$f.new" "$f"`
}

// guardGitConfig guards the fragment download. Besides a session or an
// api:read token, a git-scoped token may read it (§5.3): it holds no secret,
// and a token that may fetch through tulli may read where to fetch. A request
// with an Authorization header that does not authenticate gets a 401, never
// the login redirect, so a scripted refresh cannot save a login page over the
// config.
func (s *Server) guardGitConfig(h handlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := s.authenticate(r)
		if !ok {
			if r.Header.Get("Authorization") != "" {
				http.Error(w, "this token is not valid", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if roleRank(id.Role) < roleRank(auth.RoleViewer) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !id.Allows(auth.ScopeAPIRead) && !id.Allows(auth.ScopeGit) {
			http.Error(w, "this token lacks the git or api:read scope", http.StatusForbidden)
			return
		}
		h(w, r, id)
	}
}

// setupToken creates a git-only token for this machine and shows the page
// with it filled into the credential step.
func (s *Server) setupToken(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	v := s.buildSetup(r, me)
	owner, ok, err := s.store.AccountByID(r.Context(), me.UserID)
	if err != nil || !ok {
		v.TokenError = "The bootstrap admin has no stored account, so no tokens."
		s.render(w, r, http.StatusBadRequest, "setup", me, "Setup", v)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = "git"
	}
	raw, _, nt, err := s.mintToken(r, me, owner, tokenRequest{Name: name, Scopes: []string{string(auth.ScopeGit)}})
	if err != nil {
		v.TokenError = err.Error()
		s.render(w, r, http.StatusBadRequest, "setup", me, "Setup", v)
		return
	}
	v.Token, v.TokenName = raw, nt.Name
	s.render(w, r, http.StatusOK, "setup", me, "Setup", v)
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	v := s.buildSetup(r, me)
	v.Privacy = s.fetchPrivacy()
	s.render(w, r, http.StatusOK, "setup", me, "Setup", v)
}

// setupDownload serves the fragment as a file to save as
// ~/.config/git/tulli.gitconfig.
func (s *Server) setupDownload(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	v := s.buildSetup(r, me)
	if v.NoHosts {
		http.Error(w, "no upstream host is allowed on this tulli instance yet", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="tulli.gitconfig"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(v.Config))
}
