package web

import (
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

	Config        string // the .gitconfig fragment
	DownloadQuery string // query string reproducing this fragment

	// HTTPS credential step.
	CredProtocol, CredHost, CredUser string
	Token                            string // a git token just created here (shown once)
	TokenName                        string
	TokenError                       string
	CanMint                          bool // a stored account (not the bootstrap admin)

	Hosts        []string
	AnyHost      bool // operator allows any host; Hosts is commonHosts
	BaseMissing  bool // the needed public URL is not configured; Config uses a placeholder
	IsAdmin      bool
	ExampleClone string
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
	v.Hosts = p.UpstreamHosts()
	if len(v.Hosts) == 0 {
		v.AnyHost = true
		v.Hosts = commonHosts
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
	v.Config = renderGitConfig(gitConfigOpts{SSH: v.SSH, Base: base, Hosts: v.Hosts, Bypass: bypass})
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
	return v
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
	raw, nt, err := s.mintToken(r, me, owner, tokenRequest{Name: name, Scopes: []string{string(auth.ScopeGit)}})
	if err != nil {
		v.TokenError = err.Error()
		s.render(w, r, http.StatusBadRequest, "setup", me, "Setup", v)
		return
	}
	v.Token, v.TokenName = raw, nt.Name
	s.render(w, r, http.StatusOK, "setup", me, "Setup", v)
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	s.render(w, r, http.StatusOK, "setup", me, "Setup", s.buildSetup(r, me))
}

// setupDownload serves the fragment as a file to save as
// ~/.config/git/tulli.gitconfig.
func (s *Server) setupDownload(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	v := s.buildSetup(r, me)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="tulli.gitconfig"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(v.Config))
}
