package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// GitHub has no ID token (spec §5.4): the access token from the OAuth2 code
// flow reads the person from the REST API instead.

// GitHubScopes are the scopes a github provider always asks for: the profile,
// the email addresses (to find the primary verified one) and org/team
// membership (for allowed and role_map).
var GitHubScopes = []string{"read:user", "user:email", "read:org"}

// GitHubEndpoints derives the OAuth2 endpoints from the provider's issuer,
// which for github is the API base: https://api.github.com belongs to
// https://github.com, GitHub Enterprise Server's https://host/api/v3 to
// https://host; any other base (a local test server) serves both.
func GitHubEndpoints(apiBase string) (authURL, tokenURL string) {
	web := apiBase
	switch {
	case apiBase == githubAPI:
		web = "https://github.com"
	case strings.HasSuffix(apiBase, "/api/v3"):
		web = strings.TrimSuffix(apiBase, "/api/v3")
	}
	return web + "/login/oauth/authorize", web + "/login/oauth/access_token"
}

const (
	ghPageSize = 100
	ghMaxPages = 10 // 1000 orgs or teams is plenty; more is refused, not truncated
	ghMaxBody  = 4 << 20
)

// GitHubClaims reads the signed-in person with the access token: GET /user
// (numeric id, login, name), GET /user/emails (the primary address and
// whether GitHub verified it) and the memberships the access rules compare
// against, lower case: active org memberships as "org" (GET
// /user/memberships/orgs) and, when p names any team, teams as "org/team"
// (GET /user/teams). An org that restricts OAuth app access hides its
// membership until an org owner approves the app; such a person is then
// refused, not let in.
// wantTeams: a tulli team names an org/team of this provider (spec §5.7),
// so the team list is read even if allowed and role_map name none.
func GitHubClaims(ctx context.Context, client *http.Client, p Provider, token string, wantTeams bool) (Claims, error) {
	gh := ghAPI{ctx: ctx, client: client, base: p.Issuer, token: token}

	var u struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
		Email string `json:"email"`
	}
	if err := gh.get("/user", &u); err != nil {
		return Claims{}, err
	}
	if u.ID <= 0 {
		return Claims{}, refuse("github: /user returned no numeric id")
	}
	c := Claims{Subject: strconv.FormatInt(u.ID, 10), Name: u.Name}
	if c.Name == "" {
		c.Name = u.Login
	}

	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := gh.get("/user/emails?per_page=100", &emails); err != nil {
		return Claims{}, err
	}
	for _, e := range emails {
		if e.Primary {
			c.Email, c.EmailVerified = strings.TrimSpace(e.Email), e.Verified
			break
		}
	}
	if c.Email == "" {
		c.Email = strings.TrimSpace(u.Email) // public profile email: never counts as verified
	}

	err := gh.pages("/user/memberships/orgs?state=active", func(raw json.RawMessage) (int, error) {
		var ms []struct {
			State        string `json:"state"`
			Organization struct {
				Login string `json:"login"`
			} `json:"organization"`
		}
		if err := json.Unmarshal(raw, &ms); err != nil {
			return 0, err
		}
		for _, m := range ms {
			if m.State == "active" && m.Organization.Login != "" {
				c.Groups = append(c.Groups, strings.ToLower(m.Organization.Login))
			}
		}
		return len(ms), nil
	})
	if err != nil {
		return Claims{}, err
	}

	if p.namesTeam() || wantTeams {
		err := gh.pages("/user/teams", func(raw json.RawMessage) (int, error) {
			var ts []struct {
				Slug         string `json:"slug"`
				Organization struct {
					Login string `json:"login"`
				} `json:"organization"`
			}
			if err := json.Unmarshal(raw, &ts); err != nil {
				return 0, err
			}
			for _, t := range ts {
				if t.Slug != "" && t.Organization.Login != "" {
					c.Groups = append(c.Groups, strings.ToLower(t.Organization.Login+"/"+t.Slug))
				}
			}
			return len(ts), nil
		})
		if err != nil {
			return Claims{}, err
		}
	}
	return c, nil
}

// namesTeam reports whether allowed or role_map lists an org/team, so the
// team list is worth reading.
func (p Provider) namesTeam() bool {
	has := func(vals []string) bool {
		for _, v := range vals {
			if strings.Contains(v, "/") {
				return true
			}
		}
		return false
	}
	if has(p.Allowed) {
		return true
	}
	for _, vals := range p.RoleMap {
		if has(vals) {
			return true
		}
	}
	return false
}

type ghAPI struct {
	ctx    context.Context
	client *http.Client
	base   string
	token  string
}

// get reads base+path into v. Only the configured API base ever sees the
// token: paths are fixed here, Link headers are not followed.
func (g ghAPI) get(path string, v any) error {
	req, err := http.NewRequestWithContext(g.ctx, http.MethodGet, g.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := g.client.Do(req)
	if err != nil {
		return fmt.Errorf("github %s: %w", stripQuery(path), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, ghMaxBody+1))
	if err != nil {
		return fmt.Errorf("github %s: %w", stripQuery(path), err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		// A token without the scopes, or an org/app restriction: the person
		// is refused (audited), not an outage.
		return refuse("github %s: %s", stripQuery(path), resp.Status)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("github %s: %s", stripQuery(path), resp.Status)
	case len(body) > ghMaxBody:
		return fmt.Errorf("github %s: response too large", stripQuery(path))
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("github %s: %w", stripQuery(path), err)
	}
	return nil
}

// pages reads a list endpoint page by page until a short page. More than
// ghMaxPages full pages is an error: a truncated membership list could
// decide a role wrongly.
func (g ghAPI) pages(path string, each func(json.RawMessage) (int, error)) error {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 1; page <= ghMaxPages; page++ {
		var raw json.RawMessage
		q := url.Values{"per_page": {strconv.Itoa(ghPageSize)}, "page": {strconv.Itoa(page)}}
		if err := g.get(path+sep+q.Encode(), &raw); err != nil {
			return err
		}
		n, err := each(raw)
		if err != nil {
			return fmt.Errorf("github %s: %w", stripQuery(path), err)
		}
		if n < ghPageSize {
			return nil
		}
	}
	return errors.New("github " + stripQuery(path) + ": too many entries")
}

func stripQuery(path string) string {
	p, _, _ := strings.Cut(path, "?")
	return p
}
