package web

import (
	"crypto/hmac"
	"net/http"
)

// CSRF defence for cookie-authenticated writes.
//
// A browser attaches the session cookie to any request it sends to tulli, including
// one a hostile page triggers, so a cookie alone must not authorize a write.
// Three layers:
//
//  1. SameSite=Lax on the session cookie: browsers drop it on cross-site POSTs.
//  2. Sec-Fetch-Site: a write that the browser marks "cross-site" is refused
//     outright, cookie or not (this also covers the login form).
//  3. A synchronizer token: every POST form carries a hidden "csrf" field, an
//     HMAC of the session cookie under the session secret. It is stateless,
//     changes with every login, and a cross-site page can't read it. Cookie-
//     authenticated API writes send it as the X-CSRF-Token header.
//
// Bearer-token requests (tullictl, robots) are exempt: the browser never adds an
// Authorization header on its own, so there is nothing to forge.

const (
	csrfField  = "csrf"
	csrfHeader = "X-CSRF-Token"
)

// csrfToken is the form token for the request's session, or "" without one.
func (s *Server) csrfToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return ""
	}
	if _, ok := s.sessionOf(r.Context(), c.Value); !ok {
		return ""
	}
	return s.sessions.sign("csrf:" + c.Value)
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// crossSite reports a request the browser itself labels as cross-site.
func crossSite(r *http.Request) bool { return r.Header.Get("Sec-Fetch-Site") == "cross-site" }

// csrfOK decides whether a request may change state. Safe methods always may;
// bearer-authenticated requests are not forgeable; anything else needs the
// session's token in the form field or header.
func (s *Server) csrfOK(r *http.Request) bool {
	if safeMethod(r.Method) {
		return true
	}
	if crossSite(r) {
		return false
	}
	if _, ok := bearer(r); ok {
		return true
	}
	want := s.csrfToken(r)
	if want == "" {
		return false
	}
	got := r.Header.Get(csrfHeader)
	if got == "" {
		got = r.PostFormValue(csrfField)
	}
	return hmac.Equal([]byte(got), []byte(want))
}
