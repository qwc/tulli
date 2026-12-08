package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"time"
)

// bootstrapAdminUID is the sentinel user id carried by a session minted from the
// bootstrap admin token. It is negative so it can never collide with a real
// users.id (which is a positive bigserial), and it is only honoured while the
// bootstrap token is still configured — see authenticate().
const bootstrapAdminUID int64 = -1

// sessions issues and verifies the browser session cookie. The cookie is a
// stateless, HMAC-signed assertion "this is user N until T" — it carries no
// role, so role/kind are re-resolved from the store on every request and a
// demoted or deleted user loses access immediately (revocation). Being
// stateless (no server-side table), any carved-out web replica sharing the
// secret validates the same cookie. This is deliberately a small seam: a
// DB-backed revocable session store can replace it later without touching the
// handlers.
type sessions struct {
	secret []byte
	ttl    time.Duration
}

func newSessions(secret []byte, ttl time.Duration) *sessions {
	return &sessions{secret: secret, ttl: ttl}
}

// issue returns a signed cookie value asserting uid at the user's current
// session epoch (§5.1: bumping users.session_epoch voids every older cookie),
// valid for the TTL, plus its
// expiry time (for the cookie's Expires/Max-Age). A random nonce makes every
// login a distinct session, so values derived from it (the CSRF token) differ
// too, even for two logins of the same user within one second.
func (s *sessions) issue(uid, epoch int64) (value string, expiry time.Time) {
	expiry = time.Now().Add(s.ttl)
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		panic("session nonce: " + err.Error()) // crypto/rand never fails on supported platforms
	}
	payload := strconv.FormatInt(uid, 10) + ":" + strconv.FormatInt(epoch, 10) + ":" + strconv.FormatInt(expiry.Unix(), 10) + ":" +
		base64.RawURLEncoding.EncodeToString(nonce)
	return payload + "." + s.sign(payload), expiry
}

// verify checks the signature and expiry, returning the asserted uid and
// epoch. The caller compares the epoch with the user's current one.
func (s *sessions) verify(value string) (uid, epoch int64, ok bool) {
	payload, sig, found := strings.Cut(value, ".")
	if !found {
		return 0, 0, false
	}
	if !hmac.Equal([]byte(sig), []byte(s.sign(payload))) {
		return 0, 0, false
	}
	parts := strings.Split(payload, ":") // uid:epoch:exp:nonce
	if len(parts) != 4 || parts[3] == "" {
		return 0, 0, false
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || time.Now().Unix() >= exp {
		return 0, 0, false
	}
	uid, err1 := strconv.ParseInt(parts[0], 10, 64)
	epoch, err2 := strconv.ParseInt(parts[1], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uid, epoch, true
}

func (s *sessions) sign(payload string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
