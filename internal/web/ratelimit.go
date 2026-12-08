package web

import (
	"strings"
	"sync"
	"time"
)

// loginLimiter counts failed sign-ins per key in a sliding window (spec §5.1):
// per account and per source IP. In memory, per process: one instance is the
// deployment it is built for. The bootstrap admin token never goes through it.
type loginLimiter struct {
	mu      sync.Mutex
	window  time.Duration
	perAcct int
	perIP   int
	fails   map[string][]time.Time
	now     func() time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{window: 15 * time.Minute, perAcct: 5, perIP: 20, fails: map[string][]time.Time{}, now: time.Now}
}

func acctKey(login string) string { return "a:" + strings.ToLower(strings.TrimSpace(login)) }
func ipKey(ip string) string      { return "i:" + ip }

// recent drops expired entries for key and returns how many remain. Caller
// holds mu.
func (l *loginLimiter) recent(key string) int {
	cut := l.now().Add(-l.window)
	ts := l.fails[key]
	i := 0
	for i < len(ts) && !ts[i].After(cut) {
		i++
	}
	ts = ts[i:]
	if len(ts) == 0 {
		delete(l.fails, key)
	} else {
		l.fails[key] = ts
	}
	return len(ts)
}

// allowed reports whether another attempt for this login from this IP may
// be checked at all.
func (l *loginLimiter) allowed(login, ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.recent(acctKey(login)) < l.perAcct && l.recent(ipKey(ip)) < l.perIP
}

func (l *loginLimiter) fail(login, ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	for _, k := range []string{acctKey(login), ipKey(ip)} {
		l.recent(k)
		l.fails[k] = append(l.fails[k], now)
	}
}

// succeed clears the account's failures (not the IP's: one right password
// must not reset a spray across many accounts).
func (l *loginLimiter) succeed(login string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, acctKey(login))
}
