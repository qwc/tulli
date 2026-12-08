package web

import (
	"testing"
	"time"
)

func TestLoginLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLoginLimiter()
	l.now = func() time.Time { return now }

	for i := 0; i < 5; i++ {
		if !l.allowed("Alice@x", "1.1.1.1") {
			t.Fatalf("attempt %d refused", i+1)
		}
		l.fail("alice@x", "1.1.1.1")
	}
	if l.allowed("ALICE@x", "2.2.2.2") {
		t.Error("6th attempt for the account allowed (from another IP, other case)")
	}
	if !l.allowed("bob@x", "1.1.1.1") {
		t.Error("other account from the same IP refused after 5 failures")
	}

	now = now.Add(15*time.Minute + time.Second)
	if !l.allowed("alice@x", "1.1.1.1") {
		t.Error("account still refused after the window passed")
	}

	// Per-IP: a spray over many accounts.
	for i := 0; i < 20; i++ {
		l.fail(string(rune('a'+i))+"@x", "9.9.9.9")
	}
	if l.allowed("fresh@x", "9.9.9.9") {
		t.Error("IP that failed 20 times in the window allowed")
	}

	// Success resets the account, not the IP.
	l.fail("carol@x", "3.3.3.3")
	l.succeed("carol@x")
	if n := l.recent(acctKey("carol@x")); n != 0 {
		t.Errorf("account failures after success = %d", n)
	}
	if n := l.recent(ipKey("3.3.3.3")); n != 1 {
		t.Errorf("IP failures after success = %d, want 1", n)
	}
}
