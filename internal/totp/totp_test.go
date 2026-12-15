package totp

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// RFC 6238 Appendix B, SHA-1 (the 8-digit codes, last 6 digits).
func TestCode_RFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		code string
	}{
		{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"},
		{1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"},
	} {
		if got := Code(secret, StepAt(time.Unix(v.unix, 0))); got != v.code[2:] {
			t.Errorf("T=%d: %s, want %s", v.unix, got, v.code[2:])
		}
	}
}

func TestMatch_SkewAndReplay(t *testing.T) {
	secret := NewSecret()
	now := time.Unix(1_800_000_000, 0)
	cur := StepAt(now)
	for d := int64(-1); d <= 1; d++ {
		if step, ok := Match(secret, Code(secret, cur+d), now, 0); !ok || step != cur+d {
			t.Errorf("step %+d refused", d)
		}
	}
	for _, d := range []int64{-2, 2, 10} {
		if _, ok := Match(secret, Code(secret, cur+d), now, 0); ok {
			t.Errorf("step %+d accepted", d)
		}
	}
	// Replay: the used step and earlier ones are refused.
	if _, ok := Match(secret, Code(secret, cur), now, cur); ok {
		t.Error("the last used step accepted again")
	}
	if _, ok := Match(secret, Code(secret, cur-1), now, cur); ok {
		t.Error("a step before the last used one accepted")
	}
	if _, ok := Match(secret, Code(secret, cur+1), now, cur); !ok {
		t.Error("the next step refused after a use")
	}
	// Spaces are fine; anything else is not a code.
	c := Code(secret, cur)
	if _, ok := Match(secret, c[:3]+" "+c[3:], now, 0); !ok {
		t.Error("code with a space refused")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", c + "0"} {
		if _, ok := Match(secret, bad, now, 0); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, ok := Match(NewSecret(), c, now, 0); ok {
		t.Error("another secret's code accepted")
	}
}

func TestURI(t *testing.T) {
	u := URI("pat@example.org", []byte("12345678901234567890"))
	for _, want := range []string{"otpauth://totp/tulli:pat@example.org?", "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "issuer=tulli", "digits=6", "period=30", "algorithm=SHA1"} {
		if !strings.Contains(u, want) {
			t.Errorf("URI %q lacks %q", u, want)
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, hashes := NewRecoveryCodes(RecoveryCodes)
	if len(codes) != RecoveryCodes || len(hashes) != RecoveryCodes {
		t.Fatalf("got %d codes, %d hashes", len(codes), len(hashes))
	}
	seen := map[string]bool{}
	for i, c := range codes {
		if len(c) != 19 || seen[c] {
			t.Errorf("code %q: bad shape or repeated", c)
		}
		seen[c] = true
		if !bytes.Equal(HashRecoveryCode(c), hashes[i]) {
			t.Error("hash of the code differs from the stored hash")
		}
		typed := strings.ToUpper(strings.ReplaceAll(c, "-", " "))
		if !bytes.Equal(HashRecoveryCode(typed), hashes[i]) {
			t.Error("case and separators should not matter")
		}
	}
	if IsCodeShape(codes[0]) || !IsCodeShape("123 456") {
		t.Error("IsCodeShape confuses codes")
	}
}

func testBox(t *testing.T) *Box {
	t.Helper()
	key, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "totp.key"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBox(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBox_BoundToUserAndKey(t *testing.T) {
	b := testBox(t)
	secret := NewSecret()
	sealed := b.Seal(7, secret)
	if bytes.Contains(sealed, secret) {
		t.Fatal("secret visible in the ciphertext")
	}
	got, err := b.Open(7, sealed)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Open = %v, %v", got, err)
	}
	if _, err := b.Open(8, sealed); err == nil {
		t.Error("another user's ciphertext opened")
	}
	if _, err := testBox(t).Open(7, sealed); err == nil {
		t.Error("opened under another key")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b.Open(7, sealed); err == nil {
		t.Error("tampered ciphertext opened")
	}
	if _, err := b.Open(7, []byte("short")); err == nil {
		t.Error("short ciphertext opened")
	}
}

func TestBox_SetupToken(t *testing.T) {
	b := testBox(t)
	secret := NewSecret()
	now := time.Now()
	tok := b.SetupToken(7, secret, now)
	if got, err := b.OpenSetupToken(7, tok, now.Add(SetupTTL-time.Second)); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("OpenSetupToken = %v, %v", got, err)
	}
	if _, err := b.OpenSetupToken(7, tok, now.Add(SetupTTL)); err == nil {
		t.Error("expired setup token accepted")
	}
	if _, err := b.OpenSetupToken(8, tok, now); err == nil {
		t.Error("another user's setup token accepted")
	}
	// A stored secret is not a setup token and vice versa.
	if _, err := b.Open(7, []byte(tok)); err == nil {
		t.Error("setup token opened as a stored secret")
	}
	if _, err := b.OpenSetupToken(7, "!!", now); err == nil {
		t.Error("garbage accepted")
	}
}

func TestLoadOrCreateKey_KeepsAndRefusesShort(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d", "totp.key")
	k1, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	k2, _ := LoadOrCreateKey(p)
	if !bytes.Equal(k1, k2) {
		t.Error("key changed on reload")
	}
	_ = os.WriteFile(p, []byte("short"), 0o600)
	if _, err := LoadOrCreateKey(p); err == nil {
		t.Error("a short key file was accepted")
	}
}
