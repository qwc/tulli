package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLeakID(t *testing.T) {
	k1, k2 := []byte(strings.Repeat("a", 32)), []byte(strings.Repeat("b", 32))
	id := LeakID(k1, tok)
	if len(id) != 32 || id != LeakID(k1, tok) {
		t.Fatalf("LeakID not stable 32 hex: %q", id)
	}
	if id == LeakID(k2, tok) || id == LeakID(k1, tok+"x") {
		t.Error("leak ID must depend on key and secret")
	}
	if strings.Contains(id, tok[4:12]) {
		t.Error("leak ID contains the secret")
	}
	if LeakID(nil, tok) != "" || LeakID(k1, "") != "" {
		t.Error("no key or no secret: want no leak ID")
	}
}

func TestLoadOrCreateLeakKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "leak.key")
	k, err := LoadOrCreateLeakKey(path)
	if err != nil || len(k) != 32 {
		t.Fatalf("create = %d bytes, %v", len(k), err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", st.Mode().Perm())
	}
	again, err := LoadOrCreateLeakKey(path)
	if err != nil || string(again) != string(k) {
		t.Fatal("a second start must reuse the key (leak IDs survive restarts)")
	}
	short := filepath.Join(t.TempDir(), "short.key")
	os.WriteFile(short, []byte("tiny"), 0o600)
	if _, err := LoadOrCreateLeakKey(short); err == nil {
		t.Error("a too-short key file must be an error, not replaced")
	}
	if b, _ := os.ReadFile(short); string(b) != "tiny" {
		t.Error("the short key file was overwritten")
	}
}

func TestGitleaksScan_LeakID(t *testing.T) {
	report := `[{"StartLine":1,"File":"a","Commit":"c1","RuleID":"r","Fingerprint":"c1:a:r:1","Secret":"` + tok + `"},
	            {"StartLine":5,"File":"b","Commit":"c2","RuleID":"r","Fingerprint":"c2:b:r:5","Secret":"` + tok + `"},
	            {"StartLine":1,"File":"a","Commit":"c1","RuleID":"r","Fingerprint":"c1:a:r:1b","Secret":"other-secret-value"}]`
	key := []byte(strings.Repeat("k", 32))
	g := (&Gitleaks{runFn: func(context.Context, ScanScope) ([]byte, error) { return []byte(report), nil }}).WithLeakKey(key)
	res, err := g.Scan(context.Background(), ScanScope{})
	if err != nil || len(res.Findings) != 3 {
		t.Fatalf("scan = %+v %v", res, err)
	}
	f := res.Findings
	if f[0].LeakID == "" || f[0].LeakID != f[1].LeakID || f[0].LeakID == f[2].LeakID {
		t.Errorf("leak IDs = %q %q %q: want copies equal, other different", f[0].LeakID, f[1].LeakID, f[2].LeakID)
	}
}
