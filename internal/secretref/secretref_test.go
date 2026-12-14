package secretref

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParse(t *testing.T) {
	const prefix = "TULLI_X_SECRET_"
	ok := []string{"env:TULLI_X_SECRET_A", "env:TULLI_X_SECRET_A_2", "file:a", "file:a.b-c_d"}
	bad := []string{"", "A", "env:", "env:TULLI_X_SECRET_", "env:TULLI_SESSION_SECRET", "env:tulli_x_secret_a",
		"file:", "file:../x", "file:a/b", "file:.hidden", "vault:x"}
	for _, r := range ok {
		if _, _, err := Parse(r, prefix); err != nil {
			t.Errorf("Parse(%q) = %v", r, err)
		}
	}
	for _, r := range bad {
		if _, _, err := Parse(r, prefix); err == nil {
			t.Errorf("Parse(%q) accepted", r)
		}
	}
}

// A resolver without a prefix must not fall open to every variable.
func TestEmptyPrefixRefusesEnv(t *testing.T) {
	r := Resolver{Getenv: func(string) string { return "session-secret" }}
	if v, err := r.Resolve("env:TULLI_SESSION_SECRET"); err == nil {
		t.Fatalf("resolved %q with no prefix", v)
	}
}

func TestResolve(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "f"), []byte("  from-file\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "empty"), []byte(" \n"), 0o600)
	r := Resolver{EnvPrefix: "P_", Dir: dir, Getenv: func(k string) string { return map[string]string{"P_A": "from-env"}[k] }}
	for ref, want := range map[string]string{"env:P_A": "from-env", "file:f": "from-file", "": ""} {
		got, err := r.Resolve(ref)
		if err != nil || string(got) != want {
			t.Errorf("Resolve(%q) = %q, %v", ref, got, err)
		}
	}
	for _, ref := range []string{"env:P_MISSING", "file:missing", "file:empty"} {
		if _, err := r.Resolve(ref); err == nil {
			t.Errorf("Resolve(%q) succeeded", ref)
		}
	}
}
