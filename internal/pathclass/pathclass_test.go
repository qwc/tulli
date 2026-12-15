package pathclass

import "testing"

func TestOf(t *testing.T) {
	for p, want := range map[string]string{
		"src/config.go":              Code,
		"contest/app.go":             Code,
		"vendor/x/docs/key.md":       Vendor, // vendor wins
		"internal/auth/auth_test.go": Test,
		"pkg/testdata/key.pem":       Test,
		"examples/client/main.go":    Example,
		".env.example":               Example,
		"docs/setup.md":              Docs,
		"README":                     Docs,
		"/Docs/Install.txt":          Docs,
	} {
		if got := Of(p); got != want {
			t.Errorf("Of(%q) = %q, want %q", p, got, want)
		}
	}
}
