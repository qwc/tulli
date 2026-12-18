package ownpkg

import (
	"reflect"
	"testing"
)

func one(t *testing.T, manifest, content, tag string) Identity {
	t.Helper()
	ids := Identities(map[string][]byte{manifest: []byte(content)}, tag)
	if len(ids) != 1 {
		t.Fatalf("%s: %d identities, want 1", manifest, len(ids))
	}
	return ids[0]
}

func TestIdentities(t *testing.T) {
	for _, c := range []struct {
		name, manifest, content, tag string
		purl, from                   string
		note                         bool
	}{
		{"go tag", "go.mod", "module github.com/gin-gonic/gin\n\ngo 1.20\n", "v1.9.0",
			"pkg:golang/github.com/gin-gonic/gin@v1.9.0", FromTag, false},
		{"go branch has no version", "go.mod", "module example.org/x\n", "", "", "", true},
		{"go v2 module", "go.mod", "module example.org/x/v2 // comment\n", "v2.3.4", "pkg:golang/example.org/x/v2@v2.3.4", FromTag, false},
		{"go v2 without suffix", "go.mod", "module example.org/x\n", "v2.3.4", "pkg:golang/example.org/x@v2.3.4+incompatible", FromTag, false},
		{"go needs a patch", "go.mod", "module example.org/x\n", "v1.2", "", "", true},
		{"npm", "package.json", `{"name":"lodash","version":"4.17.15"}`, "", "pkg:npm/lodash@4.17.15", FromManifest, false},
		{"npm scoped", "package.json", `{"name":"@babel/traverse","version":"7.22.0"}`, "v7.22.0", "pkg:npm/%40babel/traverse@7.22.0", FromManifest, false},
		{"npm private skipped", "package.json", `{"name":"app","version":"1.0.0","private":true}`, "", "", "", true},
		{"npm placeholder version uses the tag", "package.json", `{"name":"x","version":"0.0.0-development"}`, "v3.1.0", "pkg:npm/x@3.1.0", FromTag, false},
		{"pyproject", "pyproject.toml", "[project]\nname = \"Django_Thing\"\nversion = \"3.2.0\"\n", "", "pkg:pypi/django-thing@3.2.0", FromManifest, false},
		{"pyproject dynamic", "pyproject.toml", "[project]\nname = 'x'\ndynamic = [\"version\"]\nversion = \"1.0\"\n", "release-1.4.2", "pkg:pypi/x@1.4.2", FromTag, false},
		{"poetry", "pyproject.toml", "[tool.poetry]\nname = \"requests\"\nversion = \"2.19.0\" # pinned\n", "", "pkg:pypi/requests@2.19.0", FromManifest, false},
		{"cargo", "Cargo.toml", "[package]\nname = \"tokio\"\nversion = \"1.8.0\"\n[dependencies]\nname = \"no\"\n", "", "pkg:cargo/tokio@1.8.0", FromManifest, false},
		{"cargo workspace version", "Cargo.toml", "[package]\nname = \"x\"\nversion.workspace = true\n", "x-v0.4.1", "pkg:cargo/x@0.4.1", FromTag, false},
		{"cargo workspace root", "Cargo.toml", "[workspace]\nmembers = [\"a\"]\n", "", "", "", true},
		{"maven", "pom.xml", `<project><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></project>`, "",
			"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", FromManifest, false},
		{"maven parent group, property version", "pom.xml", `<project><parent><groupId>g</groupId><version>1</version></parent><artifactId>a</artifactId><version>${revision}</version></project>`, "a-2.0.1",
			"pkg:maven/g/a@2.0.1", FromTag, false},
		{"composer", "composer.json", `{"name":"Laravel/Framework"}`, "v8.0.0", "pkg:composer/laravel/framework@8.0.0", FromTag, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := one(t, c.manifest, c.content, c.tag)
			if id.PURL != c.purl || id.VersionFrom != c.from || (id.Note != "") != c.note {
				t.Errorf("got %+v, want purl %q from %q note %v", id, c.purl, c.from, c.note)
			}
		})
	}
}

// A file that is not what it claims to be yields no identity, never a panic.
func TestIdentities_Garbage(t *testing.T) {
	ids := Identities(map[string][]byte{
		"package.json": []byte("{not json"), "pom.xml": []byte("<<<"), "go.mod": []byte("nothing"),
		"Cargo.toml": []byte("[package\nname="), "composer.json": []byte(`{"name":"noslash"}`),
	}, "v1.0.0")
	for _, id := range ids {
		if id.PURL != "" {
			t.Errorf("%s gave %q", id.Manifest, id.PURL)
		}
	}
}

func TestParseTagVersion(t *testing.T) {
	for tag, want := range map[string]string{
		"v1.2.3": "1.2.3", "1.2.3": "1.2.3", "release-1.2.3": "1.2.3", "foo-v1.2": "1.2",
		"v2.0.0-rc.1": "2.0.0-rc.1", "curl-8_5_0": "", "nightly": "", "gin1.2.3": "", "v1": "",
	} {
		v, ok := ParseTagVersion(tag)
		if got := map[bool]string{true: v.String(), false: ""}[ok]; got != want {
			t.Errorf("ParseTagVersion(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestLatestReleases(t *testing.T) {
	tags := []Tag{
		{Name: "v1.9.0", Created: 10}, {Name: "v1.10.0", Created: 20}, {Name: "v2.0.0-rc.1", Created: 30},
		{Name: "v1.9.1", Created: 15}, {Name: "api/v9.9.9", Created: 40}, {Name: "nightly", Created: 50},
		{Name: "v0.1.0", Created: 1},
	}
	names := func(ts []Tag) []string {
		var out []string
		for _, t := range ts {
			out = append(out, t.Name)
		}
		return out
	}
	if got, want := names(LatestReleases(tags, 3)), []string{"v1.10.0", "v1.9.1", "v1.9.0"}; !reflect.DeepEqual(got, want) {
		t.Errorf("LatestReleases = %v, want %v", got, want)
	}
	if got := LatestReleases(tags, 0); len(got) != 0 {
		t.Errorf("n=0 gave %v", got)
	}
	// No release-like names: newest by date.
	if got, want := names(LatestReleases([]Tag{{Name: "a", Created: 1}, {Name: "b", Created: 3}, {Name: "c", Created: 2}}, 2)), []string{"b", "c"}; !reflect.DeepEqual(got, want) {
		t.Errorf("by date = %v, want %v", got, want)
	}
}

// The registry name goes into the SBOM: trivy matches on it.
func TestIdentities_Names(t *testing.T) {
	for manifest, c := range map[string]struct{ content, tag, name string }{
		"go.mod":         {"module github.com/gin-gonic/gin\n", "v1.9.0", "github.com/gin-gonic/gin"},
		"package.json":   {`{"name":"@babel/traverse","version":"7.22.0"}`, "", "@babel/traverse"},
		"pom.xml":        {`<project><groupId>g.h</groupId><artifactId>a</artifactId><version>1</version></project>`, "", "g.h:a"},
		"pyproject.toml": {"[project]\nname = \"Django\"\nversion = \"3.2\"\n", "", "django"},
	} {
		if id := one(t, manifest, c.content, c.tag); id.Name != c.name || id.Version == "" {
			t.Errorf("%s: name %q version %q, want name %q", manifest, id.Name, id.Version, c.name)
		}
	}
}
