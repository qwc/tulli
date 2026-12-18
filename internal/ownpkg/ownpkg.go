// Package ownpkg finds the mirrored project's own package identity (spec
// §8.10): which package registries know it as, and at which version a ref
// is. A vulnerability database matched against that identity gives the CVEs
// of the project itself, as opposed to those of its dependencies.
//
// Everything here is pure: the caller reads the files from git.
package ownpkg

import (
	"encoding/json"
	"encoding/xml"
	"net/url"
	"regexp"
	"strings"
)

// Manifests are the root files read, in display order.
var Manifests = []string{"go.mod", "package.json", "pyproject.toml", "Cargo.toml", "pom.xml", "composer.json"}

// Version sources.
const (
	FromManifest = "manifest"
	FromTag      = "tag"
)

// Identity is one manifest's answer for one ref. PURL is set (with its
// version) when the ref can be checked; otherwise Note says why not.
type Identity struct {
	Manifest    string
	PURL        string // pkg:npm/foo@1.2.3; "" = not checked
	Name        string // the registry's name: github.com/a/b, @scope/x, group:artifact
	Version     string
	VersionFrom string // manifest, tag; "" when not checked
	Note        string // why not checked
}

// pkg is what a manifest names, before a version is chosen.
type pkg struct {
	name     string // the registry's name (trivy matches on it)
	purlBase string // pkg:npm/foo, no version
	version  string // literal manifest version, "" = none
	goStyle  bool   // the version keeps its leading v (Go)
	skip     string // the manifest names no publishable package: why
}

// Identities reads the manifests at one ref. files maps a manifest name to
// its content (absent = no such file). tag is the ref's tag name for a tag
// ("" for a branch): it gives the version when the manifest has none.
func Identities(files map[string][]byte, tag string) []Identity {
	var out []Identity
	for _, m := range Manifests {
		data, ok := files[m]
		if !ok {
			continue
		}
		p := parse(m, data)
		id := Identity{Manifest: m}
		switch {
		case p.skip != "":
			id.Note = p.skip
		case p.purlBase == "":
			id.Note = "names no package"
		default:
			v, from := p.version, FromManifest
			if v == "" && tag != "" {
				v, from = tagVersion(tag, p.goStyle, p.purlBase), FromTag
			}
			if v == "" {
				id.Note = noVersionNote(m, tag)
				break
			}
			id.PURL, id.VersionFrom = p.purlBase+"@"+url.PathEscape(v), from
			id.Name, id.Version = p.name, v
		}
		out = append(out, id)
	}
	return out
}

func noVersionNote(manifest, tag string) string {
	if tag != "" {
		return "no version: the manifest has none and the tag name holds no version"
	}
	if manifest == "go.mod" || manifest == "composer.json" {
		return "no version: " + manifest + " carries none, so the newest tag stands for this branch"
	}
	return "no version: the manifest has no literal version"
}

func parse(manifest string, data []byte) pkg {
	switch manifest {
	case "go.mod":
		return parseGoMod(data)
	case "package.json":
		return parseNPM(data)
	case "pyproject.toml":
		return parsePyproject(data)
	case "Cargo.toml":
		return parseCargo(data)
	case "pom.xml":
		return parsePOM(data)
	case "composer.json":
		return parseComposer(data)
	}
	return pkg{}
}

var goModule = regexp.MustCompile(`(?m)^\s*module\s+("?)([^\s"]+)("?)\s*(?://.*)?$`)

func parseGoMod(data []byte) pkg {
	m := goModule.FindSubmatch(data)
	if m == nil {
		return pkg{}
	}
	// go.mod carries no version: it comes from the tag.
	return pkg{name: string(m[2]), purlBase: "pkg:golang/" + string(m[2]), goStyle: true}
}

func parseNPM(data []byte) pkg {
	var j struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Private bool   `json:"private"`
	}
	if json.Unmarshal(data, &j) != nil || strings.TrimSpace(j.Name) == "" {
		return pkg{}
	}
	if j.Private {
		// Never published: a match by name would hit an unrelated package.
		return pkg{skip: "private package (never published)"}
	}
	name := strings.TrimSpace(j.Name)
	base := "pkg:npm/" + name
	if scope, rest, ok := strings.Cut(name, "/"); ok && strings.HasPrefix(scope, "@") {
		base = "pkg:npm/%40" + scope[1:] + "/" + rest
	}
	return pkg{name: name, purlBase: base, version: literal(j.Version)}
}

func parseComposer(data []byte) pkg {
	var j struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &j) != nil || !strings.Contains(j.Name, "/") {
		return pkg{}
	}
	name := strings.ToLower(strings.TrimSpace(j.Name))
	return pkg{name: name, purlBase: "pkg:composer/" + name, version: literal(j.Version)}
}

func parsePyproject(data []byte) pkg {
	t := readTOML(data)
	for _, table := range []string{"project", "tool.poetry"} {
		name := t.str(table, "name")
		if name == "" {
			continue
		}
		version := literal(t.str(table, "version"))
		if strings.Contains(t.raw(table, "dynamic"), `"version"`) || strings.Contains(t.raw(table, "dynamic"), `'version'`) {
			version = ""
		}
		return pkg{name: pypiName(name), purlBase: "pkg:pypi/" + pypiName(name), version: version}
	}
	return pkg{}
}

var pypiSep = regexp.MustCompile(`[-_.]+`)

// pypiName normalizes a PyPI name (PEP 503).
func pypiName(name string) string { return pypiSep.ReplaceAllString(strings.ToLower(name), "-") }

func parseCargo(data []byte) pkg {
	t := readTOML(data)
	name := t.str("package", "name")
	if name == "" {
		if t.has("workspace") {
			return pkg{skip: "workspace root (members are not checked yet)"}
		}
		return pkg{}
	}
	// version.workspace = true (or an inline table) is not a literal.
	return pkg{name: name, purlBase: "pkg:cargo/" + name, version: literal(t.str("package", "version"))}
}

func parsePOM(data []byte) pkg {
	var p struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
		Parent     struct {
			GroupID string `xml:"groupId"`
			Version string `xml:"version"`
		} `xml:"parent"`
	}
	if xml.Unmarshal(data, &p) != nil {
		return pkg{}
	}
	group := strings.TrimSpace(p.GroupID)
	if group == "" {
		group = strings.TrimSpace(p.Parent.GroupID)
	}
	artifact := strings.TrimSpace(p.ArtifactID)
	if group == "" || artifact == "" || strings.Contains(group+artifact, "${") {
		return pkg{}
	}
	version := strings.TrimSpace(p.Version)
	if version == "" {
		version = strings.TrimSpace(p.Parent.Version)
	}
	return pkg{name: group + ":" + artifact, purlBase: "pkg:maven/" + group + "/" + artifact, version: literal(version)}
}

// literal is a manifest version that names a real release, or "".
func literal(v string) string {
	v = strings.TrimSpace(v)
	switch {
	case v == "", strings.Contains(v, "${"), strings.Contains(v, "{{"), strings.Contains(v, "$("):
		return ""
	case strings.HasPrefix(v, "0.0.0"): // 0.0.0-development, -semantic-release, poetry-dynamic-versioning
		return ""
	}
	return v
}

// --- versions from tag names ---

// trailingSemver is a version at the end of a tag name: v1.2.3,
// release-1.2.3, foo-v1.2 and 1.2.3-rc.1 all match.
var trailingSemver = regexp.MustCompile(`(?:^|[^0-9A-Za-z.])v?(\d+)\.(\d+)(?:\.(\d+))?(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

// Semver is the parsed trailing version of a tag name.
type Semver struct {
	Major, Minor, Patch int
	HasPatch            bool
	Pre                 string // "-rc.1", "" for a release
	Build               string
}

// ParseTagVersion reads the trailing version of a tag's short name.
func ParseTagVersion(tag string) (Semver, bool) {
	m := trailingSemver.FindStringSubmatch(tag)
	if m == nil {
		return Semver{}, false
	}
	var s Semver
	s.Major, s.Minor = atoi(m[1]), atoi(m[2])
	if m[3] != "" {
		s.Patch, s.HasPatch = atoi(m[3]), true
	}
	s.Pre, s.Build = m[4], m[5]
	return s, true
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
		if n > 1<<30 {
			return 1 << 30
		}
	}
	return n
}

// String is the version without a leading v.
func (s Semver) String() string {
	v := itoa(s.Major) + "." + itoa(s.Minor)
	if s.HasPatch {
		v += "." + itoa(s.Patch)
	}
	return v + s.Pre + s.Build
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// tagVersion is the version a tag stands for, in the package's style. Go
// needs a full vX.Y.Z, and from v2 on the module path must end in /vN, or
// the version is +incompatible.
func tagVersion(tag string, goStyle bool, purlBase string) string {
	s, ok := ParseTagVersion(tag)
	if !ok {
		return ""
	}
	if !goStyle {
		return s.String()
	}
	if !s.HasPatch {
		return ""
	}
	v := "v" + s.String()
	if s.Major >= 2 && !strings.HasSuffix(purlBase, "/v"+itoa(s.Major)) && s.Build == "" {
		v += "+incompatible"
	}
	return v
}

// --- a minimal TOML reader: literal string keys of named tables ---

type tomlDoc map[string]map[string]string // table -> key -> raw value

func readTOML(data []byte) tomlDoc {
	doc := tomlDoc{"": {}}
	table := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") && !strings.HasPrefix(line, "[[") {
			table = strings.TrimSpace(strings.Trim(line, "[]"))
			if doc[table] == nil {
				doc[table] = map[string]string{}
			}
			continue
		}
		if strings.HasPrefix(line, "[[") {
			table = "\x00array" // array tables hold nothing we read
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || doc[table] == nil {
			continue
		}
		doc[table][strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return doc
}

func (d tomlDoc) has(table string) bool { return d[table] != nil }

func (d tomlDoc) raw(table, key string) string { return d[table][key] }

// str is a key's value when it is a one-line basic or literal string.
func (d tomlDoc) str(table, key string) string {
	v := d[table][key]
	if i := strings.Index(v, " #"); i > 0 {
		v = strings.TrimSpace(v[:i])
	}
	if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		v = v[1 : len(v)-1]
		if !strings.ContainsAny(v, `"'\`) {
			return v
		}
	}
	return ""
}
