package ldapauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/jimlambrt/gldap"
)

// fakeDir is a small Active-Directory-like server for tests, built on gldap.
// Unlike a canned responder it evaluates real filters (compiled by go-ldap):
// and/or/not, equality, presence, the AD bitwise-AND rule on
// userAccountControl and the in-chain rule on memberOf (nested groups). Like
// many real servers it accepts an unauthenticated bind (DN + empty password),
// so a test can prove tulli never relies on one.
type fakeDir struct {
	t      *testing.T
	srv    *gldap.Server
	addr   string
	caFile string

	mu       sync.Mutex
	users    map[string]*fakeUser // DN (lowercase) -> user
	parents  map[string][]string  // group DN (lowercase) -> groups it is a member of
	svcDN    string
	svcPW    string
	bound    map[int]string // connection id -> bound DN ("" = anonymous)
	binds    []string       // log: "dn|ok" / "dn|fail" / "dn|unauth"
	searches int
}

type fakeUser struct {
	dn       string
	password string
	attrs    map[string][]string // lowercase attribute names
}

const (
	fakeBase  = "DC=corp,DC=example"
	fakeUsers = "OU=People," + fakeBase
	svcDN     = "CN=svc-tulli,OU=Service," + fakeBase
	svcPW     = "service secret"
)

func guid(b byte) string {
	return string([]byte{b, 0x00, 0xff, 0x10, 'g', 'u', 'i', 'd', 0, 1, 2, 3, 4, 5, 6, b})
}

// startFakeDir runs an LDAPS server with a fresh CA on 127.0.0.1.
func startFakeDir(t *testing.T) *fakeDir {
	t.Helper()
	d := &fakeDir{t: t, users: map[string]*fakeUser{}, parents: map[string][]string{}, svcDN: svcDN, svcPW: svcPW, bound: map[int]string{}}
	srvTLS, caPEM := testTLS(t)
	d.caFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(d.caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	s, err := gldap.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	mux, _ := gldap.NewMux()
	_ = mux.Bind(d.handleBind)
	_ = mux.Search(d.handleSearch)
	_ = s.Router(mux)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.addr = ln.Addr().String()
	ln.Close()
	go func() { _ = s.Run(d.addr, gldap.WithTLSConfig(srvTLS)) }()
	for i := 0; i < 200 && !s.Ready(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	d.srv = s
	t.Cleanup(func() { _ = s.Stop() })
	return d
}

func (d *fakeDir) url() string { return "ldaps://" + d.addr }

// addUser adds a person: sam = sAMAccountName, groups = direct memberOf.
func (d *fakeDir) addUser(cn, sam, mail, password string, id byte, groups ...string) string {
	dn := "CN=" + cn + "," + fakeUsers
	attrs := map[string][]string{
		"objectclass":        {"top", "person", "organizationalPerson", "user"},
		"objectcategory":     {"CN=Person,CN=Schema,CN=Configuration," + fakeBase},
		"cn":                 {cn},
		"displayname":        {cn},
		"samaccountname":     {sam},
		"userprincipalname":  {sam + "@corp.example"},
		"useraccountcontrol": {"512"},
		"objectguid":         {guid(id)},
		"memberof":           groups,
	}
	if mail != "" {
		attrs["mail"] = []string{mail}
	}
	d.mu.Lock()
	d.users[strings.ToLower(dn)] = &fakeUser{dn: dn, password: password, attrs: attrs}
	d.mu.Unlock()
	return dn
}

func (d *fakeDir) setAttr(dn, attr string, vals ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.users[strings.ToLower(dn)].attrs[strings.ToLower(attr)] = vals
}

func (d *fakeDir) removeUser(dn string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.users, strings.ToLower(dn))
}

// nest makes group a member of parent.
func (d *fakeDir) nest(group, parent string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.parents[strings.ToLower(group)] = append(d.parents[strings.ToLower(group)], parent)
}

func (d *fakeDir) bindLog() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.binds...)
}

func (d *fakeDir) handleBind(w *gldap.ResponseWriter, r *gldap.Request) {
	resp := r.NewBindResponse(gldap.WithResponseCode(gldap.ResultInvalidCredentials))
	defer func() { _ = w.Write(resp) }()
	m, err := r.GetSimpleBindMessage()
	if err != nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	name, pw := m.UserName, string(m.Password)
	switch {
	case pw == "": // unauthenticated (or anonymous) bind: succeeds, binds nobody
		d.binds = append(d.binds, name+"|unauth")
		d.bound[r.ConnectionID()] = ""
		resp.SetResultCode(gldap.ResultSuccess)
	case strings.EqualFold(name, d.svcDN) && pw == d.svcPW:
		d.binds = append(d.binds, name+"|ok")
		d.bound[r.ConnectionID()] = d.svcDN
		resp.SetResultCode(gldap.ResultSuccess)
	default:
		u, ok := d.users[strings.ToLower(name)]
		disabled := ok && u.attrs["useraccountcontrol"][0] != "512"
		if ok && u.password == pw && !disabled {
			d.binds = append(d.binds, name+"|ok")
			d.bound[r.ConnectionID()] = u.dn
			resp.SetResultCode(gldap.ResultSuccess)
			return
		}
		d.binds = append(d.binds, name+"|fail")
	}
}

func (d *fakeDir) handleSearch(w *gldap.ResponseWriter, r *gldap.Request) {
	done := r.NewSearchDoneResponse(gldap.WithResponseCode(gldap.ResultSuccess))
	defer func() { _ = w.Write(done) }()
	m, err := r.GetSearchMessage()
	if err != nil {
		done.SetResultCode(gldap.ResultProtocolError)
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.searches++
	if d.bound[r.ConnectionID()] != d.svcDN { // only the service account may search
		done.SetResultCode(gldap.ResultInsufficientAccessRights)
		return
	}
	f, err := ldap.CompileFilter(m.Filter)
	if err != nil {
		done.SetResultCode(gldap.ResultProtocolError)
		return
	}
	base := strings.ToLower(m.BaseDN)
	n := 0
	for key, u := range d.users {
		inScope := key == base || (m.Scope != gldap.BaseObject && strings.HasSuffix(key, ","+base))
		if !inScope || !d.match(f, u) {
			continue
		}
		if m.SizeLimit > 0 && int64(n) >= m.SizeLimit { // a further match: over the limit
			done.SetResultCode(gldap.ResultSizeLimitExceeded)
			return
		}
		e := r.NewSearchResponseEntry(u.dn)
		for _, a := range m.Attributes {
			if v, ok := u.attrs[strings.ToLower(a)]; ok {
				e.AddAttribute(a, v)
			}
		}
		_ = w.Write(e)
		n++
	}
}

// transitive returns the user's groups including nested parents.
func (d *fakeDir) transitive(u *fakeUser) map[string]bool {
	out := map[string]bool{}
	var walk func(g string)
	walk = func(g string) {
		g = strings.ToLower(g)
		if out[g] {
			return
		}
		out[g] = true
		for _, p := range d.parents[g] {
			walk(p)
		}
	}
	for _, g := range u.attrs["memberof"] {
		walk(g)
	}
	return out
}

func (d *fakeDir) match(p *ber.Packet, u *fakeUser) bool {
	str := func(c *ber.Packet) string { return ber.DecodeString(c.Data.Bytes()) }
	switch p.Tag {
	case ldap.FilterAnd:
		for _, c := range p.Children {
			if !d.match(c, u) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, c := range p.Children {
			if d.match(c, u) {
				return true
			}
		}
		return false
	case ldap.FilterNot:
		return !d.match(p.Children[0], u)
	case ldap.FilterPresent:
		return len(u.attrs[strings.ToLower(string(p.Data.Bytes()))]) > 0
	case ldap.FilterEqualityMatch:
		attr, want := strings.ToLower(str(p.Children[0])), str(p.Children[1])
		for _, v := range u.attrs[attr] {
			if strings.EqualFold(v, want) {
				return true
			}
			// AD resolves objectCategory=person to the category's DN.
			if attr == "objectcategory" && strings.EqualFold(v, "CN="+want+",CN=Schema,CN=Configuration,"+fakeBase) {
				return true
			}
		}
		return false
	case ldap.FilterExtensibleMatch:
		var rule, attr, value string
		for _, c := range p.Children {
			switch c.Tag {
			case ldap.MatchingRuleAssertionMatchingRule:
				rule = str(c)
			case ldap.MatchingRuleAssertionType:
				attr = strings.ToLower(str(c))
			case ldap.MatchingRuleAssertionMatchValue:
				value = str(c)
			}
		}
		switch {
		case rule == "1.2.840.113556.1.4.803": // bitwise AND
			have, _ := strconv.Atoi(first(u.attrs[attr]))
			want, _ := strconv.Atoi(value)
			return have&want == want
		case rule == "1.2.840.113556.1.4.1941" && attr == "memberof": // in chain
			return d.transitive(u)[strings.ToLower(value)]
		}
		d.t.Errorf("fake directory: unsupported extensible match %s:%s", attr, rule)
		return false
	}
	d.t.Errorf("fake directory: unsupported filter tag %d", p.Tag)
	return false
}

func first(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// testTLS makes a CA and a server certificate for 127.0.0.1.
func testTLS(t *testing.T) (*tls.Config, []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tulli test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "dc1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

var _ = fmt.Sprintf
