package mail

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP is a minimal SMTP server: EHLO, optional STARTTLS, AUTH PLAIN,
// MAIL, RCPT, DATA, QUIT. It records sessions for assertions.
type fakeSMTP struct {
	ln       net.Listener
	tls      *tls.Config
	implicit bool // TLS from the first byte (smtps)
	starttls bool // offer STARTTLS
	user, pw string
	mu       sync.Mutex
	sessions []session
}

type session struct {
	tls      bool
	authUser string
	from     string
	rcpts    []string
	data     string
}

func startSMTP(t *testing.T, implicit, starttls bool, user, pw string) (*fakeSMTP, string) {
	t.Helper()
	srvTLS, caPEM := testTLS(t)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, tls: srvTLS, implicit: implicit, starttls: starttls, user: user, pw: pw}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f, ca
}

func (f *fakeSMTP) port() string { _, p, _ := net.SplitHostPort(f.ln.Addr().String()); return p }

func (f *fakeSMTP) got() []session {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]session(nil), f.sessions...)
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	s := session{}
	if f.implicit {
		c = tls.Server(c, f.tls)
		s.tls = true
	}
	r, w := bufio.NewReader(c), c
	say := func(l string) { _, _ = io.WriteString(w, l+"\r\n") }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(cmd)
		switch {
		case strings.HasPrefix(up, "EHLO"):
			say("250-fake")
			if f.starttls && !s.tls {
				say("250-STARTTLS")
			}
			if s.tls {
				say("250-AUTH PLAIN")
			}
			say("250 8BITMIME")
		case up == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(c, f.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			c, r, w, s.tls = tc, bufio.NewReader(tc), tc, true
		case strings.HasPrefix(up, "AUTH PLAIN"):
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(cmd[len("AUTH PLAIN"):]))
			parts := strings.Split(string(raw), "\x00")
			if len(parts) == 3 && parts[1] == f.user && parts[2] == f.pw {
				s.authUser = parts[1]
				say("235 ok")
			} else {
				say("535 bad credentials")
			}
		case strings.HasPrefix(up, "MAIL FROM:"):
			if f.user != "" && s.authUser == "" {
				say("530 authentication required")
				continue
			}
			arg := cmd[len("MAIL FROM:"):]
			if i := strings.Index(arg, ">"); i >= 0 { // drop parameters (BODY=8BITMIME)
				arg = arg[:i]
			}
			s.from = strings.Trim(arg, "<> ")
			say("250 ok")
		case strings.HasPrefix(up, "RCPT TO:"):
			s.rcpts = append(s.rcpts, strings.Trim(cmd[len("RCPT TO:"):], "<> "))
			say("250 ok")
		case up == "DATA":
			say("354 send it")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(strings.TrimPrefix(l, "."))
			}
			s.data = b.String()
			f.mu.Lock()
			f.sessions = append(f.sessions, s)
			f.mu.Unlock()
			say("250 queued")
		case up == "QUIT":
			say("221 bye")
			return
		default:
			say("502 unknown")
		}
	}
}

func TestSend_StartTLSWithAuth(t *testing.T) {
	f, ca := startSMTP(t, false, true, "tulli", "s3cret")
	s, err := New(Config{URL: "smtp://tulli@127.0.0.1:" + f.port(), Password: "s3cret", From: "tulli <tulli@corp.example>", CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	err = s.Send(context.Background(), Message{To: []string{"Ann Example <ann@corp.example>", "bob@corp.example"},
		Subject: "Quarantäne: github.com/a/b", Text: "Hallo Ann,\nline two with ümlaut and a very long line " + strings.Repeat("x", 100) + "\n"})
	if err != nil {
		t.Fatal(err)
	}
	got := f.got()
	if len(got) != 1 {
		t.Fatalf("sessions = %d", len(got))
	}
	g := got[0]
	if !g.tls || g.authUser != "tulli" || g.from != "tulli@corp.example" || strings.Join(g.rcpts, ",") != "ann@corp.example,bob@corp.example" {
		t.Errorf("session = %+v", g)
	}
	msg, err := mail.ReadMessage(strings.NewReader(g.data))
	if err != nil {
		t.Fatal(err)
	}
	subj, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if subj != "Quarantäne: github.com/a/b" {
		t.Errorf("subject = %q", subj)
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	if !strings.Contains(string(body), "line two with ümlaut") || !strings.Contains(string(body), strings.Repeat("x", 100)) {
		t.Errorf("body = %q", body)
	}
	if msg.Header.Get("Auto-Submitted") != "auto-generated" || msg.Header.Get("Message-ID") == "" {
		t.Errorf("headers = %v", msg.Header)
	}
}

func TestSend_ImplicitTLS(t *testing.T) {
	f, ca := startSMTP(t, true, false, "", "")
	s, err := New(Config{URL: "smtps://127.0.0.1:" + f.port(), From: "tulli@corp.example", CAFile: ca})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), Message{To: []string{"ann@corp.example"}, Subject: "x", Text: "y"}); err != nil {
		t.Fatal(err)
	}
	if g := f.got(); len(g) != 1 || !g[0].tls {
		t.Errorf("sessions = %+v", g)
	}
}

func TestSend_RefusesPlainTextUnlessAllowedAndCredentialFree(t *testing.T) {
	f, ca := startSMTP(t, false, false, "", "") // no STARTTLS offered
	s, _ := New(Config{URL: "smtp://127.0.0.1:" + f.port(), From: "tulli@corp.example", CAFile: ca})
	if err := s.Send(context.Background(), Message{To: []string{"a@corp.example"}, Subject: "x", Text: "y"}); err == nil ||
		!strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("plain-text relay without opt-in: err %v", err)
	}
	if len(f.got()) != 0 {
		t.Error("a message went out in plain text")
	}

	// Opt-in, no credentials: an internal relay.
	s, _ = New(Config{URL: "smtp://127.0.0.1:" + f.port(), From: "tulli@corp.example", Insecure: true})
	if err := s.Send(context.Background(), Message{To: []string{"a@corp.example"}, Subject: "x", Text: "y"}); err != nil {
		t.Errorf("insecure relay: %v", err)
	}

	// Opt-in with credentials: refused at configuration time.
	if _, err := New(Config{URL: "smtp://user:pw@127.0.0.1:25", From: "tulli@corp.example", Insecure: true}); err == nil {
		t.Error("credentials over plain text accepted")
	}
}

func TestSend_UntrustedCertificate(t *testing.T) {
	f, _ := startSMTP(t, true, false, "", "")
	s, _ := New(Config{URL: "smtps://127.0.0.1:" + f.port(), From: "tulli@corp.example"}) // system roots only
	if err := s.Send(context.Background(), Message{To: []string{"a@corp.example"}, Subject: "x", Text: "y"}); err == nil {
		t.Error("untrusted certificate accepted")
	}
}

func TestCompose_RejectsHeaderInjection(t *testing.T) {
	s, _ := New(Config{URL: "smtps://mail.example", From: "tulli@corp.example"})
	bad := []Message{
		{To: []string{"a@corp.example"}, Subject: "hi\r\nBcc: evil@x.example", Text: "y"},
		{To: []string{"a@corp.example\r\nBcc: evil@x.example"}, Subject: "x", Text: "y"},
		{To: []string{"not an address"}, Subject: "x", Text: "y"},
		{To: nil, Subject: "x", Text: "y"},
	}
	for i, m := range bad {
		if _, _, err := s.compose(m); err == nil {
			t.Errorf("message %d accepted: %+v", i, m)
		}
	}
	// A dot-line in the body survives SMTP dot-stuffing.
	raw, _, err := s.compose(Message{To: []string{"a@corp.example"}, Subject: "x", Text: "a\n.\nb"})
	if err != nil || !strings.Contains(string(raw), "\r\n.\r\n") {
		t.Errorf("compose dot line: %v", err)
	}
}

func TestNew_Validation(t *testing.T) {
	for _, c := range []Config{
		{URL: "http://mail.example", From: "a@b.example"},
		{URL: "smtp://", From: "a@b.example"},
		{URL: "smtps://mail.example", From: "not an address"},
		{URL: "smtps://mail.example", From: "a@b.example", CAFile: "/nonexistent"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("config accepted: %+v", c)
		}
	}
}

func testTLS(t *testing.T) (*tls.Config, []byte) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "mail"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}
