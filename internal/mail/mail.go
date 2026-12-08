// Package mail sends plain-text email over SMTP (spec §5.1: one sender shared
// by account mails and quarantine notifications, #5).
//
// Transport security follows the URL:
//
//	smtps://user:pass@host[:465]   TLS from the first byte
//	smtp://user:pass@host[:587]    STARTTLS, required (the server must offer it)
//	smtp://host:25 + Insecure      plain text: allowed only without credentials
//	                               (an internal relay), so no password ever
//	                               crosses the network in clear
//
// Messages are text/plain UTF-8, quoted-printable; header values are checked
// for CR/LF so user data cannot inject headers.
package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"strings"
	"time"
)

// Message is one email.
type Message struct {
	To      []string // addresses
	Subject string
	Text    string // body, plain text
}

// Sender delivers messages.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Config is the SMTP connection.
type Config struct {
	URL      string // smtps://… or smtp://…; user info = credentials
	Password string // overrides the URL's password (from a file)
	From     string // "tulli <tulli@example.org>"
	CAFile   string // PEM bundle to trust (else the system roots)
	// Insecure allows smtp:// without STARTTLS, and only without credentials.
	Insecure bool
	Timeout  time.Duration
}

// SMTP is the SMTP Sender.
type SMTP struct {
	addr, host string
	implicit   bool // smtps
	auth       smtp.Auth
	from       *mail.Address
	tls        *tls.Config
	insecure   bool
	timeout    time.Duration
}

// New validates cfg.
func New(cfg Config) (*SMTP, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "smtp" && u.Scheme != "smtps") || u.Hostname() == "" {
		return nil, fmt.Errorf("mail: bad SMTP URL (want smtps://host[:465] or smtp://host[:587])")
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("mail: bad from address %q: %w", cfg.From, err)
	}
	s := &SMTP{host: u.Hostname(), implicit: u.Scheme == "smtps", from: from, insecure: cfg.Insecure, timeout: cfg.Timeout}
	port := u.Port()
	if port == "" {
		port = "587"
		if s.implicit {
			port = "465"
		}
	}
	s.addr = net.JoinHostPort(s.host, port)
	if s.timeout <= 0 {
		s.timeout = 30 * time.Second
	}
	s.tls = &tls.Config{ServerName: s.host, MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("mail: CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("mail: CA file %s holds no PEM certificates", cfg.CAFile)
		}
		s.tls.RootCAs = pool
	}
	if u.User != nil && u.User.Username() != "" {
		pw, _ := u.User.Password()
		if cfg.Password != "" {
			pw = cfg.Password
		}
		if s.insecure && !s.implicit {
			return nil, errors.New("mail: credentials over a plain-text connection; use smtps:// or STARTTLS (drop the insecure setting)")
		}
		s.auth = smtp.PlainAuth("", u.User.Username(), pw, s.host)
	}
	return s, nil
}

// From is the configured sender address.
func (s *SMTP) From() string { return s.from.String() }

// Send delivers m over one SMTP session.
func (s *SMTP) Send(ctx context.Context, m Message) error {
	raw, rcpts, err := s.compose(m)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	d := net.Dialer{Timeout: s.timeout}
	var conn net.Conn
	if s.implicit {
		conn, err = (&tls.Dialer{NetDialer: &d, Config: s.tls}).DialContext(ctx, "tcp", s.addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", s.addr)
	}
	if err != nil {
		return fmt.Errorf("mail: connect %s: %w", s.addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	c, err := smtp.NewClient(conn, s.host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("mail: %w", err)
	}
	defer c.Close()
	if err := c.Hello("tulli"); err != nil {
		return fmt.Errorf("mail: EHLO: %w", err)
	}
	if !s.implicit {
		if ok, _ := c.Extension("STARTTLS"); ok {
			if err := c.StartTLS(s.tls); err != nil {
				return fmt.Errorf("mail: STARTTLS: %w", err)
			}
		} else if !s.insecure {
			return errors.New("mail: the server does not offer STARTTLS; use smtps:// or allow an insecure relay")
		}
	}
	if s.auth != nil {
		if err := c.Auth(s.auth); err != nil {
			return fmt.Errorf("mail: AUTH: %w", err)
		}
	}
	if err := c.Mail(s.from.Address); err != nil {
		return fmt.Errorf("mail: MAIL FROM: %w", err)
	}
	for _, r := range rcpts {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("mail: RCPT TO %s: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("mail: DATA: %w", err)
	}
	if _, err := w.Write(raw); err != nil {
		return fmt.Errorf("mail: write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mail: end of DATA: %w", err)
	}
	return c.Quit()
}

// compose builds the RFC 5322 message and the envelope recipients.
func (s *SMTP) compose(m Message) ([]byte, []string, error) {
	if len(m.To) == 0 {
		return nil, nil, errors.New("mail: no recipient")
	}
	if strings.ContainsAny(m.Subject, "\r\n") {
		return nil, nil, errors.New("mail: line break in subject")
	}
	var to []string
	var rcpts []string
	for _, a := range m.To {
		if strings.ContainsAny(a, "\r\n") {
			return nil, nil, errors.New("mail: line break in address")
		}
		addr, err := mail.ParseAddress(a)
		if err != nil {
			return nil, nil, fmt.Errorf("mail: bad recipient %q: %w", a, err)
		}
		to = append(to, addr.String())
		rcpts = append(rcpts, addr.Address)
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	domain := s.from.Address[strings.LastIndex(s.from.Address, "@")+1:]

	var b bytes.Buffer
	hdr := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	hdr("From", s.from.String())
	hdr("To", strings.Join(to, ", "))
	hdr("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	hdr("Date", time.Now().Format(time.RFC1123Z))
	hdr("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=utf-8")
	hdr("Content-Transfer-Encoding", "quoted-printable")
	hdr("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(strings.ReplaceAll(m.Text, "\n", "\r\n"))); err != nil {
		return nil, nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, nil, err
	}
	return b.Bytes(), rcpts, nil
}
