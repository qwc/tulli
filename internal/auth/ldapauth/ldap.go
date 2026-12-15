// Package ldapauth signs people in against an LDAP directory, Active Directory
// first (spec §5.1). It is an auth.PasswordProvider that runs after the local
// provider in the sign-in chain:
//
//  1. bind as the service account and search the user by the login name they
//     typed (email, userPrincipalName or sAMAccountName by default);
//  2. bind as the user's DN with the password they typed;
//  3. check group membership (nested groups count on AD) for the optional
//     allowed group and the admin/reviewer groups that set the role;
//  4. find the tulli account by the directory's stable id (objectGUID), or
//     link a passwordless account with the same email, or create one.
//
// Roles are re-synced from the groups on every sign-in. A local account that
// has a tulli password is never taken over by a directory entry with the same
// email: the sign-in is refused and logged for an admin.
package ldapauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"codeberg.org/qwc/tulli/internal/access"
	"codeberg.org/qwc/tulli/internal/auth"
)

// ProviderName keys external identities and audit lines.
const ProviderName = "ldap"

// Defaults for Active Directory.
const (
	DefaultUserFilter  = "(&(objectClass=user)(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2))(|(mail={login})(userPrincipalName={login})(sAMAccountName={login})))"
	DefaultGroupFilter = "(memberOf:1.2.840.113556.1.4.1941:={group})" // transitive (nested groups)
	DefaultIDAttr      = "objectGUID"
	DefaultEmailAttr   = "mail"
	DefaultNameAttr    = "displayName"
	DefaultTimeout     = 10 * time.Second
)

// Config is the directory connection and mapping.
type Config struct {
	URLs          []string // ldaps://dc1.corp:636 ldap://dc2.corp; tried in order
	StartTLS      bool     // upgrade ldap:// with StartTLS
	CAFile        string   // PEM bundle to trust (else the system roots)
	BindDN        string   // service account; empty = anonymous search
	BindPassword  string
	UserBase      string // search base for people
	UserFilter    string // {login} is replaced by the escaped login name
	GroupFilter   string // run against the user's own entry; {group} = escaped group DN
	IDAttr        string // stable id (objectGUID is binary → hex)
	EmailAttr     string
	NameAttr      string
	AllowedGroup  string // empty = everyone the user filter finds
	AdminGroup    string
	ReviewerGroup string
	Timeout       time.Duration
	// AllowInsecure permits plain ldap:// without StartTLS (tests, labs).
	// Production mode refuses it.
	AllowInsecure bool
}

// Store is what the provider needs from tulli's database.
type Store interface {
	auth.AccountStore
	auth.ExternalIdentityStore
	// Team membership from the groups teams name (spec §5.7).
	access.SyncStore
}

// Provider is the LDAP auth.PasswordProvider.
type Provider struct {
	cfg   Config
	tls   *tls.Config
	store Store
	log   *slog.Logger
	dial  func(ctx context.Context, rawURL string) (*ldap.Conn, error)
}

var _ auth.PasswordProvider = (*Provider)(nil)

// New validates cfg and builds the provider.
func New(cfg Config, store Store, log *slog.Logger) (*Provider, error) {
	if len(cfg.URLs) == 0 {
		return nil, errors.New("ldap: no server URL")
	}
	if cfg.UserBase == "" {
		return nil, errors.New("ldap: user search base is required")
	}
	if cfg.UserFilter == "" {
		cfg.UserFilter = DefaultUserFilter
	}
	if !strings.Contains(cfg.UserFilter, "{login}") {
		return nil, errors.New("ldap: the user filter must contain {login}")
	}
	if cfg.GroupFilter == "" {
		cfg.GroupFilter = DefaultGroupFilter
	}
	if !strings.Contains(cfg.GroupFilter, "{group}") {
		return nil, errors.New("ldap: the group filter must contain {group}")
	}
	for _, f := range []string{strings.ReplaceAll(cfg.UserFilter, "{login}", "x"), strings.ReplaceAll(cfg.GroupFilter, "{group}", "x")} {
		if _, err := ldap.CompileFilter(f); err != nil {
			return nil, fmt.Errorf("ldap: bad filter %q: %w", f, err)
		}
	}
	if cfg.IDAttr == "" {
		cfg.IDAttr = DefaultIDAttr
	}
	if cfg.EmailAttr == "" {
		cfg.EmailAttr = DefaultEmailAttr
	}
	if cfg.NameAttr == "" {
		cfg.NameAttr = DefaultNameAttr
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ldap: CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ldap: CA file %s holds no PEM certificates", cfg.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	for _, raw := range cfg.URLs {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
			return nil, fmt.Errorf("ldap: bad URL %q (want ldaps://host[:636] or ldap://host[:389])", raw)
		}
		if u.Scheme == "ldap" && !cfg.StartTLS && !cfg.AllowInsecure {
			return nil, fmt.Errorf("ldap: %s is unencrypted; use ldaps://, or set StartTLS", raw)
		}
	}
	p := &Provider{cfg: cfg, tls: tlsCfg, store: store, log: log}
	p.dial = p.dialURL
	return p, nil
}

func (p *Provider) Name() string { return ProviderName }

func (p *Provider) dialURL(ctx context.Context, rawURL string) (*ldap.Conn, error) {
	u, _ := url.Parse(rawURL)
	host := u.Host
	if u.Port() == "" {
		if u.Scheme == "ldaps" {
			host = net.JoinHostPort(u.Hostname(), "636")
		} else {
			host = net.JoinHostPort(u.Hostname(), "389")
		}
	}
	tlsCfg := p.tls.Clone()
	tlsCfg.ServerName = u.Hostname()
	d := &net.Dialer{Timeout: p.cfg.Timeout}
	var opts []ldap.DialOpt
	opts = append(opts, ldap.DialWithDialer(d))
	if u.Scheme == "ldaps" {
		opts = append(opts, ldap.DialWithTLSConfig(tlsCfg))
	}
	conn, err := ldap.DialURL(u.Scheme+"://"+host, opts...)
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(p.cfg.Timeout)
	if u.Scheme == "ldap" && p.cfg.StartTLS {
		if err := conn.StartTLS(tlsCfg); err != nil {
			conn.Close()
			return nil, fmt.Errorf("starttls: %w", err)
		}
	}
	return conn, nil
}

// connect tries each URL in order and binds as the service account.
func (p *Provider) connect(ctx context.Context) (*ldap.Conn, error) {
	var errs []error
	for _, u := range p.cfg.URLs {
		conn, err := p.dial(ctx, u)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			continue
		}
		if err := p.serviceBind(conn); err != nil {
			conn.Close()
			return nil, fmt.Errorf("%s: service account bind: %w", u, err)
		}
		return conn, nil
	}
	return nil, errors.Join(errs...)
}

func (p *Provider) serviceBind(conn *ldap.Conn) error {
	if p.cfg.BindDN == "" {
		return nil
	}
	return conn.Bind(p.cfg.BindDN, p.cfg.BindPassword)
}

// directoryUser is what the directory says about a person.
type directoryUser struct {
	DN, Subject, Email, Name string
	Role                     auth.Role
	// Teams: the teams whose ldap_groups the person is in (nested count).
	Teams []int64
}

// errDenied is a sign-in the directory refuses (not an outage).
type errDenied string

func (e errDenied) Error() string { return string(e) }

// CheckPassword implements auth.PasswordProvider.
func (p *Provider) CheckPassword(ctx context.Context, login, password string) (auth.Account, auth.Outcome, error) {
	login = strings.TrimSpace(login)
	// An LDAP bind with an empty password is an "unauthenticated bind" and
	// succeeds on many servers: never send one.
	if login == "" || password == "" {
		return auth.Account{}, auth.Denied, nil
	}
	du, out, err := p.authenticate(ctx, login, password)
	if err != nil || out != auth.Granted {
		return auth.Account{}, out, err
	}
	a, err := p.provision(ctx, du)
	if err == nil {
		if err = access.ApplySync(ctx, p.store, p.log, a.UserID, access.SourceLDAP, du.Teams); err != nil {
			err = fmt.Errorf("team membership: %w", err)
		}
	}
	var d errDenied
	if errors.As(err, &d) {
		p.log.Warn("ldap sign-in refused", "login", login, "reason", string(d))
		return auth.Account{}, auth.Denied, nil
	}
	if err != nil {
		return auth.Account{}, auth.Denied, err
	}
	return a, auth.Granted, nil
}

func (p *Provider) authenticate(ctx context.Context, login, password string) (directoryUser, auth.Outcome, error) {
	conn, err := p.connect(ctx)
	if err != nil {
		return directoryUser{}, auth.Denied, err
	}
	defer conn.Close()

	filter := strings.ReplaceAll(p.cfg.UserFilter, "{login}", ldap.EscapeFilter(login))
	entries, err := p.searchPeople(conn, filter, 2)
	if err != nil {
		return directoryUser{}, auth.Denied, fmt.Errorf("user search: %w", err)
	}
	switch {
	case len(entries) == 0:
		return directoryUser{}, auth.NotMine, nil
	case len(entries) > 1:
		p.log.Warn("ldap login name matches more than one entry; refusing", "login", login)
		return directoryUser{}, auth.Denied, nil
	}
	e := entries[0]

	if err := conn.Bind(e.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return directoryUser{}, auth.Denied, nil
		}
		return directoryUser{}, auth.Denied, fmt.Errorf("user bind: %w", err)
	}
	// Group lookups as the service account (people may not read memberOf).
	if err := p.serviceBind(conn); err != nil {
		return directoryUser{}, auth.Denied, fmt.Errorf("service account re-bind: %w", err)
	}
	teams, err := p.store.ListTeams(ctx)
	if err != nil {
		return directoryUser{}, auth.Denied, fmt.Errorf("teams: %w", err)
	}
	du, why, err := p.describe(conn, e, teams)
	if err != nil {
		return directoryUser{}, auth.Denied, err
	}
	if why != "" {
		p.log.Info("ldap sign-in refused", "login", login, "reason", why)
		return directoryUser{}, auth.Denied, nil
	}
	return du, auth.Granted, nil
}

// searchPeople runs a subtree search under the user base. A size-limit
// result still returns what arrived (callers decide what "too many" means).
func (p *Provider) searchPeople(conn *ldap.Conn, filter string, limit int) ([]*ldap.Entry, error) {
	res, err := conn.Search(ldap.NewSearchRequest(p.cfg.UserBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		limit, int(p.cfg.Timeout/time.Second), false, filter, []string{p.cfg.IDAttr, p.cfg.EmailAttr, p.cfg.NameAttr}, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return nil, err
	}
	if res == nil {
		return nil, nil
	}
	return res.Entries, nil
}

// describe reads a person's entry: identity, email, name and role from the
// groups. why is non-empty when they may not use tulli (no stable id, no
// email, not in the allowed group). conn must be bound as the service account.
// teams are checked for their ldap_groups (du.Teams).
func (p *Provider) describe(conn *ldap.Conn, e *ldap.Entry, teams []access.Team) (du directoryUser, why string, err error) {
	du = directoryUser{DN: e.DN, Email: strings.TrimSpace(e.GetAttributeValue(p.cfg.EmailAttr)),
		Name: strings.TrimSpace(e.GetAttributeValue(p.cfg.NameAttr)), Role: auth.RoleViewer}
	du.Subject = p.subjectOf(e)
	if du.Subject == "" {
		return du, "no stable id (" + p.cfg.IDAttr + ")", nil
	}
	if _, err := auth.NormaliseEmail(du.Email); err != nil {
		return du, "no usable email (" + p.cfg.EmailAttr + ")", nil
	}
	member := func(group string) (bool, error) {
		if group == "" {
			return false, nil
		}
		f := strings.ReplaceAll(p.cfg.GroupFilter, "{group}", ldap.EscapeFilter(group))
		r, err := conn.Search(ldap.NewSearchRequest(e.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
			1, int(p.cfg.Timeout/time.Second), false, f, []string{"1.1"}, nil))
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return false, fmt.Errorf("group check %s: %w", group, err)
		}
		return r != nil && len(r.Entries) > 0, nil
	}
	if p.cfg.AllowedGroup != "" {
		ok, err := member(p.cfg.AllowedGroup)
		if err != nil {
			return du, "", err
		}
		if !ok {
			return du, "not in the allowed group", nil
		}
	}
	if ok, err := member(p.cfg.AdminGroup); err != nil {
		return du, "", err
	} else if ok {
		du.Role = auth.RoleAdmin
	} else if ok, err := member(p.cfg.ReviewerGroup); err != nil {
		return du, "", err
	} else if ok {
		du.Role = auth.RoleReviewer
	}
	var in []string
	for _, g := range access.LDAPGroupsOf(teams) {
		ok, err := member(g)
		if err != nil {
			return du, "", err
		}
		if ok {
			in = append(in, g)
		}
	}
	du.Teams = access.TeamsForLDAP(teams, in)
	return du, "", nil
}

// subjectOf is the entry's stable id as stored in user_identities: hex for
// AD's binary objectGUID, the plain value otherwise.
func (p *Provider) subjectOf(e *ldap.Entry) string {
	raw := e.GetRawAttributeValue(p.cfg.IDAttr)
	if len(raw) == 0 {
		return ""
	}
	if p.binaryID() {
		return hex.EncodeToString(raw)
	}
	return string(raw)
}

func (p *Provider) binaryID() bool { return strings.EqualFold(p.cfg.IDAttr, "objectGUID") }

// subjectFilter matches the entry with this stored subject: a binary
// objectGUID is escaped byte by byte (\xx), as AD expects.
func (p *Provider) subjectFilter(subject string) (string, error) {
	if !p.binaryID() {
		return "(" + p.cfg.IDAttr + "=" + ldap.EscapeFilter(subject) + ")", nil
	}
	raw, err := hex.DecodeString(subject)
	if err != nil {
		return "", fmt.Errorf("stored subject %q is not hex", subject)
	}
	var b strings.Builder
	for _, c := range raw {
		fmt.Fprintf(&b, "\\%02x", c)
	}
	return "(" + p.cfg.IDAttr + "=" + b.String() + ")", nil
}

// provision finds, links or creates the tulli account for a directory user
// and syncs its name, email and role.
func (p *Provider) provision(ctx context.Context, du directoryUser) (auth.Account, error) {
	uid, ok, err := p.store.UserByExternalID(ctx, ProviderName, du.Subject)
	if err != nil {
		return auth.Account{}, err
	}
	if !ok {
		a, exists, err := p.store.AccountByEmail(ctx, du.Email)
		if err != nil {
			return auth.Account{}, err
		}
		switch {
		case exists && a.Kind != auth.KindHuman:
			return auth.Account{}, errDenied("the email belongs to a robot account")
		case exists && a.Source == auth.SourceLocal && a.PasswordHash != "":
			return auth.Account{}, errDenied("the email belongs to a local account with a tulli password; an admin must resolve this")
		case exists:
			uid = a.UserID // pre-created or migrated, no password: link it
		default:
			uid, err = p.store.CreateUser(ctx, auth.NewUser{Name: du.Name, Email: du.Email, Role: du.Role,
				Kind: auth.KindHuman, Source: auth.SourceLDAP})
			if err != nil {
				return auth.Account{}, fmt.Errorf("create account: %w", err)
			}
		}
		if err := p.store.LinkExternalID(ctx, uid, ProviderName, du.Subject); err != nil {
			return auth.Account{}, fmt.Errorf("link identity: %w", err)
		}
		if err := p.store.SetAuthSource(ctx, uid, auth.SourceLDAP); err != nil {
			return auth.Account{}, err
		}
	}
	a, ok, err := p.store.AccountByID(ctx, uid)
	if err != nil {
		return auth.Account{}, err
	}
	if !ok || a.Kind != auth.KindHuman {
		return auth.Account{}, errDenied("linked account is gone or not a person")
	}
	switch a.Disabled {
	case auth.DisabledByAdmin:
		return auth.Account{}, errDenied("account disabled by an admin")
	case auth.DisabledByDirectory: // the directory vouches for them again
		if err := p.store.EnableUser(ctx, uid); err != nil {
			return auth.Account{}, err
		}
		p.log.Info("ldap: account re-enabled at sign-in", "user.id", uid)
		a.Disabled = ""
	}
	if a.Name != du.Name || a.Email != du.Email || a.Role != du.Role {
		if err := p.store.UpdateUserProfile(ctx, uid, du.Name, du.Email, du.Role); err != nil {
			return auth.Account{}, fmt.Errorf("sync profile (email taken by another account?): %w", err)
		}
		if a.Role != du.Role {
			p.log.Info("ldap role sync", "user.id", uid, "from", a.Role, "to", du.Role)
		}
		a, _, err = p.store.AccountByID(ctx, uid)
		if err != nil {
			return auth.Account{}, err
		}
	}
	return a, nil
}

// Ping connects and binds as the service account: a startup check, so a
// misconfiguration shows up in the log before the first person signs in.
func (p *Provider) Ping(ctx context.Context) error {
	conn, err := p.connect(ctx)
	if err != nil {
		return err
	}
	return conn.Close()
}
