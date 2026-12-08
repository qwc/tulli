package auth

import (
	"context"
	"strings"
)

// Password login (spec §5.1). A PasswordProvider checks a login name and a
// password; Chain asks providers in order. The local provider answers for
// accounts with a tulli password; the LDAP provider (later in the chain)
// answers for everyone else.

// Outcome is a provider's answer.
type Outcome int

const (
	// NotMine: this provider does not know the login; ask the next one.
	NotMine Outcome = iota
	// Denied: the provider owns the login and the password is wrong (or the
	// account may not sign in). The chain stops.
	Denied
	// Granted: signed in as the returned account.
	Granted
)

// PasswordProvider checks one kind of account.
type PasswordProvider interface {
	Name() string
	CheckPassword(ctx context.Context, login, password string) (Account, Outcome, error)
}

// Chain tries providers in order; the first answer other than NotMine wins.
// When nobody claims the login the result is Denied, after the same amount
// of work (the local provider always runs the KDF).
type Chain []PasswordProvider

func (c Chain) CheckPassword(ctx context.Context, login, password string) (Account, Outcome, string, error) {
	for _, p := range c {
		a, out, err := p.CheckPassword(ctx, login, password)
		if err != nil {
			return Account{}, Denied, p.Name(), err
		}
		if out != NotMine {
			return a, out, p.Name(), nil
		}
	}
	return Account{}, Denied, "", nil
}

// Local checks accounts whose password hash tulli stores.
type Local struct{ Store AccountStore }

func (Local) Name() string { return "local" }

// CheckPassword claims a login when it is the email of a local account that
// has a password. A human-only rule applies: robots never sign in.
func (l Local) CheckPassword(ctx context.Context, login, password string) (Account, Outcome, error) {
	if password == "" {
		VerifyPassword("", "x") // same cost as a real attempt
		return Account{}, Denied, nil
	}
	a, ok, err := l.Store.AccountByEmail(ctx, strings.TrimSpace(login))
	if err != nil {
		return Account{}, Denied, err
	}
	if !ok || a.Source != SourceLocal || a.PasswordHash == "" {
		VerifyPassword("", password)
		return Account{}, NotMine, nil
	}
	if !VerifyPassword(a.PasswordHash, password) || a.Kind != KindHuman || a.Disabled != "" {
		return Account{}, Denied, nil
	}
	return a, Granted, nil
}
