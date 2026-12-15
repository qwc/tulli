package totp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strconv"
	"time"

	"codeberg.org/qwc/tulli/internal/keyfile"
)

// KeyLen is the AES-256 key length.
const KeyLen = 32

// SetupTTL is how long a started setup can be confirmed.
const SetupTTL = 15 * time.Minute

// Box encrypts TOTP secrets with AES-256-GCM under the key in
// <data>/totp.key (spec §5.5). The user ID is the additional authenticated
// data, so a ciphertext copied to another user does not open.
type Box struct{ aead cipher.AEAD }

// LoadOrCreateKey reads or creates the key file.
func LoadOrCreateKey(path string) ([]byte, error) {
	return keyfile.LoadOrCreate(path, KeyLen, "totp key")
}

// NewBox makes a Box from a key of at least KeyLen bytes (the first KeyLen
// are used).
func NewBox(key []byte) (*Box, error) {
	if len(key) < KeyLen {
		return nil, errors.New("totp key too short")
	}
	block, err := aes.NewCipher(key[:KeyLen])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

func (b *Box) seal(plain []byte, aad string) []byte {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("totp nonce: " + err.Error())
	}
	return b.aead.Seal(nonce, nonce, plain, []byte(aad))
}

func (b *Box) open(ct []byte, aad string) ([]byte, error) {
	n := b.aead.NonceSize()
	if len(ct) < n+b.aead.Overhead() {
		return nil, errors.New("totp: ciphertext too short")
	}
	return b.aead.Open(nil, ct[:n], ct[n:], []byte(aad))
}

func secretAAD(userID int64) string { return "tulli-totp-secret:" + strconv.FormatInt(userID, 10) }
func setupAAD(userID int64) string  { return "tulli-totp-setup:" + strconv.FormatInt(userID, 10) }

// Seal encrypts a user's secret for storing.
func (b *Box) Seal(userID int64, secret []byte) []byte { return b.seal(secret, secretAAD(userID)) }

// Open decrypts a stored secret of this user.
func (b *Box) Open(userID int64, sealed []byte) ([]byte, error) {
	return b.open(sealed, secretAAD(userID))
}

// SetupToken carries a secret that is being set up, sealed, in the setup
// form: nothing is stored until the person confirms it with a code, and a
// new setup replaces the current secret only then. It is bound to the user
// and expires after SetupTTL.
func (b *Box) SetupToken(userID int64, secret []byte, now time.Time) string {
	plain := binary.BigEndian.AppendUint64(nil, uint64(now.Add(SetupTTL).Unix()))
	plain = append(plain, secret...)
	return base64.RawURLEncoding.EncodeToString(b.seal(plain, setupAAD(userID)))
}

// OpenSetupToken returns the secret of a setup token of this user that has
// not expired.
func (b *Box) OpenSetupToken(userID int64, token string, now time.Time) ([]byte, error) {
	ct, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, errors.New("totp: bad setup token")
	}
	plain, err := b.open(ct, setupAAD(userID))
	if err != nil || len(plain) != 8+SecretLen {
		return nil, errors.New("totp: bad setup token")
	}
	if now.Unix() >= int64(binary.BigEndian.Uint64(plain[:8])) {
		return nil, errors.New("totp: setup expired")
	}
	return plain[8:], nil
}
