package app

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"wakepc/internal/store"
	"wakepc/internal/wol"
)

// Admin UI password. Deliberately simple (LAN-only page, Internet access is
// expected to sit behind Cloudflare Access): no complexity rules, a random
// 6-char temporary password on first start that must be changed on first
// login. Stored as PBKDF2-SHA256; a plain value written by hand into the DB
// is accepted too and re-hashed on the next successful login.

const (
	hashPrefix   = "pbkdf2-sha256$"
	hashIter     = 100_000
	tempPassLen  = 6
	passAlphabet = "abcdefghjkmnpqrstuvwxyz23456789" // no i/l/o/0/1
)

// HashPassword returns "pbkdf2-sha256$<iter>$<salt>$<hash>".
func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := pbkdf2.Key(sha256.New, pw, salt, hashIter, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("%s%d$%s$%s", hashPrefix, hashIter, enc.EncodeToString(salt), enc.EncodeToString(dk)), nil
}

// IsHashed reports whether a stored value is a hash (vs. plaintext).
func IsHashed(stored string) bool { return strings.HasPrefix(stored, hashPrefix) }

// CheckPassword verifies pw against a stored hash or plaintext value.
func CheckPassword(stored, pw string) bool {
	if stored == "" {
		return false
	}
	if !IsHashed(stored) {
		return subtle.ConstantTimeCompare([]byte(stored), []byte(pw)) == 1
	}
	parts := strings.Split(strings.TrimPrefix(stored, hashPrefix), "$")
	if len(parts) != 3 {
		return false
	}
	iter, err := strconv.Atoi(parts[0])
	if err != nil || iter < 1 || iter > 10_000_000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[1])
	want, err2 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// RandomPassword returns n characters from an unambiguous alphabet.
func RandomPassword(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i, v := range b {
		b[i] = passAlphabet[int(v)%len(passAlphabet)]
	}
	return string(b)
}

// EnsureAdminPassword creates a temporary password if none is set. It
// returns the temporary password while it is still pending (stored in plain
// text and flagged must-change) so the caller can log it — also after a
// restart — until the admin replaces it. Returns "" otherwise.
func EnsureAdminPassword(ctx context.Context, st *store.Store) (string, error) {
	if _, err := st.InitAdminPassword(ctx, RandomPassword(tempPassLen)); err != nil {
		return "", err
	}
	v, must, err := st.AdminPassword(ctx)
	if err != nil {
		return "", err
	}
	if must && v != "" && !IsHashed(v) {
		return v, nil
	}
	return "", nil
}

// ResetAdminPassword replaces the password with a new temporary one.
func ResetAdminPassword(ctx context.Context, st *store.Store) (string, error) {
	pw := RandomPassword(tempPassLen)
	return pw, st.SetAdminPassword(ctx, pw, true)
}

// SetAdminPassword hashes and stores a password chosen by the admin.
func SetAdminPassword(ctx context.Context, st *store.Store, pw string) error {
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	return st.SetAdminPassword(ctx, h, false)
}

// SameMAC compares two MAC addresses in any accepted notation.
func SameMAC(a, b string) bool {
	x, err1 := wol.NormalizeMAC(a)
	y, err2 := wol.NormalizeMAC(b)
	return err1 == nil && err2 == nil && x == y
}
