// Package totp implements "WPC-TOTP v1" (see docs/PROTOCOL.md).
//
// The scheme is RFC 6238 time stepping with a configurable HMAC and a
// configurable output alphabet, so codes can be longer and alphanumeric.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math/big"
	"strings"
	"time"
)

const (
	AlphabetC32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ" // Crockford base32
	AlphabetDEC = "0123456789"
)

// Params describes how codes are generated. Server and client must agree.
type Params struct {
	Alg    string // SHA1 | SHA256 | SHA512
	Len    int    // number of output characters
	Period int    // seconds per step
	Enc    string // C32 | DEC | RFC
}

// DefaultParams is the recommended setting: 50 bits per code.
var DefaultParams = Params{Alg: "SHA256", Len: 10, Period: 30, Enc: "C32"}

// Normalized returns a copy with upper-cased identifiers.
func (p Params) Normalized() Params {
	p.Alg = strings.ToUpper(strings.TrimSpace(p.Alg))
	p.Enc = strings.ToUpper(strings.TrimSpace(p.Enc))
	return p
}

// Validate checks the parameter ranges.
func (p Params) Validate() error {
	p = p.Normalized()
	if _, err := hashFunc(p.Alg); err != nil {
		return err
	}
	if p.Period < 15 || p.Period > 120 {
		return fmt.Errorf("period %d ngoài khoảng 15..120", p.Period)
	}
	switch p.Enc {
	case "RFC":
		if p.Len < 6 || p.Len > 8 {
			return fmt.Errorf("len %d ngoài khoảng 6..8 cho RFC", p.Len)
		}
	case "C32", "DEC":
		if p.Len < 6 || p.Len > 24 {
			return fmt.Errorf("len %d ngoài khoảng 6..24", p.Len)
		}
	default:
		return fmt.Errorf("enc %q không hỗ trợ (C32|DEC|RFC)", p.Enc)
	}
	return nil
}

// SecretSize is the recommended secret length (bytes) for an algorithm.
func SecretSize(alg string) int {
	switch strings.ToUpper(alg) {
	case "SHA1":
		return 20
	case "SHA512":
		return 64
	default:
		return 32
	}
}

// NewSecret returns a random secret sized for alg.
func NewSecret(alg string) ([]byte, error) {
	b := make([]byte, SecretSize(alg))
	_, err := rand.Read(b)
	return b, err
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeSecret encodes a secret as unpadded RFC 4648 base32.
func EncodeSecret(b []byte) string { return b32.EncodeToString(b) }

// DecodeSecret decodes base32 (case-insensitive, padding/spaces tolerated).
func DecodeSecret(s string) ([]byte, error) {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(s))
	b, err := b32.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("secret base32 không hợp lệ: %w", err)
	}
	if len(b) < 10 {
		return nil, errors.New("secret quá ngắn (< 80 bit)")
	}
	return b, nil
}

func hashFunc(alg string) (func() hash.Hash, error) {
	switch strings.ToUpper(alg) {
	case "SHA1":
		return sha1.New, nil
	case "SHA256":
		return sha256.New, nil
	case "SHA512":
		return sha512.New, nil
	}
	return nil, fmt.Errorf("alg %q không hỗ trợ (SHA1|SHA256|SHA512)", alg)
}

// Step returns the time step for t.
func Step(t time.Time, period int) int64 {
	u := t.Unix()
	p := int64(period)
	if u < 0 {
		return (u - p + 1) / p
	}
	return u / p
}

// Generate computes the code for a given step.
func Generate(secret []byte, p Params, step int64) (string, error) {
	p = p.Normalized()
	if err := p.Validate(); err != nil {
		return "", err
	}
	hf, _ := hashFunc(p.Alg)
	m := hmac.New(hf, secret)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m.Write(msg[:])
	sum := m.Sum(nil)

	if p.Enc == "RFC" {
		off := sum[len(sum)-1] & 0x0f
		bin := (uint32(sum[off])&0x7f)<<24 |
			uint32(sum[off+1])<<16 |
			uint32(sum[off+2])<<8 |
			uint32(sum[off+3])
		mod := uint32(1)
		for i := 0; i < p.Len; i++ {
			mod *= 10
		}
		return fmt.Sprintf("%0*d", p.Len, bin%mod), nil
	}

	alphabet := AlphabetC32
	if p.Enc == "DEC" {
		alphabet = AlphabetDEC
	}
	n := new(big.Int).SetBytes(sum)
	base := big.NewInt(int64(len(alphabet)))
	r := new(big.Int)
	out := make([]byte, p.Len)
	for i := range out {
		n.DivMod(n, base, r)
		out[i] = alphabet[r.Int64()]
	}
	return string(out), nil
}

// Normalize canonicalizes user/client supplied codes before comparing.
func Normalize(code, enc string) string {
	code = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(code))
	if strings.ToUpper(enc) == "C32" {
		code = strings.NewReplacer("O", "0", "I", "1", "L", "1").Replace(code)
	}
	return code
}

// Verify checks code against steps now±skew. On success it returns the
// matched step and the offset (matched - current).
func Verify(secret []byte, p Params, code string, now time.Time, skew int) (step int64, offset int, ok bool) {
	p = p.Normalized()
	code = Normalize(code, p.Enc)
	if len(code) != p.Len {
		return 0, 0, false
	}
	cur := Step(now, p.Period)
	// Check the current step first, then widen.
	order := []int{0}
	for k := 1; k <= skew; k++ {
		order = append(order, -k, k)
	}
	matched := false
	for _, k := range order {
		want, err := Generate(secret, p, cur+int64(k))
		if err != nil {
			return 0, 0, false
		}
		// Keep going after a match so timing does not reveal the offset.
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 && !matched {
			matched, step, offset = true, cur+int64(k), k
		}
	}
	return step, offset, matched
}
