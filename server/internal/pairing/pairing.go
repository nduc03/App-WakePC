// Package pairing builds and parses the wakepc:// pairing URI shared via QR.
package pairing

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"wakepc/internal/totp"
)

const (
	Scheme  = "wakepc"
	Host    = "pair"
	Version = 1
)

// Info is everything a client needs to start generating codes.
type Info struct {
	KID     string
	Secret  []byte
	Params  totp.Params
	Name    string
	BaseURL string // optional
}

// URI renders the pairing string (same text for the QR code and manual entry).
func (i Info) URI() string {
	// Fixed order keeps the string stable and readable.
	parts := []string{
		"v=" + strconv.Itoa(Version),
		"kid=" + url.QueryEscape(i.KID),
		"alg=" + url.QueryEscape(i.Params.Alg),
		"len=" + strconv.Itoa(i.Params.Len),
		"period=" + strconv.Itoa(i.Params.Period),
		"enc=" + url.QueryEscape(i.Params.Enc),
		"secret=" + totp.EncodeSecret(i.Secret),
	}
	if i.Name != "" {
		parts = append(parts, "name="+esc(i.Name))
	}
	if i.BaseURL != "" {
		parts = append(parts, "url="+esc(i.BaseURL))
	}
	return Scheme + "://" + Host + "?" + strings.Join(parts, "&")
}

// esc percent-encodes spaces as %20 (not '+') so every URI parser agrees.
func esc(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// Parse decodes a pairing string.
func Parse(s string) (Info, error) {
	var info Info
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil {
		return info, err
	}
	if u.Scheme != Scheme || u.Host != Host {
		return info, errors.New("không phải chuỗi wakepc://pair")
	}
	q := u.Query()
	if v := q.Get("v"); v != strconv.Itoa(Version) {
		return info, fmt.Errorf("phiên bản %q không hỗ trợ", v)
	}
	info.KID = q.Get("kid")
	if info.KID == "" {
		return info, errors.New("thiếu kid")
	}
	info.Params.Alg = q.Get("alg")
	info.Params.Enc = q.Get("enc")
	if info.Params.Len, err = strconv.Atoi(q.Get("len")); err != nil {
		return info, errors.New("len không hợp lệ")
	}
	if info.Params.Period, err = strconv.Atoi(q.Get("period")); err != nil {
		return info, errors.New("period không hợp lệ")
	}
	info.Params = info.Params.Normalized()
	if err := info.Params.Validate(); err != nil {
		return info, err
	}
	if info.Secret, err = totp.DecodeSecret(q.Get("secret")); err != nil {
		return info, err
	}
	info.Name = q.Get("name")
	info.BaseURL = q.Get("url")
	return info, nil
}
