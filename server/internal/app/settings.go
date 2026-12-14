package app

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// NormalizeBaseURL validates the URL the app uses to reach the API. Only one
// URL is supported. Empty is allowed (the phone then types it by hand).
func NormalizeBaseURL(s string) (string, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("Base URL phải có dạng https://tên-miền (hoặc http:// trong LAN)")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("Base URL không được chứa ?query, #fragment hay user@")
	}
	return s, nil
}

// IsPlaceholderURL reports whether u still points at a reserved example
// domain (RFC 2606) — i.e. the admin has not set the real Base URL yet.
func IsPlaceholderURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	h := strings.ToLower(p.Hostname())
	for _, d := range []string{"example.com", "example.net", "example.org"} {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// ParseTimeoutSec validates the wake timeout entered in the admin UI.
func ParseTimeoutSec(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 10 || n > 3600 {
		return 0, errors.New("thời gian chờ máy lên phải là số giây trong khoảng 10..3600")
	}
	return n, nil
}

// NormalizeBasePath validates and normalizes a URL path prefix (e.g. "/admin").
// Empty string and "/" normalize to "". Non-empty paths always start with "/"
// and have no trailing "/".
func NormalizeBasePath(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "/" {
		return "", nil
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	if strings.ContainsAny(s, "?#\\ \t\r\n") || strings.Contains(s, "//") {
		return "", errors.New("path prefix không hợp lệ (không được chứa khoảng trắng, ?, #, \\ hoặc //)")
	}
	s = strings.TrimRight(s, "/")
	for _, seg := range strings.Split(s[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("path prefix không hợp lệ (không được chứa . hoặc ..)")
		}
	}
	return s, nil
}
