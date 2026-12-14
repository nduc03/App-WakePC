package app

import (
	"strings"
	"testing"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("abc")
	if err != nil || !IsHashed(h) {
		t.Fatalf("hash %q err %v", h, err)
	}
	if !CheckPassword(h, "abc") || CheckPassword(h, "abd") || CheckPassword(h, "") {
		t.Fatal("hash check")
	}
	h2, _ := HashPassword("abc")
	if h == h2 {
		t.Fatal("salt must differ")
	}
	if !CheckPassword("plain", "plain") || CheckPassword("plain", "Plain") || CheckPassword("", "") {
		t.Fatal("plaintext check")
	}
	if CheckPassword("pbkdf2-sha256$x$y$z", "x") {
		t.Fatal("malformed hash must fail")
	}
}

func TestRandomPassword(t *testing.T) {
	p := RandomPassword(6)
	if len(p) != 6 {
		t.Fatal(p)
	}
	for _, c := range p {
		if !strings.ContainsRune(passAlphabet, c) {
			t.Fatalf("bad char %q", c)
		}
	}
}

func TestSameMAC(t *testing.T) {
	if !SameMAC("aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF") || !SameMAC("aabbccddeeff", "AA:BB:CC:DD:EE:FF") {
		t.Fatal("notations should match")
	}
	if SameMAC("", "AA:BB:CC:DD:EE:FF") || SameMAC("AA:BB:CC:DD:EE:FE", "AA:BB:CC:DD:EE:FF") {
		t.Fatal("should not match")
	}
}

func TestBaseURL(t *testing.T) {
	ok := map[string]string{
		"":                            "",
		" https://wake.example.org/ ": "https://wake.example.org",
		"http://192.168.1.10:8080":    "http://192.168.1.10:8080",
		"https://h.test/sub/":         "https://h.test/sub",
	}
	for in, want := range ok {
		if got, err := NormalizeBaseURL(in); err != nil || got != want {
			t.Errorf("%q → %q, %v (want %q)", in, got, err, want)
		}
	}
	for _, bad := range []string{"wake.home", "ftp://x", "https://", "https://h/?a=1", "https://u@h"} {
		if _, err := NormalizeBaseURL(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	if !IsPlaceholderURL("https://example.com") || !IsPlaceholderURL("https://wake.example.org") || IsPlaceholderURL("https://wake.home.test") {
		t.Fatal("placeholder detection")
	}
}

func TestBasePath(t *testing.T) {
	ok := map[string]string{
		"":           "",
		"/":          "",
		" / ":        "",
		"/admin":     "/admin",
		"/admin/":    "/admin",
		"admin":      "/admin",
		"/a/b/c/":    "/a/b/c",
		" /wake-pc ": "/wake-pc",
	}
	for in, want := range ok {
		if got, err := NormalizeBasePath(in); err != nil || got != want {
			t.Errorf("NormalizeBasePath(%q) = %q, %v (want %q)", in, got, err, want)
		}
	}
	for _, bad := range []string{"//evil.com", "/admin/../x", "/admin/.", "/admin?a=1", "/admin#frag", "/admin\\x", "/my admin"} {
		if got, err := NormalizeBasePath(bad); err == nil {
			t.Errorf("NormalizeBasePath(%q) = %q, want error", bad, got)
		}
	}
}
