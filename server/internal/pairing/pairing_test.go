package pairing

import (
	"bytes"
	"strings"
	"testing"

	"wakepc/internal/totp"
)

func TestRoundTrip(t *testing.T) {
	secret, _ := totp.NewSecret("SHA256")
	in := Info{KID: "K7F3Q2MA", Secret: secret, Params: totp.DefaultParams,
		Name: "Ducpn PC & co", BaseURL: "https://wake.example.com/sub?x=1"}
	uri := in.URI()
	if strings.Contains(uri, "+") {
		t.Fatalf("spaces must be %%20, got %s", uri)
	}
	out, err := Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	if out.KID != in.KID || !bytes.Equal(out.Secret, in.Secret) || out.Params != in.Params ||
		out.Name != in.Name || out.BaseURL != in.BaseURL {
		t.Fatalf("mismatch:\n in=%+v\nout=%+v", in, out)
	}
}

func TestParseRejects(t *testing.T) {
	for _, s := range []string{
		"otpauth://totp/x?secret=ABC",
		"wakepc://pair?v=2&kid=A&alg=SHA256&len=10&period=30&enc=C32&secret=GEZDGNBVGY3TQOJQ",
		"wakepc://pair?v=1&alg=SHA256&len=10&period=30&enc=C32&secret=GEZDGNBVGY3TQOJQ",
		"wakepc://pair?v=1&kid=A&alg=SHA256&len=10&period=30&enc=C32&secret=@@@",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("should reject %s", s)
		}
	}
}
