package totp

import (
	"testing"
	"time"
)

// RFC 6238 Appendix B test vectors (8 digits).
func TestRFC6238Vectors(t *testing.T) {
	secrets := map[string][]byte{
		"SHA1":   []byte("12345678901234567890"),
		"SHA256": []byte("12345678901234567890123456789012"),
		"SHA512": []byte("1234567890123456789012345678901234567890123456789012345678901234"),
	}
	cases := []struct {
		unix int64
		alg  string
		want string
	}{
		{59, "SHA1", "94287082"}, {59, "SHA256", "46119246"}, {59, "SHA512", "90693936"},
		{1111111109, "SHA1", "07081804"}, {1111111109, "SHA256", "68084774"}, {1111111109, "SHA512", "25091201"},
		{1234567890, "SHA1", "89005924"}, {1234567890, "SHA256", "91819424"}, {1234567890, "SHA512", "93441116"},
		{2000000000, "SHA1", "69279037"}, {2000000000, "SHA256", "90698825"}, {2000000000, "SHA512", "38618901"},
	}
	for _, c := range cases {
		p := Params{Alg: c.alg, Len: 8, Period: 30, Enc: "RFC"}
		got, err := Generate(secrets[c.alg], p, Step(time.Unix(c.unix, 0), 30))
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s @%d: got %s want %s", c.alg, c.unix, got, c.want)
		}
	}
}

// Cross-implementation vectors. The Android unit test (TotpTest.kt) checks
// the exact same values — keep them in sync with docs/PROTOCOL.md.
var crossVectors = []struct {
	secretB32 string
	p         Params
	step      int64
	want      string
}{
	{"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", Params{"SHA256", 10, 30, "C32"}, 1, "W916A5V4BW"},
	{"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", Params{"SHA256", 10, 30, "C32"}, 58823529, "9TCEFCCN6B"},
	{"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Params{"SHA1", 8, 30, "DEC"}, 58823529, "55277073"},
	{"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA", Params{"SHA512", 16, 60, "C32"}, 29411764, "7D0EVASQWAV9ZRZE"},
}

func TestCrossVectorsStable(t *testing.T) {
	for i, v := range crossVectors {
		secret, err := DecodeSecret(v.secretB32)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Generate(secret, v.p, v.step)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != v.p.Len {
			t.Fatalf("vector %d: len %d", i, len(got))
		}
		t.Logf("vector %d: %s/%d/%s step=%d -> %s", i, v.p.Alg, v.p.Len, v.p.Enc, v.step, got)
		if v.want != "" && got != v.want {
			t.Errorf("vector %d: got %s want %s", i, got, v.want)
		}
	}
}

func TestVerifySkewAndNormalize(t *testing.T) {
	secret, _ := NewSecret("SHA256")
	p := DefaultParams
	now := time.Unix(1_765_370_000, 0)
	cur := Step(now, p.Period)

	prev, _ := Generate(secret, p, cur-1)
	step, off, ok := Verify(secret, p, prev, now, 1)
	if !ok || off != -1 || step != cur-1 {
		t.Fatalf("prev step: ok=%v off=%d step=%d", ok, off, step)
	}
	far, _ := Generate(secret, p, cur+2)
	if _, _, ok := Verify(secret, p, far, now, 1); ok {
		t.Fatal("step+2 must be rejected with skew 1")
	}
	code, _ := Generate(secret, p, cur)
	// lower-case + dashes + O/I/L confusion must still verify
	messy := ""
	for i, r := range code {
		c := string(r)
		switch c {
		case "0":
			c = "o"
		case "1":
			c = "l"
		}
		if i == 5 {
			messy += "-"
		}
		messy += c
	}
	if _, _, ok := Verify(secret, p, messy, now, 0); !ok {
		t.Fatalf("normalized code %q (from %s) should verify", messy, code)
	}
	if _, _, ok := Verify(secret, p, "AAAAAAAAAA", now, 1); ok {
		t.Fatal("garbage must not verify")
	}
}

func TestValidate(t *testing.T) {
	bad := []Params{
		{"MD5", 10, 30, "C32"}, {"SHA256", 5, 30, "C32"}, {"SHA256", 25, 30, "C32"},
		{"SHA256", 9, 30, "RFC"}, {"SHA256", 10, 10, "C32"}, {"SHA256", 10, 30, "B64"},
	}
	for _, p := range bad {
		if p.Validate() == nil {
			t.Errorf("%+v should be invalid", p)
		}
	}
	if err := DefaultParams.Validate(); err != nil {
		t.Fatal(err)
	}
}
