package envelope_test

import (
	"encoding/hex"
	"testing"

	"github.com/latentflux-ai/getverify-verify/internal/envelope"
)

func TestRFC8785(t *testing.T) {
	// RFC 8785 section 3.2.2 example, independent of our receipt generator.
	raw := []byte(`{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/","literals":[null,true,false]}`)
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`
	got, err := envelope.Canonicalize(raw)
	if err != nil || string(got) != want {
		t.Fatalf("canonical = %s, error = %v", got, err)
	}
}

func TestRFC8032(t *testing.T) {
	// RFC 8032 section 7.1 tests 1 and 2: public keys and signatures only.
	for _, v := range [][3]string{
		{"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
		{"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
	} {
		decode := func(s string) []byte {
			b, err := hex.DecodeString(s)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		key, msg, sig := decode(v[0]), decode(v[1]), decode(v[2])
		if !envelope.VerifySignature(key, msg, sig) {
			t.Fatal("standard signature rejected")
		}
		sig[0] ^= 1
		if envelope.VerifySignature(key, msg, sig) {
			t.Fatal("tampered signature accepted")
		}
		if envelope.VerifySignature(key[:1], msg, sig) {
			t.Fatal("short key accepted")
		}
	}
}
