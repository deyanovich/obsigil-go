package obsigil

import (
	"errors"
	"testing"
)

func fillKey(b byte) []byte {
	k := make([]byte, 64)
	for i := range k {
		k[i] = b
	}
	return k
}

var rtKey = fillKey(0x2a)

func TestFullRoundTrip(t *testing.T) {
	token, err := Mint(MintInput{
		Clauses:         map[string]any{"role": "admin"},
		MandateKeyBytes: rtKey,
		Exp:             4_000_000_000,
		Aud:             []string{"api"},
		Sub:             "u42",
		Manifest:        &ManifestSpec{Iss: "auth.example", Claims: map[string]any{"theme": "dark"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, ok := Claims(token)
	if !ok || claims["iss"] != "auth.example" || claims["theme"] != "dark" {
		t.Errorf("manifest: %v ok=%v", claims, ok)
	}
	clauses, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{rtKey}, Audience: "api", Now: 1_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if clauses["role"] != "admin" || clauses["sub"] != "u42" {
		t.Errorf("clauses: %v", clauses)
	}
	if clauses["exp"].(int64) != 4_000_000_000 {
		t.Errorf("exp: %v", clauses["exp"])
	}
	if !IsUUIDv7(clauses["tid"].(string)) {
		t.Errorf("tid: %v", clauses["tid"])
	}
}

func TestForwardAndHeader(t *testing.T) {
	token, _ := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: rtKey, Exp: 4_000_000_000, Manifest: &ManifestSpec{Iss: "auth.example"}})
	fwd, ok := Mandate(token)
	if !ok || fwd[0] != '.' {
		t.Errorf("forward: %q", fwd)
	}
	if _, err := Clauses(fwd, VerifyPolicy{KeysBytes: [][]byte{rtKey}, Now: 1_000_000_000}); err != nil {
		t.Errorf("forwarded form should verify: %v", err)
	}
	if h, _ := AuthorizationHeader(token); h[:8] != "Bearer ." {
		t.Errorf("header: %q", h)
	}
}

func TestTrialDecryption(t *testing.T) {
	token, _ := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: rtKey, Exp: 4_000_000_000})
	if _, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{fillKey(7), rtKey}, Now: 1_000_000_000}); err != nil {
		t.Errorf("trial decryption: %v", err)
	}
}

func TestUniformRejections(t *testing.T) {
	token, _ := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: rtKey, Exp: 4_000_000_000, Aud: []string{"api"}})
	var reasons []Reason
	onReject := func(r Reason) { reasons = append(reasons, r) }
	cases := []VerifyPolicy{
		{KeysBytes: [][]byte{rtKey}, Audience: "api", Now: 5_000_000_000, OnReject: onReject},
		{KeysBytes: [][]byte{rtKey}, Audience: "other", Now: 1_000_000_000, OnReject: onReject},
		{KeysBytes: [][]byte{rtKey}, Now: 1_000_000_000, OnReject: onReject},
		{KeysBytes: [][]byte{fillKey(7)}, Now: 1_000_000_000, OnReject: onReject},
	}
	for _, p := range cases {
		if _, err := Clauses(token, p); err == nil {
			t.Error("expected rejection")
		}
	}
	if _, err := Clauses("garbage", VerifyPolicy{KeysBytes: [][]byte{rtKey}, Now: 1_000_000_000, OnReject: onReject}); err == nil {
		t.Error("expected malformed rejection")
	}
	want := []Reason{ReasonExpired, ReasonAudienceMismatch, ReasonAudienceMismatch, ReasonAuthFailed, ReasonMalformed}
	if len(reasons) != len(want) {
		t.Fatalf("reasons: %v", reasons)
	}
	for i := range want {
		if reasons[i] != want[i] {
			t.Errorf("reason %d: got %s want %s", i, reasons[i], want[i])
		}
	}

	_, err := Clauses("garbage", VerifyPolicy{KeysBytes: [][]byte{rtKey}, Now: 1})
	if err.Error() != "obsigil: token rejected" {
		t.Errorf("uniform error string: %q", err.Error())
	}
	var oerr *Error
	if !errors.As(err, &oerr) || oerr.Reason() != ReasonMalformed {
		t.Errorf("reason via errors.As: %v", err)
	}
}

func TestConfigErrors(t *testing.T) {
	if _, err := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: ManifestKey, Exp: 4_000_000_000}); err == nil {
		t.Error("manifest key should be rejected as a mandate key")
	}
	if _, err := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: rtKey, Exp: 4_000_000_000, Tid: "not-a-uuid"}); err == nil {
		t.Error("non-UUIDv7 tid should be rejected")
	}
}

func TestUUIDHelpers(t *testing.T) {
	tid := uuidV7At(1_700_000_000_000)
	if !IsUUIDv7(tid) {
		t.Errorf("not a v7: %s", tid)
	}
	if UUIDv7Time(tid) != 1_700_000_000 {
		t.Errorf("time: %d", UUIDv7Time(tid))
	}
	if k, err := GenerateKey(); err != nil || len(k) != 128 {
		t.Error("GenerateKey") // 128 lowercase hex digits (§6.2)
	}
	if k, err := GenerateKeyBytes(); err != nil || len(k) != 64 {
		t.Error("GenerateKeyBytes")
	}
}

func TestManifestAndDiagnostics(t *testing.T) {
	tid := uuidV7At(1_700_000_000_000) // embedded issue time 1_700_000_000
	token, err := Mint(MintInput{
		Clauses:         map[string]any{"role": "admin"},
		MandateKeyBytes: rtKey,
		Exp:             4_000_000_000,
		Tid:             tid,
		Aud:             []string{"api", "billing"},
		Sub:             "u42",
		Iss:             "auth.example",
		Manifest:        &ManifestSpec{Iss: "auth.example", Claims: map[string]any{"theme": "dark"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Manifest mirrors Mandate: a standalone "manifest0." token Claims reads.
	mfTok, ok := Manifest(token)
	if !ok || mfTok[len(mfTok)-1] != '.' {
		t.Fatalf("Manifest: %q ok=%v", mfTok, ok)
	}
	claims, ok := Claims(mfTok)
	if !ok || claims["iss"] != "auth.example" || claims["theme"] != "dark" {
		t.Errorf("Claims(Manifest): %v ok=%v", claims, ok)
	}

	// Raw-octet diagnostic reads: both halves decrypt to a CBOR map (0xa_).
	if pt, ok := ManifestPlaintext(token); !ok || pt[0]&0xe0 != 0xa0 {
		t.Errorf("ManifestPlaintext: %x ok=%v", pt, ok)
	}
	if pt, err := MandatePlaintext(token, VerifyPolicy{KeysBytes: [][]byte{rtKey}}); err != nil || pt[0]&0xe0 != 0xa0 {
		t.Errorf("MandatePlaintext: err=%v", err)
	}
	if _, err := MandatePlaintext(token, VerifyPolicy{KeysBytes: [][]byte{fillKey(9)}}); err == nil {
		t.Error("MandatePlaintext should reject a wrong key")
	}

	// Reserved accessors over verified clauses.
	clauses, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{rtKey}, Audience: "api", Now: 1_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if e, ok := Exp(clauses); !ok || e != 4_000_000_000 {
		t.Errorf("Exp: %d ok=%v", e, ok)
	}
	if g, ok := Tid(clauses); !ok || g != tid {
		t.Errorf("Tid: %q ok=%v", g, ok)
	}
	if iat, ok := IssuedAt(clauses); !ok || iat != 1_700_000_000 {
		t.Errorf("IssuedAt: %d ok=%v", iat, ok)
	}
	if s, ok := Sub(clauses); !ok || s != "u42" {
		t.Errorf("Sub: %q ok=%v", s, ok)
	}
	if is, ok := Iss(clauses); !ok || is != "auth.example" {
		t.Errorf("Iss: %q ok=%v", is, ok)
	}
	if a, ok := Aud(clauses); !ok || len(a) != 2 || a[0] != "api" || a[1] != "billing" {
		t.Errorf("Aud: %v ok=%v", a, ok)
	}
	// Absent reserved field -> comma-ok false.
	if _, ok := Sub(map[string]any{}); ok {
		t.Error("Sub on empty map should be false")
	}
}

func TestClausesUncheckedSkipsPolicy(t *testing.T) {
	// An expired token: Clauses rejects it, ClausesUnchecked still returns the
	// clauses (the diagnostic tier skips the exp/aud/tid policy checks).
	token, _ := Mint(MintInput{Clauses: map[string]any{"role": "admin"}, MandateKeyBytes: rtKey, Exp: 1000})
	if _, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{rtKey}, Now: 2_000_000_000}); err == nil {
		t.Error("Clauses should reject an expired token")
	}
	clauses, err := ClausesUnchecked(token, VerifyPolicy{KeysBytes: [][]byte{rtKey}, Now: 2_000_000_000})
	if err != nil {
		t.Fatalf("ClausesUnchecked should ignore expiry: %v", err)
	}
	if clauses["role"] != "admin" || clauses["exp"].(int64) != 1000 {
		t.Errorf("ClausesUnchecked clauses: %v", clauses)
	}
	// It still rejects a wrong key (authentication is not a policy check).
	if _, err := ClausesUnchecked(token, VerifyPolicy{KeysBytes: [][]byte{fillKey(9)}}); err == nil {
		t.Error("ClausesUnchecked should reject a wrong key")
	}
}
