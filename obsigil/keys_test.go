package obsigil

// Key format (spec §6.2): hex is the default key representation, raw bytes the
// alternative, and a malformed key is a configuration error — never the
// uniform token rejection.

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

var kfKeyBytes = bytes.Repeat([]byte{0x2a}, 64)
var kfKeyHex = hex.EncodeToString(kfKeyBytes) // 128 lowercase hex digits

func TestGenerateKeyIsLowercaseHex(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k) != 128 || k != strings.ToLower(k) {
		t.Fatalf("generate_key must be 128 lowercase hex digits, got %q", k)
	}
	if _, err := hex.DecodeString(k); err != nil {
		t.Errorf("not hex: %v", err)
	}
	if kb, err := GenerateKeyBytes(); err != nil || len(kb) != 64 {
		t.Errorf("generate_key_bytes must be 64 bytes")
	}
}

func TestHexAndBytesMandateKeysAreEquivalent(t *testing.T) {
	tid := "019ed29a-378d-72f0-b462-4929cd2bfcad" // pin so the plaintext is fixed
	tokHex, err := Mint(MintInput{Clauses: map[string]any{}, MandateKey: kfKeyHex, Exp: 4_000_000_000, Tid: tid})
	if err != nil {
		t.Fatal(err)
	}
	tokBytes, err := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: kfKeyBytes, Exp: 4_000_000_000, Tid: tid})
	if err != nil {
		t.Fatal(err)
	}
	if tokHex != tokBytes {
		t.Fatal("the same key as hex or bytes must seal identically")
	}
	// A token minted under the hex key verifies under the bytes key and vice versa.
	if _, err := Clauses(tokHex, VerifyPolicy{KeysBytes: [][]byte{kfKeyBytes}, Now: 1}); err != nil {
		t.Errorf("verify with bytes key: %v", err)
	}
	if _, err := Clauses(tokBytes, VerifyPolicy{Keys: []string{kfKeyHex}, Now: 1}); err != nil {
		t.Errorf("verify with hex key: %v", err)
	}
}

func TestUppercaseHexKeyIsConfigErrorNotUniform(t *testing.T) {
	// Uppercase is not canonical (§6.2): a descriptive config error, never the
	// uniform *Error a bearer sees.
	if _, err := Mint(MintInput{Clauses: map[string]any{}, MandateKey: strings.ToUpper(kfKeyHex), Exp: 1}); err == nil {
		t.Fatal("uppercase key must be rejected")
	} else if _, isUniform := err.(*Error); isUniform {
		t.Fatal("must be a config error, not the uniform *Error")
	}

	tok, err := Mint(MintInput{Clauses: map[string]any{}, MandateKey: kfKeyHex, Exp: 4_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Clauses(tok, VerifyPolicy{Keys: []string{strings.ToUpper(kfKeyHex)}, Now: 1}); err == nil {
		t.Fatal("uppercase verify key must be rejected")
	} else if _, isUniform := err.(*Error); isUniform {
		t.Fatal("must be a config error, not the uniform *Error")
	}
}

func TestMalformedHexKeysRejected(t *testing.T) {
	for _, bad := range []string{
		strings.Repeat("2a", 10), // too short
		strings.Repeat("zz", 64), // non-hex
		"abc",                    // odd length
		strings.Repeat("2a", 65), // too long
	} {
		if _, err := Mint(MintInput{Clauses: map[string]any{}, MandateKey: bad, Exp: 1}); err == nil {
			t.Errorf("bad key %q must be rejected", bad)
		}
	}
}

func TestManifestKeyAsHexRejected(t *testing.T) {
	if _, err := Mint(MintInput{Clauses: map[string]any{}, MandateKey: hex.EncodeToString(ManifestKey), Exp: 1}); err == nil {
		t.Fatal("the public manifest key must not be accepted as a mandate key")
	}
}

func TestBothKeyFieldsSetIsError(t *testing.T) {
	if _, err := Mint(MintInput{Clauses: map[string]any{}, MandateKey: kfKeyHex, MandateKeyBytes: kfKeyBytes, Exp: 1}); err == nil {
		t.Fatal("setting both MandateKey and MandateKeyBytes must error")
	}
}

func TestAllZeroKeyRejected(t *testing.T) {
	// An all-zero key is rejected (bytes and hex) as a configuration error,
	// for parity with the reference implementations.
	if _, err := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: make([]byte, 64), Exp: 1}); err == nil {
		t.Fatal("all-zero mandate key must be rejected")
	}
	if _, err := Mint(MintInput{Clauses: map[string]any{}, MandateKey: strings.Repeat("00", 64), Exp: 1}); err == nil {
		t.Fatal("all-zero hex mandate key must be rejected")
	}
}
