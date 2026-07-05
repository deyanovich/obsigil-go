package obsigil

// Key handling (the key material of the Algorithm registry, spec §6.1, and
// the published manifest key of the Construction section, spec §5.2).

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// ManifestKey is the public 64-byte manifest key pinned by the spec (the
// published manifest key of the Construction section, §5.2).
// Public by design — it opens AND forges manifests. Every conformant
// implementation MUST use this value. Treat it as read-only.
var ManifestKey = mustHex(
	"381284633d02ea5f35df8596b5cc4218310060468e8b465455a415174ea6e966" +
		"a9f48eec4ba446ddfc8b78587895356f45a75a1ab7419454dd9f7aa8a95dbdd5")

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// GenerateKey returns a fresh mandate key as its canonical text form: 128
// lowercase hex digits (the Key format, spec §6.2) — the form to store as a
// secret (an environment variable) and pass as MintInput.MandateKey.
// GenerateKeyBytes is the raw-64-byte alternative.
func GenerateKey() (string, error) {
	k, err := GenerateKeyBytes()
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(k), nil
}

// GenerateKeyBytes returns a fresh 64-byte mandate key from the platform
// CSPRNG (the Key format, spec §6.2) — the raw-octet alternative to
// GenerateKey.
func GenerateKeyBytes() ([]byte, error) {
	k := make([]byte, 64)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// keyFromHex decodes a canonical mandate-key hex string: exactly 128 lowercase
// hex digits (the Key format, spec §6.2). Uppercase is rejected, not
// lowercased, and the key material is the decoded bytes, not the hex
// characters. A malformed key is a configuration error, distinct from a token
// rejection.
func keyFromHex(s string) ([]byte, error) {
	if len(s) != 128 || !isLowerHex(s) {
		return nil, errors.New("obsigil: mandate key must be 128 lowercase hexadecimal digits")
	}
	return hex.DecodeString(s)
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// assertMandateKey rejects a key that cannot be a mandate key: wrong length,
// the public manifest key (the key material of the Algorithm registry,
// spec §6.1), or an all-zero value. This is a configuration error, not
// a token rejection — surfaced descriptively, not uniformly.
func assertMandateKey(key []byte) error {
	if len(key) != 64 {
		return errors.New("obsigil: mandate key must be 64 bytes")
	}
	if bytes.Equal(key, ManifestKey) {
		return errors.New("obsigil: mandate key must not be the public manifest key")
	}
	// An all-zero key is never a CSPRNG output and signals operator
	// misconfiguration (a zeroed/placeholder secret); rejected for parity with
	// the reference implementations.
	var zero [64]byte
	if bytes.Equal(key, zero[:]) {
		return errors.New("obsigil: mandate key must not be all-zero")
	}
	return nil
}
