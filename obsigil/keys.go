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

// GenerateKey returns a fresh 64-byte mandate key from the platform
// CSPRNG (the key material of the Algorithm registry, spec §6.1).
func GenerateKey() ([]byte, error) {
	k := make([]byte, 64)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// assertMandateKey rejects a key that cannot be a mandate key: wrong length,
// or the public manifest key (the key material of the Algorithm registry,
// spec §6.1). This is a configuration error, not
// a token rejection — surfaced descriptively, not uniformly.
func assertMandateKey(key []byte) error {
	if len(key) != 64 {
		return errors.New("obsigil: mandate key must be 64 bytes")
	}
	if bytes.Equal(key, ManifestKey) {
		return errors.New("obsigil: mandate key must not be the public manifest key")
	}
	return nil
}
