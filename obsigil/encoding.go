package obsigil

// Strict, canonical text codecs (the Token structure section, spec §4).
// base64.RawURLEncoding.Strict() already enforces the Token structure b64
// rules — no padding, no out-of-alphabet
// characters, impossible 1-mod-4 length, and zero unused trailing bits. For
// hex we add a lowercase-only check on top of the stdlib decoder (which is
// otherwise case-insensitive).

import (
	"encoding/base64"
	"encoding/hex"
)

var b64url = base64.RawURLEncoding.Strict()

func decodeB64url(s string) ([]byte, bool) {
	b, err := b64url.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

func encodeB64url(b []byte) string {
	return b64url.EncodeToString(b)
}

func decodeHex(s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, false // canonical lowercase only
		}
	}
	b, err := hex.DecodeString(s) // also rejects odd length
	if err != nil {
		return nil, false
	}
	return b, true
}

func encodeHex(b []byte) string {
	return hex.EncodeToString(b)
}

func decodeText(s, encoding string) ([]byte, bool) {
	if encoding == "b64" {
		return decodeB64url(s)
	}
	return decodeHex(s)
}

func encodeText(b []byte, encoding string) string {
	if encoding == "b64" {
		return encodeB64url(b)
	}
	return encodeHex(b)
}
