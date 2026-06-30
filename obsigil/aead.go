package obsigil

// Deterministic AEAD seal/open (the Algorithm registry, spec §6). No random
// nonce, no associated data (the key material §6.1 and the sealing parameters
// and output layout §6.2 of the Algorithm registry):
//
//   Code 0 (AES-SIV, RFC 5297): the full 64-byte master is the AES-256-SIV
//     key; sealed with a zero-element associated-data vector (miscreant's
//     Seal with no AD items). Layout synthetic-IV(16) || ciphertext.
//   Code 1 (AES-GCM-SIV, RFC 8452): the 32-byte key is
//     HKDF-Expand(master, "gcmsiv", 32) over HMAC-SHA-256 (Expand only);
//     sealed with a fixed all-zero 12-byte nonce. Layout ct || tag(16).
//
// All crypto-library usage is isolated to this file. AES-SIV comes from
// miscreant.go and AES-GCM-SIV from agl/gcmsiv — the same primitives
// oboron-go uses; obsigil applies its own HKDF derivation for code 1.

import (
	"crypto/sha256"
	"fmt"
	"io"

	"github.com/agl/gcmsiv"
	miscreant "github.com/miscreant/miscreant.go"
	"golang.org/x/crypto/hkdf"
)

// gcmsivKey derives the 32-byte AES-256-GCM-SIV key from a 64-byte master
// via HKDF-Expand only (no Extract), PRK = master, info = "gcmsiv" (the key
// material of the Algorithm registry, §6.1).
func gcmsivKey(master []byte) ([]byte, error) {
	r := hkdf.Expand(sha256.New, master, []byte("gcmsiv"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// seal a half's plaintext under a 64-byte master with the AEAD named by alg.
func seal(plaintext, master []byte, alg string) ([]byte, error) {
	switch alg {
	case "0":
		c, err := miscreant.NewAESCMACSIV(master)
		if err != nil {
			return nil, err
		}
		return c.Seal(nil, plaintext) // zero-element AD vector (the sealing parameters of the Algorithm registry, spec §6.2)
	case "1":
		key, err := gcmsivKey(master)
		if err != nil {
			return nil, err
		}
		c, err := gcmsiv.NewGCMSIV(key)
		if err != nil {
			return nil, err
		}
		nonce := make([]byte, c.NonceSize()) // fixed all-zero 12-byte nonce
		return c.Seal(nil, nonce, plaintext, nil), nil
	}
	return nil, fmt.Errorf("obsigil: unsupported algorithm code %q", alg)
}

// open a sealed half under a 64-byte master. ok is false on authentication
// failure or an algorithm code this build does not implement.
func open(sealed, master []byte, alg string) (plaintext []byte, ok bool) {
	switch alg {
	case "0":
		c, err := miscreant.NewAESCMACSIV(master)
		if err != nil {
			return nil, false
		}
		pt, err := c.Open(nil, sealed)
		if err != nil {
			return nil, false
		}
		return pt, true
	case "1":
		key, err := gcmsivKey(master)
		if err != nil {
			return nil, false
		}
		c, err := gcmsiv.NewGCMSIV(key)
		if err != nil {
			return nil, false
		}
		nonce := make([]byte, c.NonceSize())
		pt, err := c.Open(nil, nonce, sealed, nil)
		if err != nil {
			return nil, false
		}
		return pt, true
	}
	return nil, false
}
