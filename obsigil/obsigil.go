// Package obsigil implements the obsigil mandate-token format: a JWT-like
// token split into a public manifest and an encrypted mandate, each an
// authenticated, deterministically-sealed ciphertext (AES-SIV or
// AES-GCM-SIV) in compact text.
//
//	key, _ := obsigil.GenerateKey()                                    // 128-char hex
//	token, _ := obsigil.Mint(obsigil.MintInput{
//	    Clauses:    map[string]any{"role": "admin"},
//	    MandateKey: key,                                               // hex (or MandateKeyBytes)
//	    Exp:        4_000_000_000,
//	    Aud:        []string{"api"},
//	    Manifest:   &obsigil.ManifestSpec{Iss: "auth.example"},
//	})
//	claims, _ := obsigil.Claims(token)                                  // advisory
//	clauses, err := obsigil.Clauses(token, obsigil.VerifyPolicy{        // authoritative
//	    Keys: []string{key}, Audience: "api"})
//
// Both the verified mandate clauses and the opened manifest claims are
// returned as a bare map[string]any: reserved fields surface under their
// conventional names (exp, tid, iss, sub, aud), every other name is opaque
// application data. Use the typed accessors (Exp, Tid, IssuedAt, Sub, Iss,
// Aud) for comma-ok extraction of the reserved fields.
package obsigil

// minHalfBytes is the lowest legal decoded half length (the 17-byte floor of
// the Algorithm registry's sealing parameters and output layout, spec §6.2): the
// AEAD's 16-byte floor plus at least one byte of CBOR (the empty map 0xa0).
const minHalfBytes = 17

var reserved = map[string]bool{"exp": true, "tid": true, "iss": true, "aud": true, "sub": true}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
