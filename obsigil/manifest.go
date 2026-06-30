package obsigil

// The front-end / advisory side (the Audiences section §9, the iss reserved
// field §8.6): open the keyless manifest
// for display, and forward the mandate to the backend.

// Claims opens the manifest and returns its fields for display — keyless and
// advisory (the manifest-is-non-authoritative rule of the Security
// Considerations, §16.7). Reserved names (iss, and an advisory exp) surface by name;
// every other name is opaque application data. Returns ok=false when there is
// nothing trustworthy to display: no manifest, malformed token, bad encoding,
// authentication failure, an unsupported algorithm, non-canonical CBOR, or a
// manifest missing its required iss (the iss reserved field, spec §8.6). Never an oracle.
func Claims(token string) (map[string]any, bool) {
	plain, ok := authenticateManifest(token)
	if !ok {
		return nil, false
	}
	return decodeManifest(plain)
}

// ManifestPlaintext authenticates the manifest under the public ManifestKey
// and returns its raw decrypted octets — no CBOR decode. The diagnostic
// counterpart of Claims; ok=false on the same authentication/structural
// failures. Never an oracle.
func ManifestPlaintext(token string) ([]byte, bool) {
	return authenticateManifest(token)
}

// authenticateManifest parses, bounds, and decrypts a token's manifest half
// under the public ManifestKey, returning its raw plaintext octets (no CBOR
// decode). Shared by Claims and ManifestPlaintext.
func authenticateManifest(token string) ([]byte, bool) {
	parsed, reason := parseToken(token)
	if reason != "" || parsed.manifest == nil {
		return nil, false
	}
	alg := parsed.manifest.algCode
	if alg != "0" && alg != "1" {
		return nil, false
	}
	if len(parsed.manifest.text) > defaultMaxDecodedBytes*2+8 {
		return nil, false
	}
	sealed, ok := decodeText(parsed.manifest.text, parsed.encoding)
	if !ok || len(sealed) < minHalfBytes || len(sealed) > defaultMaxDecodedBytes {
		return nil, false
	}
	plain, ok := open(sealed, ManifestKey, alg)
	if !ok || len(plain) < minHalfBytes-16 {
		return nil, false
	}
	return plain, true
}

// Mandate returns the manifest-absent ".0mandate" form to send to the
// backend (the Audiences section, spec §9). Pure string work; ok=false if the token carries no
// mandate half or is malformed.
func Mandate(token string) (string, bool) {
	parsed, reason := parseToken(token)
	if reason != "" || parsed.mandate == nil {
		return "", false
	}
	return string(parsed.separator) + parsed.mandatePart, true
}

// Manifest returns the encoded manifest half as a standalone "manifest0."
// token — the mirror of Mandate, suitable for handing to Claims. Pure string
// work; ok=false if the token carries no manifest half or is malformed.
func Manifest(token string) (string, bool) {
	parsed, reason := parseToken(token)
	if reason != "" || parsed.manifest == nil {
		return "", false
	}
	return parsed.manifest.text + parsed.manifest.algCode + string(parsed.separator), true
}

// AuthorizationHeader returns the Authorization header value carrying the
// mandate, e.g. "Bearer .0mandate". The scheme defaults to "Bearer"; pass an
// empty string for the bare token. ok=false when Mandate is unavailable.
func AuthorizationHeader(token string, scheme ...string) (string, bool) {
	s := "Bearer"
	if len(scheme) > 0 {
		s = scheme[0]
	}
	m, ok := Mandate(token)
	if !ok {
		return "", false
	}
	if s == "" {
		return m, true
	}
	return s + " " + m, true
}
