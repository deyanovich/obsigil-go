package obsigil

// Verifying — the authoritative backend side (the Audiences section §9, the
// Security Considerations §16, the Reserved fields section §8). Every
// rejection collapses to one opaque *Error; the granular cause goes to
// VerifyPolicy.OnReject for internal logging only (the uniform-failure rule
// of the Security Considerations, spec §16.6).

import (
	"errors"
	"time"
)

// Reason is the internal cause of a rejection — for server-side logging via
// VerifyPolicy.OnReject ONLY. A verifier MUST NOT signal why a token was
// rejected to the bearer (the uniform-failure rule of the Security
// Considerations, spec §16.6).
type Reason string

const (
	ReasonMalformed        Reason = "malformed"
	ReasonUnsupported      Reason = "unsupported"
	ReasonAuthFailed       Reason = "auth-failed"
	ReasonEmptyMandate     Reason = "empty-mandate"
	ReasonBadTid           Reason = "bad-tid"
	ReasonMissingClause    Reason = "missing-clause"
	ReasonExpired          Reason = "expired"
	ReasonAudienceMismatch Reason = "audience-mismatch"
	ReasonNonCanonical     Reason = "non-canonical"
	ReasonBadType          Reason = "bad-type"
	ReasonUnknownKey       Reason = "unknown-key"
)

// defaultMaxDecodedBytes bounds a decoded half when VerifyPolicy.MaxDecodedBytes
// is unset (the limits-and-robustness rule of the Security Considerations,
// spec §16.10): a generous ceiling that admits any realistic mandate
// while refusing an attacker-supplied oversize half before trial decryption.
const defaultMaxDecodedBytes = 64 * 1024

// maxLeewaySeconds is the hard ceiling on clock-skew leeway (the
// limits-and-robustness rule of the Security Considerations, spec §16.10): a
// larger configured value is clamped down to it.
const maxLeewaySeconds = 60

// Error is the single, opaque failure Verify returns on any rejection. Its
// Error() string is uniform across every cause (the uniform-failure rule of
// the Security Considerations, spec §16.6); the granular
// Reason is available via Reason() for internal logging only.
type Error struct{ reason Reason }

func (e *Error) Error() string  { return "obsigil: token rejected" }
func (e *Error) Reason() Reason { return e.reason }

// VerifyPolicy configures verification. Keys are candidate mandate keys as
// canonical hex strings (the default form, the Key format §6.2); KeysBytes are
// candidate keys as raw bytes (the alternative). The candidate set is their
// union, tried in order (trial decryption, the key-selection rule of the
// Security Considerations, §16.5). Now is seconds since the epoch; 0 means use
// the current time.
type VerifyPolicy struct {
	Keys          []string
	KeysBytes     [][]byte
	Audience      string
	LeewaySeconds int64
	Now           int64
	// MaxDecodedBytes caps a decoded half's length, enforced before any trial
	// decryption (the limits-and-robustness rule of the Security
	// Considerations, spec §16.10). 0 uses defaultMaxDecodedBytes (64 KiB).
	MaxDecodedBytes int64
	OnReject        func(Reason)
}

// resolveKeys builds the candidate mandate-key list from the policy: each hex
// string in Keys (the default form, the Key format §6.2) decoded, plus each raw
// key in KeysBytes (the alternative). Every candidate is validated; a malformed
// key is a configuration error — descriptive, not the uniform token rejection.
// At least one candidate is required. Shared by every mandate-side read.
func resolveKeys(p VerifyPolicy) ([][]byte, error) {
	keys := make([][]byte, 0, len(p.Keys)+len(p.KeysBytes))
	for _, h := range p.Keys {
		k, err := keyFromHex(h)
		if err != nil {
			return nil, err
		}
		if err := assertMandateKey(k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	for _, k := range p.KeysBytes {
		if err := assertMandateKey(k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("obsigil: at least one mandate key is required")
	}
	return keys, nil
}

// Clauses verifies a token's mandate and returns its clauses, or a uniform
// *Error. Accepts a full token or the forwarded ".0mandate" form; the
// manifest is never parsed or trusted. Reserved names (exp, tid, iss, sub,
// aud) carry fixed meaning and surface by name; every other name is opaque
// application data. tid is the canonical UUIDv7 string and exp is normalized
// to int64. The granular Reason goes to VerifyPolicy.OnReject for internal
// logging only — never the bearer (the uniform-failure rule of the Security
// Considerations, spec §16.6).
func Clauses(token string, policy VerifyPolicy) (map[string]any, error) {
	keys, err := resolveKeys(policy)
	if err != nil {
		return nil, err // configuration error — descriptive, not uniform
	}
	clauses, reason := verifyInner(token, keys, policy)
	if reason == "" {
		return clauses, nil
	}
	if policy.OnReject != nil {
		policy.OnReject(reason)
	}
	return nil, &Error{reason: reason}
}

// ClausesUnchecked is the diagnostic tier of Clauses: it authenticates the
// mandate and canonically decodes its CBOR, but SKIPS the policy value-checks
// (exp expiry, aud membership, tid well-formedness). It STILL rejects a wrong
// key, a non-canonical encoding, an unknown negative key, or a wrong-typed
// reserved field — i.e. everything that makes the bytes themselves
// inadmissible, only not the time/audience/identity policy. Uses only
// policy.Keys. For inspection and debugging; never trust its output for
// authorization.
func ClausesUnchecked(token string, policy VerifyPolicy) (map[string]any, error) {
	keys, err := resolveKeys(policy)
	if err != nil {
		return nil, err
	}
	plain, reason := authenticateMandate(token, keys, policy)
	var fields map[string]any
	if reason == "" {
		fields, reason = decodeMandate(plain)
	}
	if reason == "" {
		return fields, nil
	}
	if policy.OnReject != nil {
		policy.OnReject(reason)
	}
	return nil, &Error{reason: reason}
}

// MandatePlaintext authenticates the mandate and returns its raw decrypted
// octets — no CBOR decode, no policy check. The deepest diagnostic read:
// rejects only a malformed token, an unsupported algorithm, an oversize half,
// or a wrong key (authentication failure). Uses only policy.Keys.
func MandatePlaintext(token string, policy VerifyPolicy) ([]byte, error) {
	keys, err := resolveKeys(policy)
	if err != nil {
		return nil, err
	}
	plain, reason := authenticateMandate(token, keys, policy)
	if reason == "" {
		return plain, nil
	}
	if policy.OnReject != nil {
		policy.OnReject(reason)
	}
	return nil, &Error{reason: reason}
}

// authenticateMandate parses, bounds, and trial-decrypts a token's mandate
// half, returning its raw plaintext octets (no CBOR decode, no policy check).
// Shared by Clauses and the diagnostic reads.
func authenticateMandate(token string, keys [][]byte, p VerifyPolicy) ([]byte, Reason) {
	parsed, parseReason := parseToken(token)
	if parseReason != "" {
		return nil, ReasonMalformed
	}
	if parsed.mandate == nil {
		return nil, ReasonEmptyMandate
	}
	alg := parsed.mandate.algCode
	if alg != "0" && alg != "1" {
		return nil, ReasonUnsupported
	}
	maxLen := p.MaxDecodedBytes
	if maxLen <= 0 {
		maxLen = defaultMaxDecodedBytes
	}
	// Bound the half before any decode or trial decryption (the
	// limits-and-robustness rule of the Security Considerations, spec §16.10): a
	// cheap encoded-length guard first (hex is densest at 2 chars/byte), then
	// the decoded length exactly, so an oversize token cannot force repeated
	// per-key AEAD work and the bound is not itself an oracle.
	if int64(len(parsed.mandate.text)) > maxLen*2+8 {
		return nil, ReasonMalformed
	}
	sealed, ok := decodeText(parsed.mandate.text, parsed.encoding)
	if !ok || len(sealed) < minHalfBytes || int64(len(sealed)) > maxLen {
		return nil, ReasonMalformed
	}
	for _, k := range keys {
		if pt, okOpen := open(sealed, k, alg); okOpen {
			return pt, ""
		}
	}
	return nil, ReasonAuthFailed
}

func verifyInner(token string, keys [][]byte, p VerifyPolicy) (map[string]any, Reason) {
	plain, reason := authenticateMandate(token, keys, p)
	if reason != "" {
		return nil, reason
	}
	fields, dreason := decodeMandate(plain)
	if dreason != "" {
		return nil, dreason
	}
	tid, ok := fields["tid"].(string)
	if !ok || !IsUUIDv7(tid) {
		return nil, ReasonBadTid
	}

	exp, ok := toInt64(fields["exp"])
	if !ok {
		return nil, ReasonMissingClause
	}
	fields["exp"] = exp

	now := p.Now
	if now == 0 {
		now = time.Now().Unix()
	}
	// Clock-skew leeway is bounded by a small fixed maximum (the
	// limits-and-robustness rule of the Security Considerations, spec §16.10): an
	// over-large value is clamped so it cannot silently extend a token past
	// its expiry.
	leeway := p.LeewaySeconds
	if leeway > maxLeewaySeconds {
		leeway = maxLeewaySeconds
	}
	if leeway < 0 {
		leeway = 0
	}
	if now >= exp+leeway {
		return nil, ReasonExpired
	}

	if audv, has := fields["aud"]; has {
		arr, isArr := audv.([]any)
		if !isArr || len(arr) == 0 {
			return nil, ReasonAudienceMismatch
		}
		match := false
		for _, a := range arr {
			if s, isStr := a.(string); isStr && s == p.Audience {
				match = true
				break
			}
		}
		if p.Audience == "" || !match {
			return nil, ReasonAudienceMismatch
		}
	}

	return fields, ""
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		return int64(n), true
	case int:
		return int64(n), true
	default:
		return 0, false
	}
}

// Reserved-field accessors over a decoded clauses/claims map (the map[string]any
// returned by Clauses, ClausesUnchecked, or Claims). Each surfaces one reserved
// field in its idiomatic Go type with the comma-ok form: ok is false when the
// field is absent or carries an unexpected type.

// Exp returns the expiry as seconds since the epoch (the exp reserved field, spec §8.3).
func Exp(m map[string]any) (int64, bool) {
	return toInt64(m["exp"])
}

// Tid returns the canonical UUIDv7 token id (the tid reserved field, spec §8.2).
func Tid(m map[string]any) (string, bool) {
	s, ok := m["tid"].(string)
	return s, ok
}

// IssuedAt returns the issue time (NumericDate seconds) derived from the tid's
// embedded UUIDv7 millisecond timestamp (the tid reserved field, spec §8.2). ok is false when there is
// no well-formed tid to derive it from.
func IssuedAt(m map[string]any) (int64, bool) {
	tid, ok := Tid(m)
	if !ok || !IsUUIDv7(tid) {
		return 0, false
	}
	return UUIDv7Time(tid), true
}

// Sub returns the subject (the sub reserved field, spec §8.5).
func Sub(m map[string]any) (string, bool) {
	s, ok := m["sub"].(string)
	return s, ok
}

// Iss returns the issuer (the iss reserved field, spec §8.6; required in a manifest per the same section).
func Iss(m map[string]any) (string, bool) {
	s, ok := m["iss"].(string)
	return s, ok
}

// Aud returns the audience as a string slice (the aud reserved field, spec §8.4). The decoded value is
// a []any of text strings; a non-text element yields ok=false.
func Aud(m map[string]any) ([]string, bool) {
	v, ok := m["aud"]
	if !ok {
		return nil, false
	}
	switch arr := v.(type) {
	case []string:
		return arr, true
	case []any:
		out := make([]string, 0, len(arr))
		for _, e := range arr {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}
