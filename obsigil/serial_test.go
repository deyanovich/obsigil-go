package obsigil

// Native unit tests for the canonical-CBOR serial layer (the Serialization section, spec §7), exercised
// without the cross-language vectors: canonical determinism, non-canonical
// rejection, the sign-split namespace, reserved-field types, shortest-float
// interop, and the reserved/application key precedence.

import (
	"math"
	"testing"
)

func tidBytes() []byte {
	b, _ := uuidToBytes("019ed29a-378d-72f0-b462-4929cd2bfcad")
	return b
}

// cb canonically encodes one value (used to build map entries / whole maps).
func cb(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cborEnc.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func entry(t *testing.T, k, v any) []byte {
	t.Helper()
	return append(cb(t, k), cb(t, v)...)
}

// craftMandate seals raw CBOR octets into a mandate-only token, bypassing mint
// so the verifier's own canonical/type checks run on hand-built input.
func craftMandate(t *testing.T, octets []byte) string {
	t.Helper()
	sealed, err := seal(octets, testMandateKey, "0")
	if err != nil {
		t.Fatal(err)
	}
	return ".0" + encodeText(sealed, "b64")
}

func verifyReason(t *testing.T, token string, want Reason) {
	t.Helper()
	var got Reason
	_, err := Clauses(token, VerifyPolicy{
		KeysBytes: [][]byte{testMandateKey}, Now: 1_000_000_000,
		OnReject: func(r Reason) { got = r },
	})
	if err == nil {
		t.Errorf("expected rejection (%s), got accept", want)
		return
	}
	if want != "" && got != want {
		t.Errorf("reason: got %s want %s", got, want)
	}
}

func TestSerialCanonicalDeterministic(t *testing.T) {
	tid := "019ed29a-378d-72f0-b462-4929cd2bfcad"
	in := MintInput{Clauses: map[string]any{"role": "admin", "n": 7}, MandateKeyBytes: testMandateKey, Exp: 4_000_000_000, Aud: []string{"api", "billing"}, Tid: tid}
	a, _ := Mint(in)
	b, _ := Mint(in)
	if a != b {
		t.Errorf("mint is not deterministic:\n%s\n%s", a, b)
	}
}

func TestSerialMintGeneratesTid(t *testing.T) {
	token, _ := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: testMandateKey, Exp: 4_000_000_000})
	clauses, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 1_000_000_000})
	if err != nil || !IsUUIDv7(clauses["tid"].(string)) {
		t.Errorf("mint should generate a UUIDv7 tid: %v %v", clauses["tid"], err)
	}
}

func TestSerialRejectsNonCanonical(t *testing.T) {
	tidE := entry(t, int64(keyTid), tidBytes())
	expE := entry(t, int64(keyExp), int64(4_000_000_000))

	// keys out of canonical order (-2 before -1)
	unsorted := append([]byte{0xa2}, append(expE, tidE...)...)
	verifyReason(t, craftMandate(t, unsorted), ReasonNonCanonical)

	// duplicate map key (-2 twice)
	dup := append([]byte{0xa3}, append(append(tidE, expE...), entry(t, int64(keyExp), int64(1))...)...)
	verifyReason(t, craftMandate(t, dup), ReasonNonCanonical)

	// non-shortest integer: exp 4_000_000_000 in an 8-byte head (0x1b) not 4
	longExp := []byte{0x21, 0x1b, 0x00, 0x00, 0x00, 0x00, 0xee, 0x6b, 0x28, 0x00}
	nonShortest := append([]byte{0xa2}, append(tidE, longExp...)...)
	verifyReason(t, craftMandate(t, nonShortest), ReasonNonCanonical)
}

func TestSerialRejectsBadReservedFields(t *testing.T) {
	tid := tidBytes()
	// unrecognized negative key (-9) -> fail closed
	verifyReason(t, craftMandate(t, cb(t, map[any]any{int64(keyTid): tid, int64(keyExp): int64(4_000_000_000), int64(-9): int64(1)})), ReasonUnknownKey)
	// exp as text -> wrong type
	verifyReason(t, craftMandate(t, cb(t, map[any]any{int64(keyTid): tid, int64(keyExp): "4000000000"})), ReasonBadType)
	// exp as float -> wrong type
	verifyReason(t, craftMandate(t, cb(t, map[any]any{int64(keyTid): tid, int64(keyExp): 4.0e9})), ReasonBadType)
	// tid shorter than 16 bytes -> wrong type
	verifyReason(t, craftMandate(t, cb(t, map[any]any{int64(keyTid): tid[:8], int64(keyExp): int64(4_000_000_000)})), ReasonBadType)
	// aud with a non-text element -> wrong type
	verifyReason(t, craftMandate(t, cb(t, map[any]any{int64(keyTid): tid, int64(keyExp): int64(4_000_000_000), int64(keyAud): []any{int64(1)}})), ReasonBadType)
}

// TestSerialAcceptsShortestFloat16 pins the cross-language float canonicity:
// a hand-built shortest float16 application value (the RFC 8949 §4.2 form, and
// what the Rust impl's ciborium emits) MUST verify. Without ShortestFloat16 on
// the encoder, the re-encode-and-compare would reject it.
func TestSerialAcceptsShortestFloat16(t *testing.T) {
	tidE := entry(t, int64(keyTid), tidBytes())
	expE := entry(t, int64(keyExp), int64(4_000_000_000))
	// text key "score" then float16 1.5 (0xf9 0x3e00); keys -1,-2,"score" sorted
	scoreE := []byte{0x65, 's', 'c', 'o', 'r', 'e', 0xf9, 0x3e, 0x00}
	m := append([]byte{0xa3}, append(append(tidE, expE...), scoreE...)...)
	token := craftMandate(t, m)
	if _, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 1_000_000_000}); err != nil {
		t.Errorf("shortest-float16 input must verify (interop with Rust): %v", err)
	}
}

func TestSerialFloatAppRoundTrips(t *testing.T) {
	token, err := Mint(MintInput{Clauses: map[string]any{"score": 1.5}, MandateKeyBytes: testMandateKey, Exp: 4_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	clauses, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 1_000_000_000})
	if err != nil || clauses["score"] != 1.5 {
		t.Errorf("float app value should round-trip: %v score=%v", err, clauses["score"])
	}
}

// TestSerialReservedTidWinsDeterministically: an application text key "tid"
// coexisting on the wire with the reserved tid (-1) is distinct, but the
// map[string]any API flattens both to "tid". The reserved field MUST win,
// deterministically — otherwise the verify outcome flips with Go map order.
func TestSerialReservedTidWinsDeterministically(t *testing.T) {
	m := cb(t, map[any]any{
		int64(keyTid): tidBytes(), // reserved tid (a valid UUIDv7)
		int64(keyExp): int64(4_000_000_000),
		"tid":         "not-a-uuid", // application text key "tid"
	})
	token := craftMandate(t, m)
	for i := 0; i < 50; i++ {
		clauses, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 1_000_000_000})
		if err != nil {
			t.Fatalf("reserved tid must win deterministically: %v", err)
		}
		if !IsUUIDv7(clauses["tid"].(string)) {
			t.Fatalf("reserved tid must win, got %v", clauses["tid"])
		}
	}
}

func TestVerifyMaxDecodedSize(t *testing.T) {
	blob := make([]byte, 100*1024)
	for i := range blob {
		blob[i] = 'x'
	}
	token, _ := Mint(MintInput{Clauses: map[string]any{"blob": string(blob)}, MandateKeyBytes: testMandateKey, Exp: 4_000_000_000})
	if _, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 1_000_000_000}); err == nil {
		t.Error("oversize half should be rejected under the default cap")
	}
	if _, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 1_000_000_000, MaxDecodedBytes: 1 << 20}); err != nil {
		t.Errorf("a raised cap should admit the same token: %v", err)
	}
}

func TestVerifyLeewayClamp(t *testing.T) {
	token, _ := Mint(MintInput{Clauses: map[string]any{}, MandateKeyBytes: testMandateKey, Exp: 1000})
	// Far past exp; an over-large leeway must be clamped, not resurrect it.
	if _, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 2_000_000_000, LeewaySeconds: 9_999_999_999}); err == nil {
		t.Error("excessive leeway must not extend exp")
	}
	// Within the cap, leeway applies (exp 1000 + 60 > now 1030).
	if _, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 1030, LeewaySeconds: 60}); err != nil {
		t.Errorf("leeway within the cap should apply: %v", err)
	}
}

// TestSerialRejectsNaN: a NaN application float — even the canonical quiet NaN
// (f9 7e00) that ShortestFloat16 normalizes to — has no canonical form across
// encoders and must be rejected on decode; mint refuses to emit one (the NaN ban of the Serialization section, spec §7).
func TestSerialRejectsNaN(t *testing.T) {
	m := cb(t, map[any]any{
		int64(keyTid): tidBytes(),
		int64(keyExp): int64(4_000_000_000),
		"score":       math.NaN(),
	})
	verifyReason(t, craftMandate(t, m), ReasonNonCanonical)

	if _, err := Mint(MintInput{Clauses: map[string]any{"score": math.NaN()}, MandateKeyBytes: testMandateKey, Exp: 4_000_000_000}); err == nil {
		t.Error("mint should reject a NaN application clause")
	}
}
