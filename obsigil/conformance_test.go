package obsigil

// Cross-implementation conformance against obsigil-test-vectors (the Conformance and test vectors section, spec §13),
// beyond the byte-level reproduction in aead_test.go: read every mandate's
// clauses (all algorithms and serializations) and every manifest's claims,
// and reject every negative.

import (
	"encoding/hex"
	"testing"
)

func TestConformanceClausesAndClaims(t *testing.T) {
	for _, v := range readVectors(t, "test-vectors.jsonl") {
		token := v["token"].(string)
		if md, ok := v["mandate"].(map[string]any); ok {
			fields := md["fields"].(map[string]any)
			aud := ""
			if a, ok := fields["aud"].([]any); ok && len(a) > 0 {
				aud = a[0].(string)
			}
			clauses, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{testMandateKey}, Now: 1_000_000_000, Audience: aud})
			if err != nil {
				t.Errorf("clauses %v: %v", md["octets"], err)
				continue
			}
			if clauses["exp"].(int64) != int64(fields["exp"].(float64)) {
				t.Errorf("exp mismatch for %v", md["octets"])
			}
			if clauses["tid"].(string) != fields["tid"].(string) {
				t.Errorf("tid mismatch for %v", md["octets"])
			}
		}
		if mf, ok := v["manifest"].(map[string]any); ok {
			claims, ok := Claims(token)
			if !ok {
				t.Errorf("claims read failed for %v", mf["octets"])
				continue
			}
			if claims["iss"].(string) != mf["fields"].(map[string]any)["iss"].(string) {
				t.Errorf("iss mismatch for %v", mf["octets"])
			}
		}
	}
}

func TestConformanceNegatives(t *testing.T) {
	counts := map[string]int{}
	for _, v := range readVectors(t, "negative-test-vectors.jsonl") {
		op := v["op"].(string)
		token := v["token"].(string)
		counts[op]++

		// open-manifest negatives route through the keyless advisory read; a
		// rejection is ok=false (no oracle). This covers the wrong-half
		// reserved-key manifest (tid in manifest), which Claims already drops.
		if op == "open-manifest" {
			if _, ok := Claims(token); ok {
				t.Errorf("should reject (open-manifest): %v", v["reason"])
			}
			continue
		}

		// "verify" and "parse" both route through the authoritative read and
		// must surface a non-nil error — a uniform *Error for token rejections,
		// or a descriptive config error. This covers the new key-type negatives
		// (disallowed byte-string map key, top-level and nested), invalid-UTF-8
		// text, and the out-of-range algorithm-code character (op "parse").
		key := testMandateKey
		if k, ok := v["key"].(string); ok && k != "mandate" {
			if k == "manifest" {
				key = testManifestKey
			} else {
				key, _ = hex.DecodeString(k)
			}
		}
		now := int64(1_000_000_000)
		if n, ok := v["now"].(float64); ok {
			now = int64(n)
		}
		aud := ""
		if a, ok := v["audience"].(string); ok {
			aud = a
		}
		leeway := int64(0)
		if l, ok := v["leeway"].(float64); ok {
			leeway = int64(l)
		}
		if _, err := Clauses(token, VerifyPolicy{KeysBytes: [][]byte{key}, Now: now, Audience: aud, LeewaySeconds: leeway}); err == nil {
			t.Errorf("should reject (%s): %v", op, v["reason"])
		}
	}

	total := counts["parse"] + counts["verify"] + counts["open-manifest"]
	t.Logf("negatives exercised: %d (parse=%d verify=%d open-manifest=%d)",
		total, counts["parse"], counts["verify"], counts["open-manifest"])
	// Guard against a vacuous pass (e.g. a skipped/empty vector file): the
	// suite ships 56 negatives at this revision and must iterate them all.
	if total < 56 {
		t.Fatalf("expected at least 56 negative vectors, exercised %d", total)
	}
}
