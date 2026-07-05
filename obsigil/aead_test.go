package obsigil

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func vectorsDir() string {
	if d := os.Getenv("OBSIGIL_TEST_VECTORS"); d != "" {
		return d
	}
	return filepath.Join("..", "..", "obsigil-test-vectors")
}

var testManifestKey, _ = hex.DecodeString(
	"381284633d02ea5f35df8596b5cc4218310060468e8b465455a415174ea6e966" +
		"a9f48eec4ba446ddfc8b78587895356f45a75a1ab7419454dd9f7aa8a95dbdd5")

var testMandateKey, _ = hex.DecodeString(
	"a341adc813cfa493412cda5900fa4ec83f20a6cdea4fe5c759f7ccdb7ffbec51" +
		"e01d2ce90c592909adb2ac1cad771790353f439ac86e9b113a17f7c57f0684b0")

func encText(b []byte, enc string) string {
	if enc == "b64" {
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return hex.EncodeToString(b)
}

func decText(s, enc string) []byte {
	if enc == "b64" {
		b, _ := base64.RawURLEncoding.DecodeString(s)
		return b
	}
	b, _ := hex.DecodeString(s)
	return b
}

func readVectors(t *testing.T, name string) []map[string]any {
	f, err := os.Open(filepath.Join(vectorsDir(), name))
	if err != nil {
		// Release prechecks and CI set OBSIGIL_REQUIRE_VECTORS so a
		// missing vector checkout is a hard failure, never a silent skip.
		if os.Getenv("OBSIGIL_REQUIRE_VECTORS") != "" {
			t.Fatalf("obsigil-test-vectors required but not found: %v", err)
		}
		t.Skipf("obsigil-test-vectors not found: %v", err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		out = append(out, v)
	}
	return out
}

// TestAEADReproducesVectors confirms seal()/open() match the RustCrypto-
// generated vectors byte-for-byte, for both algorithm codes.
func TestAEADReproducesVectors(t *testing.T) {
	checked := 0
	for _, v := range readVectors(t, "test-vectors.jsonl") {
		enc := v["encoding"].(string)
		sep := "."
		if enc == "hex" {
			sep = "~"
		}
		left, right := "", ""
		for _, role := range []string{"manifest", "mandate"} {
			h, ok := v[role].(map[string]any)
			if !ok {
				continue
			}
			alg := h["alg"].(string)
			octets, _ := hex.DecodeString(h["octets"].(string))
			key := testMandateKey
			if role == "manifest" {
				key = testManifestKey
			}
			sealed, err := seal(octets, key, alg)
			if err != nil {
				t.Fatalf("seal %s alg %s: %v", role, alg, err)
			}
			text := encText(sealed, enc)
			pt, okOpen := open(decText(text, enc), key, alg)
			if !okOpen || !bytes.Equal(pt, octets) {
				t.Errorf("open != octets for %s alg %s", role, alg)
			}
			if role == "manifest" {
				left = text + alg
			} else {
				right = alg + text
			}
			checked++
		}
		if got := left + sep + right; got != v["token"].(string) {
			t.Errorf("token mismatch:\n got  %s\n want %s", got, v["token"])
		}
	}
	t.Logf("reproduced %d halves byte-for-byte (both algorithms)", checked)
}
