package obsigil

import (
	"bytes"
	"strings"
	"testing"
)

func TestB64Roundtrip(t *testing.T) {
	for n := 0; n <= 8; n++ {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte((i*37 + 11) & 0xff)
		}
		text := encodeB64url(data)
		if strings.ContainsAny(text, "=.~") {
			t.Errorf("len %d: unexpected chars in %q", n, text)
		}
		got, ok := decodeB64url(text)
		if !ok || !bytes.Equal(got, data) {
			t.Errorf("len %d: round-trip failed", n)
		}
	}
}

func TestB64Reject(t *testing.T) {
	for _, s := range []string{"AAAAA", "AA==", "AB", "AAB", "A*BC", "AA AA"} {
		if _, ok := decodeB64url(s); ok {
			t.Errorf("should reject %q", s)
		}
	}
	if b, ok := decodeB64url("AA"); !ok || !bytes.Equal(b, []byte{0}) {
		t.Error("AA should decode to a zero byte")
	}
}

func TestHex(t *testing.T) {
	want := []byte{0x00, 0x0f, 0xa9, 0xff, 0x10}
	if encodeHex(want) != "000fa9ff10" {
		t.Error("encodeHex")
	}
	if b, ok := decodeHex("000fa9ff10"); !ok || !bytes.Equal(b, want) {
		t.Error("decodeHex")
	}
	for _, s := range []string{"abc", "AB", "zz"} {
		if _, ok := decodeHex(s); ok {
			t.Errorf("should reject %q", s)
		}
	}
}
