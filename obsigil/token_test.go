package obsigil

import "testing"

func TestParseShapes(t *testing.T) {
	p, r := parseToken("abc0.0def")
	if r != "" {
		t.Fatalf("reason %q", r)
	}
	if p.encoding != "b64" || p.manifest.algCode != "0" || p.manifest.text != "abc" ||
		p.mandate.algCode != "0" || p.mandate.text != "def" || p.mandatePart != "0def" {
		t.Errorf("full: %+v", p)
	}
	if mo, _ := parseToken("abc0."); mo.mandate != nil || mo.mandatePart != "" {
		t.Error("manifest-only")
	}
	if do, _ := parseToken(".0def"); do.manifest != nil || do.mandate.text != "def" {
		t.Error("mandate-only")
	}
	if hx, _ := parseToken("abc0~1def"); hx.encoding != "hex" || hx.mandate.algCode != "1" {
		t.Error("hex")
	}
}

func TestParseReject(t *testing.T) {
	cases := map[string]string{
		"":      "empty-token",
		"abc":   "separator-count",
		"a.b.c": "separator-count",
		".":     "both-absent",
		"0.":    "degenerate-half",
		".0":    "degenerate-half",
		"ab-.":  "bad-alg-char",
		"abZ.":  "bad-alg-char",
	}
	for tok, want := range cases {
		if _, r := parseToken(tok); r != want {
			t.Errorf("%q: got %q want %q", tok, r, want)
		}
	}
}
