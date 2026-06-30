package obsigil

// Token grammar (the Token structure section, spec §4): split a token into
// halves and read each present
// half's algorithm code. Purely structural — no decoding, decryption, or
// registry check. parseToken returns a reason string ("" on success) rather
// than an error so callers fold it into a uniform rejection (the
// uniform-failure rule of the Security Considerations, spec §16.6).

type half struct {
	algCode string
	text    string
}

type parsed struct {
	encoding    string // "b64" | "hex"
	separator   byte   // '.' | '~'
	manifest    *half
	mandate     *half
	mandatePart string // "ALG mandate", or "" — separator+mandatePart forwards (the Audiences section, §9)
}

func isAlgChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')
}

func parseToken(token string) (parsed, string) {
	if token == "" {
		return parsed{}, "empty-token"
	}
	sepIndex, sepChar, sepCount := -1, byte(0), 0
	for i := 0; i < len(token); i++ {
		if c := token[i]; c == '.' || c == '~' {
			sepCount++
			sepIndex = i
			sepChar = c
		}
	}
	if sepCount != 1 {
		return parsed{}, "separator-count"
	}
	enc := "b64"
	if sepChar == '~' {
		enc = "hex"
	}
	before := token[:sepIndex]
	after := token[sepIndex+1:]

	var manifest, mandate *half
	if len(before) > 0 {
		if len(before) < 2 {
			return parsed{}, "degenerate-half"
		}
		alg := before[len(before)-1]
		if !isAlgChar(alg) {
			return parsed{}, "bad-alg-char"
		}
		manifest = &half{algCode: string(alg), text: before[:len(before)-1]}
	}
	if len(after) > 0 {
		if len(after) < 2 {
			return parsed{}, "degenerate-half"
		}
		alg := after[0]
		if !isAlgChar(alg) {
			return parsed{}, "bad-alg-char"
		}
		mandate = &half{algCode: string(alg), text: after[1:]}
	}
	if manifest == nil && mandate == nil {
		return parsed{}, "both-absent"
	}
	return parsed{encoding: enc, separator: sepChar, manifest: manifest, mandate: mandate, mandatePart: after}, ""
}
