package obsigil

// Serialization (the Serialization section, spec §7): both halves are a single canonical CBOR map
// (RFC 8949 §4.2). obsigil owns the encoding — given field values it emits
// the canonical bytes, so identical fields mint byte-identical tokens.
// Reserved fields take negative integer keys; application data takes
// non-negative integer / text-string keys. A verifier rejects any
// non-canonical encoding and fails closed on an unrecognized negative key.

import (
	"bytes"
	"errors"
	"math"
	"strconv"

	"github.com/fxamacker/cbor/v2"
)

// Reserved field keys (the Reserved fields section, spec §8): negative integers, single-byte through -24.
const (
	keyTid = -1
	keyExp = -2
	keyAud = -3
	keySub = -4
	keyIss = -5
)

var (
	cborEnc cbor.EncMode
	cborDec cbor.DecMode
)

func init() {
	// Canonical encoding (RFC 8949 §4.2 core deterministic): definite
	// lengths, shortest-form integers/lengths/floats, keys sorted by encoded
	// bytes. ShortestFloat16 matches §4.2 and the Rust impl's ciborium output,
	// so an application float value round-trips identically across languages.
	cborEnc, _ = cbor.EncOptions{
		Sort:          cbor.SortCoreDeterministic,
		ShortestFloat: cbor.ShortestFloat16,
	}.EncMode()
	// Strict decoding: reject duplicate map keys and indefinite-length items,
	// forbid CBOR tags (a pure data format only — capability-safe, the Serialization section §7), and
	// forbid byte-string map keys at every depth. Map keys are restricted to
	// integers (reserved/application) and text strings (application) by the
	// recursive key-type restriction of the Serialization section (§7) and the
	// reserved namespace of the Reserved fields section (§8); a byte-string key is rejected on
	// decode rather than surviving as a stringish ByteString that would only be
	// caught at the top level. Other disallowed key types (arrays, maps) are
	// unhashable and already error here.
	cborDec, _ = cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		TagsMd:           cbor.TagsForbidden,
		MapKeyByteString: cbor.MapKeyByteStringForbidden,
	}.DecMode()
}

// encodeHalf canonically encodes a half's fields: reserved fields at their
// negative integer keys, application fields at their text keys.
func encodeHalf(m map[any]any) ([]byte, error) {
	if containsNaN(m) {
		return nil, errors.New("obsigil: application field must not be NaN")
	}
	return cborEnc.Marshal(m)
}

// containsNaN reports whether v carries a floating-point NaN anywhere. NaN has
// no single canonical CBOR bit pattern across encoders, so obsigil forbids it
// (the NaN ban of the Serialization section, spec §7): mint refuses to emit one and decode rejects a half with one.
func containsNaN(v any) bool {
	switch x := v.(type) {
	case float64:
		return math.IsNaN(x)
	case float32:
		return math.IsNaN(float64(x))
	case []any:
		for _, e := range x {
			if containsNaN(e) {
				return true
			}
		}
	case map[any]any:
		for k, val := range x {
			if containsNaN(k) || containsNaN(val) {
				return true
			}
		}
	}
	return false
}

// decodeMap strictly decodes a half plaintext as a canonical CBOR map,
// rejecting any non-canonical encoding (the Serialization section §7; the
// limits-and-robustness rule of the Security Considerations §16.10): a top-level non-map;
// a duplicate map key, indefinite length, or trailing bytes (the decoder);
// and keys out of canonical order or a non-shortest integer/length (caught by
// re-encoding canonically and comparing to the input).
func decodeMap(plain []byte) (map[any]any, bool) {
	var top map[any]any
	if err := cborDec.Unmarshal(plain, &top); err != nil || top == nil {
		return nil, false
	}
	// NaN has no canonical bit pattern across encoders, so obsigil forbids it
	// (the NaN ban of the Serialization section, spec §7). The re-encode-compare below would otherwise accept the
	// canonical quiet NaN, which ShortestFloat16 normalizes to.
	if containsNaN(top) {
		return nil, false
	}
	reEnc, err := cborEnc.Marshal(top)
	if err != nil || !bytes.Equal(reEnc, plain) {
		return nil, false
	}
	return top, true
}

func readInt(v any) (int64, bool) {
	switch n := v.(type) {
	case uint64:
		if n <= math.MaxInt64 {
			return int64(n), true
		}
	case int64:
		return n, true
	}
	return 0, false
}

// readReserved validates a reserved field by its negative key and returns it
// under its conventional name. The reason is non-empty on an unrecognized key
// (fail closed) or a value of the wrong CBOR type.
func readReserved(key int64, v any) (name string, val any, reason Reason) {
	switch key {
	case keyTid:
		b, ok := v.([]byte)
		if !ok || len(b) != 16 {
			return "", nil, ReasonBadType
		}
		return "tid", uuidFromBytes(b), ""
	case keyExp:
		n, ok := readInt(v)
		if !ok {
			return "", nil, ReasonBadType
		}
		return "exp", n, ""
	case keyAud:
		arr, ok := v.([]any)
		if !ok {
			return "", nil, ReasonBadType
		}
		for _, e := range arr {
			if _, ok := e.(string); !ok {
				return "", nil, ReasonBadType
			}
		}
		return "aud", arr, ""
	case keySub:
		s, ok := v.(string)
		if !ok {
			return "", nil, ReasonBadType
		}
		return "sub", s, ""
	case keyIss:
		s, ok := v.(string)
		if !ok {
			return "", nil, ReasonBadType
		}
		return "iss", s, ""
	default:
		return "", nil, ReasonUnknownKey
	}
}

// decodeMandate decodes a mandate plaintext into its fields: reserved clauses
// surfaced by their conventional names (tid as a UUIDv7 string, exp as int64)
// and application clauses by their keys. Policy (tid version/variant, exp
// expiry, aud membership) is applied by the verifier.
func decodeMandate(plain []byte) (map[string]any, Reason) {
	top, ok := decodeMap(plain)
	if !ok {
		return nil, ReasonNonCanonical
	}
	out := make(map[string]any, len(top))
	res := make(map[string]any)
	intApp := make(map[string]any)
	for k, v := range top {
		switch key := k.(type) {
		case int64: // negative integer — obsigil's reserved namespace
			name, val, reason := readReserved(key, v)
			if reason != "" {
				return nil, reason
			}
			res[name] = val
		case uint64: // non-negative integer application key
			intApp[strconv.FormatUint(key, 10)] = v
		case string: // text application key
			out[key] = v
		default:
			return nil, ReasonNonCanonical
		}
	}
	mergeFlattened(out, res, intApp)
	return out, ""
}

// mergeFlattened collapses the three key spaces into one string-keyed map
// deterministically: a stringified integer key yields to a text key, and a
// reserved field (surfaced by name) wins over any colliding application key.
// (On the wire these never collide — reserved fields are negative integers,
// application keys are non-negative integers or text — but the map[string]any
// API flattens them, so precedence must be fixed rather than left to Go's
// randomized map iteration order.)
func mergeFlattened(out, res, intApp map[string]any) {
	for k, v := range intApp {
		if _, exists := out[k]; !exists {
			out[k] = v
		}
	}
	for k, v := range res {
		out[k] = v
	}
}

// decodeManifest decodes a manifest plaintext (advisory). Only iss (required)
// and an advisory exp are recognized; any other reserved or negative key, a
// missing iss, or a non-canonical encoding yields ok=false (open as nothing).
func decodeManifest(plain []byte) (map[string]any, bool) {
	top, ok := decodeMap(plain)
	if !ok {
		return nil, false
	}
	out := make(map[string]any, len(top))
	res := make(map[string]any)
	intApp := make(map[string]any)
	for k, v := range top {
		switch key := k.(type) {
		case int64:
			switch key {
			case keyIss:
				s, ok := v.(string)
				if !ok {
					return nil, false
				}
				res["iss"] = s
			case keyExp:
				n, ok := readInt(v)
				if !ok {
					return nil, false
				}
				res["exp"] = n
			default:
				return nil, false
			}
		case uint64:
			intApp[strconv.FormatUint(key, 10)] = v
		case string:
			out[key] = v
		default:
			return nil, false
		}
	}
	if _, ok := res["iss"]; !ok {
		return nil, false
	}
	mergeFlattened(out, res, intApp)
	return out, true
}
