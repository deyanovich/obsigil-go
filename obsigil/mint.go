package obsigil

// Minting — the trusted issuer side (the Construction section, spec §5). Descriptive errors: minting
// is not bearer-facing, so detail here is not an oracle.

import "errors"

// MintInput configures a single token. Clauses is opaque application data;
// reserved names there are ignored — set reserved fields via the dedicated
// fields. Tid defaults to a fresh UUIDv7. Alg defaults to "0" (AES-SIV) and
// Encoding to "b64". Both halves are encoded as canonical CBOR (the Serialization section, spec §7).
//
// Supply the mandate key as MandateKey — its canonical hex form, 128 lowercase
// hex digits (the Key format, spec §6.2), the form read from a secret
// environment variable — or as MandateKeyBytes, the 64 raw bytes. Set exactly
// one.
type MintInput struct {
	Clauses         map[string]any
	MandateKey      string
	MandateKeyBytes []byte
	Exp             int64
	Tid             string
	Aud             []string
	Sub             string
	Iss             string
	Alg             string
	Encoding        string
	Manifest        *ManifestSpec
}

// ManifestSpec is an optional public manifest half (keyless). Exp 0 means
// omit the advisory expiry.
type ManifestSpec struct {
	Iss    string
	Claims map[string]any
	Exp    int64
	Alg    string
}

// resolveMandateKey turns the input's mandate key into its 64 bytes, accepting
// the canonical hex string (MandateKey, the default) or raw bytes
// (MandateKeyBytes). Exactly one must be set. A malformed key is a
// configuration error, descriptive and distinct from a token rejection.
func resolveMandateKey(hexKey string, rawKey []byte) ([]byte, error) {
	switch {
	case hexKey != "" && rawKey != nil:
		return nil, errors.New("obsigil: set the mandate key as MandateKey (hex) or MandateKeyBytes, not both")
	case hexKey != "":
		key, err := keyFromHex(hexKey)
		if err != nil {
			return nil, err
		}
		if err := assertMandateKey(key); err != nil {
			return nil, err
		}
		return key, nil
	case rawKey != nil:
		if err := assertMandateKey(rawKey); err != nil {
			return nil, err
		}
		return rawKey, nil
	default:
		return nil, errors.New("obsigil: a mandate key is required")
	}
}

// Mint seals a mandate (and an optional keyless manifest) into a token.
func Mint(in MintInput) (string, error) {
	mandateKey, err := resolveMandateKey(in.MandateKey, in.MandateKeyBytes)
	if err != nil {
		return "", err
	}
	tid := in.Tid
	if tid == "" {
		tid = GenerateUUIDv7()
	} else if !IsUUIDv7(tid) {
		return "", errors.New("obsigil: tid must be a UUIDv7")
	}
	if in.Aud != nil && len(in.Aud) == 0 {
		return "", errors.New("obsigil: aud must be a non-empty array")
	}
	encoding := orDefault(in.Encoding, "b64")
	alg := orDefault(in.Alg, "0")

	// tid is carried as its 16-byte binary form at key -1 (the tid reserved field, spec §8.2).
	tidBytes, _ := uuidToBytes(tid)
	fields := map[any]any{
		int64(keyTid): tidBytes,
		int64(keyExp): in.Exp,
	}
	if in.Iss != "" {
		fields[int64(keyIss)] = in.Iss
	}
	if in.Aud != nil {
		fields[int64(keyAud)] = in.Aud
	}
	if in.Sub != "" {
		fields[int64(keySub)] = in.Sub
	}
	for k, v := range in.Clauses {
		if !reserved[k] {
			fields[k] = v
		}
	}

	mandateOctets, err := encodeHalf(fields)
	if err != nil {
		return "", err
	}
	sealed, err := seal(mandateOctets, mandateKey, alg)
	if err != nil {
		return "", err
	}
	mandatePart := alg + encodeText(sealed, encoding)

	manifestPart := ""
	if m := in.Manifest; m != nil {
		mAlg := orDefault(m.Alg, "0")
		mf := map[any]any{int64(keyIss): m.Iss}
		if m.Exp != 0 {
			mf[int64(keyExp)] = m.Exp
		}
		for k, v := range m.Claims {
			if !reserved[k] {
				mf[k] = v
			}
		}
		mOctets, err := encodeHalf(mf)
		if err != nil {
			return "", err
		}
		mSealed, err := seal(mOctets, ManifestKey, mAlg)
		if err != nil {
			return "", err
		}
		manifestPart = encodeText(mSealed, encoding) + mAlg
	}

	sep := "."
	if encoding == "hex" {
		sep = "~"
	}
	return manifestPart + sep + mandatePart, nil
}
