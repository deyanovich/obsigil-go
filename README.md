# obsigil

[![Go Reference](https://pkg.go.dev/badge/obsigil.org/go.svg)](https://pkg.go.dev/obsigil.org/go)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Go implementation of the obsigil mandate-token
format — a JWT-like credential split into a public **manifest** and an
encrypted **mandate**, each an authenticated, deterministically-sealed
ciphertext (AES-SIV / AES-GCM-SIV) in compact text.

Pure Go: AES-SIV from [miscreant.go](https://github.com/miscreant/miscreant.go)
and AES-GCM-SIV from [agl/gcmsiv](https://github.com/agl/gcmsiv); a half's
fields are a single canonical CBOR map
([fxamacker/cbor](https://github.com/fxamacker/cbor), RFC 8949 §4.2) with
obsigil's reserved fields at negative integer keys and application
data at text keys. Both algorithm codes are supported.

```sh
go get obsigil.org/go
```

```go
import "obsigil.org/go/obsigil"

key, _ := obsigil.GenerateKey()                  // 128-char hex, store as a secret

token, _ := obsigil.Mint(obsigil.MintInput{
    Clauses:    map[string]any{"role": "admin"}, // opaque application data
    MandateKey: key,                             // hex (or MandateKeyBytes for raw bytes)
    Exp:        4_000_000_000,
    Aud:        []string{"api"},
    Sub:        "u42",
    Manifest:   &obsigil.ManifestSpec{Iss: "auth.example"}, // optional public half
})

// Front end (advisory — never authoritative; the manifest-is-non-authoritative rule of the Security Considerations, spec §16.7):
claims, _ := obsigil.Claims(token)               // (map[string]any, bool)
header, _ := obsigil.AuthorizationHeader(token)  // "Bearer .0…" — send this

// Backend (authoritative):
clauses, err := obsigil.Clauses(token, obsigil.VerifyPolicy{
    Keys: []string{key}, Audience: "api"})       // (map[string]any, error)
role, _ := clauses["role"].(string)
exp, _ := obsigil.Exp(clauses)                   // typed reserved-field accessor
```

Both the verified mandate **clauses** and the opened manifest
**claims** are a bare `map[string]any`: reserved fields surface under
their conventional names (`exp`, `tid`, `iss`, `sub`, `aud`), every
other name is opaque application data.

## API

### Reads

- **`Clauses(token, VerifyPolicy) (map[string]any, error)`** — verify
  the mandate and return its clauses, or a uniform `*Error`. `Keys`
  is one or more candidate keys (trial decryption, the key-selection
  rule of the Security Considerations §16.5). Enforces
  `tid` (UUIDv7), `exp` (with `LeewaySeconds`), and `aud`. The
  granular `Reason` goes to `OnReject` for **internal logging only**
  — never the bearer (the uniform-failure rule of the Security
  Considerations, spec §16.6).
- **`Claims(token) (map[string]any, bool)`** — open the keyless
  manifest for display. Advisory; never an oracle.

### Mint

- **`Mint(MintInput) (string, error)`** — seal a mandate (and an
  optional keyless manifest). `Tid` defaults to a fresh UUIDv7;
  `Alg` (`"0"` AES-SIV | `"1"` AES-GCM-SIV) and `Encoding`
  (`b64`/`hex`) default to `"0"` and `b64`.

### Forwarding

- **`Mandate(token) (string, bool)`** — the manifest-absent
  `.0mandate` form to forward to the backend (the Audiences
  section, §9).
- **`Manifest(token) (string, bool)`** — the encoded manifest half
  as a standalone `manifest0.` token (the mirror of `Mandate`).
- **`AuthorizationHeader(token, scheme ...string) (string, bool)`**
  — the `Mandate` value wrapped in an `Authorization` scheme
  (default `Bearer`).

### Reserved-field accessors

- **`Exp`**, **`Tid`**, **`IssuedAt`** (derived from `tid`),
  **`Sub`**, **`Iss`**, **`Aud`** — comma-ok typed extraction over a
  clauses/claims map, e.g. `exp, ok := obsigil.Exp(clauses)`.

### Diagnostics

Authenticate without the full policy gate — for inspection and
debugging only, never authorization:

- **`ClausesUnchecked(token, VerifyPolicy) (map[string]any, error)`**
  — authenticate and canonically decode, but skip the
  `exp`/`aud`/`tid` value-checks. Still rejects a wrong key,
  non-canonical CBOR, an unknown negative key, or a wrong-typed
  reserved field.
- **`MandatePlaintext(token, VerifyPolicy) ([]byte, error)`** — the
  raw decrypted mandate octets (authenticate only).
- **`ManifestPlaintext(token) ([]byte, bool)`** — the raw decrypted
  manifest octets (keyless).

### Keys & UUIDs

- **`GenerateKey`** (128-char hex) / **`GenerateKeyBytes`** (64 raw
  bytes), **`GenerateUUIDv7`**, **`IsUUIDv7`**,
  **`UUIDv7Time`**, **`ManifestKey`**.

## Conformance

Validated against the language-agnostic
[obsigil-test-vectors](https://gitlab.com/obsigil/obsigil-test-vectors):
it reproduces every reference token byte-for-byte (both
algorithms), verifies every mandate, and rejects every negative
case (the Conformance and test vectors section, spec §13). Run with the vectors checked out beside this repo
(or set `OBSIGIL_TEST_VECTORS`):

```sh
go test ./...
```

## License

Licensed under either of

- Apache License, Version 2.0
  ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in the work by you, as
defined in the Apache-2.0 license, shall be dual licensed as
above, without any additional terms or conditions.
