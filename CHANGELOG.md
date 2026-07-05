CHANGELOG
=========

All notable changes to obsigil (the Go module `obsigil.org/go`) will
be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
but note that pre-1.0 releases may not adhere strictly to all
guidelines. Releases before v0.2.0 predate this changelog; see the
`v*` git tags.


[Unreleased]
------------


[v1.0.0] - 2026-07-05
---------------------

First stable release, implementing obsigil spec v1.0. No
wire-format change from v0.2.0: existing tokens are unaffected.

### Changed

- An all-zero mandate key is now rejected as a descriptive
  configuration error, for parity with the reference
  implementation: all-zero is never a CSPRNG output and signals a
  zeroed/placeholder secret.


[v0.2.0] - 2026-07-01
---------------------

Hex is now the default key representation, aligning with the spec's
Key format (§6.2) and the sibling oboron module. No wire-format
change: keys never appear on the wire, so existing tokens are
unaffected.

### Breaking

- `GenerateKey()` now returns `(string, error)` — a fresh key as 128
  lowercase hex digits, the form to store as a secret (an environment
  variable) — instead of `([]byte, error)`. Use `GenerateKeyBytes()`
  for the raw 64 bytes.
- `MintInput.MandateKey` is now the hex key string, and
  `VerifyPolicy.Keys` is now `[]string`. Supply raw bytes via the new
  `MintInput.MandateKeyBytes` / `VerifyPolicy.KeysBytes` fields.

### Added

- `GenerateKeyBytes() ([]byte, error)` returns a fresh key as 64 raw
  bytes (the raw-octet alternative to `GenerateKey`).
- `MintInput.MandateKeyBytes` and `VerifyPolicy.KeysBytes` accept a
  mandate key as raw bytes; the candidate set for verification is the
  union of `Keys` (hex) and `KeysBytes`. A malformed key is a
  descriptive configuration error, never the uniform token rejection.
