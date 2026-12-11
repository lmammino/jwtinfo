# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.0] - 2026-12-11

Version 0.9.0 removes the Rust library API, which was deprecated in
0.7.0, and fixes a timing side channel in RSA decryption. The CLI
behaves as in 0.8.0.

### Removed

- The Rust library API, deprecated since 0.7.0: the crate no longer has a
  library target, only the `jwtinfo` binary. Code that depends on the
  library can stay on 0.8. The CLI is unchanged.

### Security

- Upgraded `rsa` to 0.10, fixing the Marvin timing side channel in RSA
  decryption ([RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071)),
  used here for `RSA-OAEP` and `RSA-OAEP-256` JWEs. `sha1` and `sha2` move
  to 0.11 with it.

## [0.8.0] - 2026-12-11

Version 0.8.0 lets you pipe a token in without `-`. It changes how
jwtinfo behaves when no token argument is given, which can affect scripts.
The library API is unchanged.

### Changed

- The token argument is optional: when it is omitted and input is piped,
  jwtinfo reads the token from stdin, so `echo $TOKEN | jwtinfo` works
  without `-`. Run in a terminal with no token, jwtinfo still reports the
  missing argument. Empty input now fails with "no token found".
  Scripts that pass an empty, unquoted variable (`jwtinfo $TOKEN`) no
  longer get a usage error: jwtinfo reads stdin instead, and fails with
  exit code 1 or waits if stdin stays open. Quote the variable or check
  that it is set.

### Documentation

- A website at https://lmammino.github.io/jwtinfo/ explains JWS and JWE
  tokens and runs jwtinfo in a Linux terminal in the browser.

## [0.7.0] - 2026-09-05

Version 0.7.0 is a feature release that adds JWE decryption and rebuilds the
token parser on [winnow](https://crates.io/crates/winnow) (validation and
classification) and [biscuit](https://crates.io/crates/biscuit) (compact
splitting, base64url decoding, `dir`/GCMKW decryption). It contains breaking
changes for library users.

### Added

- **JWE decryption** with `-K/--key <path>`: encrypted tokens can be decrypted
  to inspect their payload, including nested JWE→JWS tokens (`cty: "JWT"`),
  whose headers are shown as `jwe_header` and `jws_header`.
  - Key management algorithms (`alg`): `dir`, `RSA-OAEP`, `RSA-OAEP-256`,
    `A128KW`, `A192KW`, `A256KW`.
  - Content encryption algorithms (`enc`): `A128GCM`, `A256GCM`.
  - Key formats (auto-detected and matched to the algorithm): RSA
    private keys (PEM or DER, PKCS#1 or PKCS#8, or a JWK), symmetric keys
    (raw 16/24/32-byte file or `oct` JWK).
- JWE tokens provided without a key print a placeholder body asking for
  `-K/--key`; the header can still be inspected with `--header`.

### Changed

- Token parsing is now grammar-based: winnow checks the compact alphabet and
  distinguishes the 3-segment JWS and 5-segment JWE shapes; biscuit decodes
  the parts. Algorithm-specific JWE validation happens during decryption.
  The `base64` dependency is gone.
- Empty signature segments (unsecured JWTs, `alg: none`) and empty
  encrypted-key segments (`dir` JWEs) parse correctly.

### Fixed

- AES-KW validates the wrapped and unwrapped CEK lengths. An eight-byte
  integrity register alone can no longer become an all-zero CEK, and short
  CEKs are no longer padded with zeros.
- AES-KW requires a KEK of the size declared by `alg` (16/24/32 bytes for
  `A128KW`/`A192KW`/`A256KW`).
- Decryption validates GCM IV/tag lengths before either backend combines
  ciphertext and tag, and requires an empty encrypted-key segment for `dir`.
- Raw key files of exactly 16/24/32 bytes take precedence over format
  detection, preserving arbitrary bytes including JSON/PEM-like prefixes.
- Every decryption backend explicitly rejects unsupported `zip` and `crit`
  headers. Inspection without a key remains available.
- JWE header JSON errors retain their cause and header context.

### Deprecated

- The parsing library API: `jws::parse`, `jw_parser::parse_token`,
  `jw_parser::parse_jwe`, `jwe::handle_jwe`, `jwe::decrypt_jwe`. jwtinfo is
  being repositioned as a CLI tool: the API remains functional but is in
  maintenance mode, will not gain new features, and may be removed in a
  future release. For library JWT parsing, use
  [biscuit](https://crates.io/crates/biscuit) or some other JWT library
  ([check jwt.io for suggestions](https://jwt.io/libraries)).

### Breaking (library API)

- `jws::parse` and `JwsToken::from_str` reject JWE inputs with `NotAJws`.
  Use `jw_parser::parse_token` for either type. `jwe_placeholder` is removed;
  encrypted placeholders are rendered by `TokenOutput::EncryptedJwe`.
- `jw_output::stringify` takes `(TokenOutput, DisplayOptions)`. The explicit
  borrowed output enum replaces `TokenContent` and `Output`.
- The `jwt` module is renamed `jws`; `jwt::Token` is now `jws::JwsToken`.
- New entry point `jw_parser::parse_token` returns the `JWToken` enum
  (`Jws(JwsToken)` | `Jwe(JweToken)`). `jws::parse` and
  `jw_parser::parse_jwe` remain.
- Error types are reshaped in `jw_error`: `ParseError`, `JwtParseError`,
  `JweError`, `JweCryptoError` replace `JWTParseError`/`JWTParsePartError`.
- `ParseError::InvalidBase64` carries the decoder's pre-formatted message
  (`String`) instead of `base64::DecodeError`. Two observable consequences:
  the `From<base64::DecodeError>` conversion is gone (downstream `?` breaks),
  and the variant is no longer an error `source()`.
- `jwe::jwe_handler::JweToken` is constructed from the raw compact string
  (`JweToken::new(&str) -> Result<_, JwtParseError>`), enforces the 5-segment
  shape (rejecting non-5-segment inputs with `WrongPartCount` and empty header
  segments with `InvalidSegment`), and has private fields with read-only
  accessors: struct literals, field mutation, and exhaustive destructuring
  no longer compile. `aad` is a method (derived from the first raw segment)
  instead of a field, and `raw()` returns
  a `String`.
- `jwe::decrypt_jwe` takes the parsed token only:
  `decrypt_jwe(&JweToken, Option<Vec<u8>>)`.
- `jwe::jwe_handler::{decryptor, key_loader}` are crate-private. Biscuit types
  no longer appear in the public API.

### Behavior deltas

- Tokens with an empty header segment (e.g. `.payload.signature`) are rejected
  at parse time with `Invalid base64url segment` instead of producing a
  confusing empty-JSON decode error later.
- Base64 errors are reported with the delegated decoder's wording (e.g.
  `invalid length at 16`, `non-zero trailing bits at 13`); classification
  prefixes (`Invalid Header:`, `Invalid Body:`, `Invalid Signature:`) are
  unchanged.
- `dir`/GCMKW tokens carrying surrounding whitespace now decrypt; previously
  the untrimmed string was forwarded to biscuit and failed with a cryptic
  `invalid symbol` decode error.
- All CLI errors are reported once, in `Display` form; previously decryption
  errors leaked `Debug` output. Malformed JWE headers now include the JSON
  cause instead of the generic "not serialized error" message.
- Decryption rejects malformed structures and unsupported header semantics
  listed under Fixed, even where earlier implementations returned plaintext.

### Known limitations

- Compression (`zip`) and critical extensions (`crit`) are unsupported.
- Nested encrypted payloads (`JWE` inside `JWE`) are not recursively
  decrypted; a payload marked `cty: "JWT"` must be a JWS for nested display.

- GCMKW (`A128GCMKW`/`A256GCMKW`) decryption is delegated to biscuit, which
  expects the GCMKW `iv`/`tag` protected-header parameters as JSON byte
  arrays, while [RFC 7518 §4.7](https://datatracker.ietf.org/doc/html/rfc7518#section-4.7)
  defines them as base64url strings. Only biscuit-produced GCMKW tokens can be
  decrypted; standards-compliant tokens are detected and rejected with a clear
  error.
- Not yet supported: `RSA1_5`, `ECDH-ES` (+`-KW` variants), `PBES2-*`, the
  `A192GCM`/`A192GCMKW` variants, the `A1xxCBC-HSxxx` content-encryption
  family, and EC/OKP (EdDSA) keys.
