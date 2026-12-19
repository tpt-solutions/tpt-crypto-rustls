# tpt-crypto-rustls

A [rustls](https://github.com/rustls/rustls) `CryptoProvider` built on
[tpt-crypto](https://github.com/tpt-solutions/tpt-crypto). Pure Rust, with no
`ring`, `aws-lc-rs`, or C code. Licensed `MIT OR Apache-2.0`.

> **NOT AUDITED.** tpt-crypto has not been independently security-audited or
> formally verified end-to-end (its README says "reference material only"). This
> provider inherits that status. Do not use it to protect real traffic until an
> audit is complete.

## Coverage

Client and server. The server signs with Ed25519, ECDSA P-256 or ECDSA P-384 keys
(PKCS#8 PEM). It cannot use RSA keys, because tpt-crypto verifies RSA signatures but
does not produce them. Client certificates are supported with the same PKCS#8 key
types (ECDSA P-256 and P-384, and Ed25519), all tested end to end.

| Area | Provided |
| --- | --- |
| TLS 1.3 suites | `TLS13_AES_128_GCM_SHA256`, `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256` |
| TLS 1.2 suites | `ECDHE_ECDSA` and `ECDHE_RSA` with AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 |
| Key exchange | X25519, secp256r1 (P-256), secp384r1 (P-384) |
| Server signatures (verify) | ECDSA P-256 / P-384, Ed25519, RSA PKCS#1 v1.5 and RSA-PSS (SHA-256/384/512) |
| Server signatures (sign) | Ed25519, ECDSA P-256 (SHA-256), ECDSA P-384 (SHA-384). RFC 6979 nonces, so no random source is used for signing. |
| Server keys | PKCS#8 only. RSA and SEC1 keys are refused with an error. |
| Randomness | OS (`getrandom`) |

Not provided: TLS 1.0/1.1, DHE, RSA key exchange, QUIC, RSA signing, and RSA or
SEC1 private keys.

## Dependencies

- tpt-crypto crates, pinned by git revision (`73facaa`, the tip of `master` at the time of writing):
  AEAD, hashes, HMAC, curves, signatures. The crates are not on crates.io yet.
- `rsa` 0.10 (`MIT OR Apache-2.0`): RSA verification only, with the `pkcs1v15`
  and `hazmat` features. The RUSTSEC-2023-0071 (Marvin) advisory concerns
  private-key operations, which this crate never performs. rsa 0.10 replaced 0.9
  on 2026-11-18, which cleared that advisory from the shipped build.
- `sha2` 0.11 (`MIT OR Apache-2.0`): types that supply the RSA DigestInfo OIDs.
  Its digest traits match rsa 0.10. The digests themselves still come from
  tpt-crypto, so tpt-crypto did not need a change.
- `getrandom`, `rustls` (`Apache-2.0 OR ISC OR MIT`). `rustls-webpki` is ISC only, so a
  consumer whose licence policy excludes ISC cannot use this crate as it stands.
- Dev-only: `rustls-rustcrypto` 0.1.0-pre.0 (`MIT OR Apache-2.0`), as the server in handshake tests. Its one remaining advisory (RUSTSEC-2024-0436, `paste`, a build-time macro) is exempted in `deny.toml`.

## Known deviations from tpt-crypto

- tpt-crypto's ECDSA verifier rejects high-S signatures as non-canonical.
  X.509 and TLS verification must accept both `s` and `n - s`, and OpenSSL
  emits high-S about half the time. This crate normalises `s` to low-S before
  calling tpt-crypto. Out-of-range `s` is still rejected.

## Testing

- `cargo test` runs the handshake matrix against a rustls server: every TLS 1.3
  suite and every TLS 1.2 suite, each key-exchange group, and four server key
  types (ECDSA P-256 and P-384, RSA-2048, Ed25519). It also checks that an
  untrusted chain is rejected.
- Server matrix: this provider is the server, for TLS 1.3 (all suites, all groups,
  P-256, P-384 and Ed25519 leaves) and TLS 1.2 (ECDHE-ECDSA suites, all groups, the
  same leaves). The client verifies each handshake and checks the signature scheme.
- Interop: this provider signs, and `rustls-rustcrypto` verifies, for each supported key type.
- Client certificates: ECDSA P-256, ECDSA P-384 and Ed25519 client certs signed by this provider are accepted in TLS 1.3 and 1.2, and an untrusted one is rejected.
- An RSA certificate key is refused at load time.
- Unit tests check RSA PKCS#1 and PSS verification against OpenSSL output, the
  low-S normalisation, and X25519 against RFC 7748 §6.1.
- `tests/fixtures/` holds test-only certificates and leaf keys. They are not
  secrets and must never be used outside tests. The test CA private keys are not
  kept in the repository, so the fixtures cannot be re-issued from it.
