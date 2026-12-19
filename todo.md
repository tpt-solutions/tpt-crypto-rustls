# tpt-crypto-rustls — Checklist

Owner: TPT Solutions · License: `MIT OR Apache-2.0`
Master plan: [tpt-kernel/todo.md](../tpt-kernel/todo.md)

Scope: a rustls 0.23 `CryptoProvider` built on `tpt-crypto`. It serves the TLS client
path used by `tpt-mcpbox` (TLS 1.3 and 1.2, webpki server verification, no client
authentication), and the TLS server path used by `pyxis-ingest`.

Status: builds, clippy clean with `-D warnings`, and the handshake matrix passes on both
sides: the client matrix (36 TLS 1.3 and 6 TLS 1.2 combinations), and the server matrix
(TLS 1.3 all suites and groups; TLS 1.2 ECDHE-ECDSA suites and groups; P-256, P-384 and
Ed25519 leaves). Not audited.

---

## Repo and publishing

- [x] Create the GitHub remote and push (done: `origin` is `github.com/tpt-solutions/tpt-crypto-rustls`, `master` at `c9d3d62`)
- [x] Switch the `tpt-crypto` path dependency to a git dependency. Pin moved from `8b73d9b` to `73facaa` (tip of `tpt-crypto` `origin/master`, 2026-12-16): `8b73d9b` predates the PKCS#8 key encodings the server needs.
- [x] Commit the initial tree (done: `c9d3d62 Initial rustls CryptoProvider on tpt-crypto`)

## Server side (done 2026-12-16)

- [x] Server signing keys: PKCS#8 Ed25519, P-256 and P-384, via `tpt-crypto-sig` (`src/sign.rs`). RSA and SEC1 keys are refused.
- [x] Server handshake matrix with this provider as the server, checked by this provider as the client (`tests/handshake.rs`).
- [x] Interop: this provider's signatures verified by `rustls-rustcrypto`.
- [ ] RSA server keys: needs RSA signing in `tpt-crypto-sig` (it verifies only). Not needed if the server certificate is ECDSA or Ed25519.
- [x] Client certificates (`with_client_auth_cert`): the same key loader serves them. A handshake test (`client_certificate_is_signed_by_tpt_and_verified`) checks P-256, P-384 and Ed25519 client certs, signed by this provider, are accepted in TLS 1.3 and 1.2, and an untrusted one is rejected.

## Dependencies

- [ ] Remove the `rsa` crate when `tpt-crypto` gains RSA verification (see `tpt-crypto/todo.md`)
- [x] Dev-only peer advisories: `rustls-rustcrypto` is `MIT OR Apache-2.0`, so it meets the licence rule. Upgrading the peer to 0.1.0-pre.0 cleared eight of the nine exempted advisories; the ninth (`paste`, RUSTSEC-2024-0436, build-time macro, dev-only) is the one exemption left. `ring` was rejected earlier: `Apache-2.0 AND ISC`, Apache-only in effect.
- [ ] Revisit RUSTSEC-2023-0071 (`rsa`) before 2027-02-10, the review date recorded in `tpt-mcpbox/deny.toml`. This repo no longer carries rsa 0.9, so this item is about `tpt-mcpbox` only.

## Correctness

- [ ] Raise upstream that `tpt-crypto`'s `verify_prehash` rejects high-S ECDSA signatures (filed: tpt-solutions/tpt-crypto#25; verified 2026-12-20 with tpt-crypto-made signatures). The adapter currently normalises `s` to low-S; remove that workaround once upstream accepts them
- [x] Assert the negotiated RSA signature scheme in the handshake tests (both TLS versions pin `RSA_PSS_SHA512` for RSA leaves, via a recording verifier wrapper)

## Assurance

- [ ] External audit before the crate carries real traffic
- [ ] Constant-time review of the adapter paths (the underlying primitives are `tpt-crypto`'s responsibility). Reviewed: the adapter has no secret-dependent comparisons. The AEAD tag check is delegated to tpt-crypto, which compares with `Tag::ct_eq`. The all-zero shared-secret test in `src/kx.rs:59` rejects a low-order point and compares no secret. Key-exchange secrets (the X25519 scalar, the Weierstrass scalar and the shared-secret buffers) are now zeroized on drop, with the `zeroize` crate (`Apache-2.0 OR MIT`, used under MIT; already in the lock file through tpt-crypto). Still open: signing keys in `src/sign.rs` are held by `Arc<Key>` inside tpt-crypto types, which this adapter does not control. The scalar multiplication's constant-time behaviour is tpt-crypto's, and is not verified here.

## Documentation

- [x] Keep the test CA private keys out of the repo; the fixtures cannot be re-issued without them. The tracked CA files hold certificates only (checked), the README says so, and `.gitignore` now blocks `*ca*.key` and similar names.

## Overlap with `tpt-crypto`

- [x] Consolidated (PR: tpt-solutions/tpt-crypto#26, retires the example). `tpt-crypto/examples/src/rustls_provider.rs` already implemented a TLS 1.3 provider on the same primitives (X25519 and Ed25519 only, no RSA, no TLS 1.2). Decide whether to consolidate onto this crate, and retire the example, or keep both with clear scopes. Findings (2026-12-20): the example is demo-only. Its client accepts any server certificate (`AcceptAny`, no chain or name check), its key provider ignores the loaded key and signs with a fixed seed (`demo_seed`), and its certificate is hand-built. This crate verifies chains with webpki, loads the caller's PKCS#8 keys, and is tested against an independent peer. Recommendation: retire the example's provider and point it at this crate. Not done here, because the example lives in `tpt-crypto`.

## Review (2026-12-20)

Done in this round:

- [x] CI workflow (`.github/workflows/ci.yml`): tests with `--locked`, `cargo fmt --check`, clippy with `-D warnings`, docs with `RUSTDOCFLAGS=-D warnings`, `cargo deny`, and a build on the MSRV. Not yet run on GitHub Actions; the same commands pass locally.
- [x] MSRV corrected from 1.84 to 1.89. The declared 1.84 failed: `aes` 0.9.4 needs rustc 1.89, and `sha2` 0.11.1 needs 1.88. Tests pass on 1.89.
- [x] Broken doc link to the private `sign` module removed.
- [x] The client-certificate test now asserts that the server received the exact certificate the client sent (`handshake_peer`).

Bugs and risks:

- [x] `confidentiality_limit`: the AES-GCM suites now use `1 << 24`, and ChaCha20-Poly1305 keeps `u64::MAX`. These are rustls 0.23.46's values (checked in its source). `tests/limits.rs` pins them. `tests/key_update.rs` (ignored; a CI job runs it in release) sends 2^24 + 16 records and checks the KeyUpdate arrives at the limit and that the server decrypts everything. A mutation check (limit removed) makes it fail.
- [ ] Signing keys are not zeroized. The signer holds tpt-crypto key types, so this needs an upstream change.

Missing:

- [ ] CHANGELOG.md.
- [ ] SECURITY.md with a reporting address.
- [ ] CONTRIBUTING.md.
- [ ] Known-answer test vectors (Wycheproof or NIST) for the ECDSA, AEAD and X25519 adapter paths.
- [ ] `cargo-fuzz` targets for the record layer and handshake message parsing.
- [ ] Publishing to crates.io. Blocked: the tpt-crypto dependencies are git pins.

Adoption:

- [ ] `examples/client.rs` and `examples/server.rs`, plus an mTLS pair.
- [ ] One-call config helpers, for example `client_config(roots)` and `server_config(cert_pem, key_pem)`, so users don't wire the webpki verifier and the provider by hand. Check the API with the owner first.
- [ ] Templates for `tpt-mcpbox` (client) and `pyxis-ingest` (server).
- [ ] A `tlsprobe <host>` diagnostic that prints the negotiated version, suite, group and chain.
- [ ] A script that regenerates the test certificates from a CA key kept outside the repo.

Automation:

- [ ] Dependabot or Renovate, so the tpt-crypto git pin and the rustls versions don't drift silently.
- [ ] `cargo-semver-checks` and an SBOM job, as in tpt-crypto.
- [ ] Conformance run against OpenSSL and BoringSSL as external peers in CI. These are separate binaries, not Cargo dependencies.

Possible additions:

- [ ] Hybrid post-quantum key exchange, `X25519MLKEM768`. Check first that tpt-crypto's ML-KEM is usable.
