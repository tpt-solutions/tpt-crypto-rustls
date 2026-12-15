// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) TPT Solutions

//! Server-side signing keys, backed by tpt-crypto.
//!
//! Supported private keys are PKCS#8 encodings of Ed25519, NIST P-256 and NIST P-384.
//! RSA keys are refused: tpt-crypto can verify RSA signatures but cannot produce them.
//!
//! Signatures follow the rustls contract: [`Signer::sign`] receives the unhashed message.
//! ECDSA hashes it with the digest of the scheme (SHA-256 for P-256, SHA-384 for P-384),
//! and returns a DER-encoded signature. Nonces are RFC 6979 deterministic, so signing needs
//! no random source.

use std::fmt;
use std::sync::Arc;

use rustls::pki_types::PrivateKeyDer;
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use tpt_crypto_sig::ecdsa::{self, P256, P384};
use tpt_crypto_sig::{ed25519, encoding};

/// Key provider used by [`crate::provider`]. It loads PKCS#8 keys of the supported types.
#[derive(Debug)]
pub(crate) struct TptKeyProvider;

impl rustls::crypto::KeyProvider for TptKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        let der = match &key_der {
            PrivateKeyDer::Pkcs8(pkcs8) => pkcs8.secret_pkcs8_der(),
            _ => {
                return Err(Error::General(
                    "tpt-crypto-rustls loads PKCS#8 private keys only".into(),
                ))
            }
        };
        if let Ok(seed) = encoding::ed25519_seed_from_pkcs8(der) {
            let key = ed25519::SigningKey::from_seed(seed);
            return Ok(Arc::new(TptSigningKey(Arc::new(Key::Ed25519(key)))));
        }
        if let Ok(key) = encoding::p256_private_from_pkcs8(der) {
            return Ok(Arc::new(TptSigningKey(Arc::new(Key::P256(key)))));
        }
        if let Ok(key) = encoding::p384_private_from_pkcs8(der) {
            return Ok(Arc::new(TptSigningKey(Arc::new(Key::P384(key)))));
        }
        Err(Error::General(
            "unsupported private key: expected PKCS#8 Ed25519, P-256 or P-384 (RSA keys cannot be used; tpt-crypto cannot sign with RSA)"
                .into(),
        ))
    }
}

/// The key material, one variant per supported algorithm.
enum Key {
    Ed25519(ed25519::SigningKey),
    P256(ecdsa::SigningKey<P256>),
    P384(ecdsa::SigningKey<P384>),
}

impl Key {
    fn scheme(&self) -> SignatureScheme {
        match self {
            Key::Ed25519(_) => SignatureScheme::ED25519,
            Key::P256(_) => SignatureScheme::ECDSA_NISTP256_SHA256,
            Key::P384(_) => SignatureScheme::ECDSA_NISTP384_SHA384,
        }
    }
}

/// A loaded signing key. Shared between the key and the signers it hands out.
pub(crate) struct TptSigningKey(Arc<Key>);

impl fmt::Debug for TptSigningKey {
    // Never print key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TptSigningKey")
            .field("scheme", &self.0.scheme())
            .finish()
    }
}

impl SigningKey for TptSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.0.scheme();
        if !offered.contains(&scheme) {
            return None;
        }
        Some(Box::new(TptSigner {
            key: Arc::clone(&self.0),
            scheme,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        match *self.0 {
            Key::Ed25519(_) => SignatureAlgorithm::ED25519,
            Key::P256(_) | Key::P384(_) => SignatureAlgorithm::ECDSA,
        }
    }
}

/// One signature with a chosen scheme.
struct TptSigner {
    key: Arc<Key>,
    scheme: SignatureScheme,
}

impl fmt::Debug for TptSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TptSigner")
            .field("scheme", &self.scheme)
            .finish()
    }
}

impl Signer for TptSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // The error is deliberately generic: it must not reveal anything about the key.
        let failed = |_| Error::General("signing failed".into());
        match &*self.key {
            Key::Ed25519(key) => Ok(key.sign(message).to_bytes().to_vec()),
            Key::P256(key) => ecdsa::sign_p256_sha256(key, message)
                .map(|sig| sig.to_der())
                .map_err(failed),
            Key::P384(key) => ecdsa::sign_p384_sha384(key, message)
                .map(|sig| sig.to_der())
                .map_err(failed),
        }
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::KeyProvider;
    use rustls::pki_types::pem::PemObject;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

    fn load(name: &str) -> PrivateKeyDer<'static> {
        let bytes = std::fs::read(format!("{FIXTURES}/{name}")).expect("fixture");
        PrivateKeyDer::from_pem_slice(&bytes).expect("PEM private key")
    }

    fn scheme_of(key: &dyn SigningKey, offered: &[SignatureScheme]) -> Option<SignatureScheme> {
        key.choose_scheme(offered).map(|s| s.scheme())
    }

    #[test]
    fn loads_each_supported_key_type_and_picks_its_scheme() {
        let p = TptKeyProvider;
        let ed = p
            .load_private_key(load("leaf_ed25519.key"))
            .expect("ed25519");
        let p256 = p.load_private_key(load("leaf_p256.key")).expect("p256");
        let p384 = p.load_private_key(load("leaf_p384.key")).expect("p384");

        assert_eq!(ed.algorithm(), SignatureAlgorithm::ED25519);
        assert_eq!(p256.algorithm(), SignatureAlgorithm::ECDSA);
        assert_eq!(
            scheme_of(ed.as_ref(), &[SignatureScheme::ED25519]),
            Some(SignatureScheme::ED25519)
        );
        assert_eq!(
            scheme_of(p256.as_ref(), &[SignatureScheme::ECDSA_NISTP256_SHA256]),
            Some(SignatureScheme::ECDSA_NISTP256_SHA256)
        );
        assert_eq!(
            scheme_of(p384.as_ref(), &[SignatureScheme::ECDSA_NISTP384_SHA384]),
            Some(SignatureScheme::ECDSA_NISTP384_SHA384)
        );
    }

    #[test]
    fn refuses_a_scheme_the_peer_did_not_offer() {
        let p = TptKeyProvider;
        let p256 = p.load_private_key(load("leaf_p256.key")).expect("p256");
        assert!(p256.choose_scheme(&[SignatureScheme::ED25519]).is_none());
        assert!(p256
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .is_none());
    }

    #[test]
    fn refuses_rsa_keys_with_a_clear_error() {
        let err = TptKeyProvider
            .load_private_key(load("leaf_rsa.key"))
            .expect_err("RSA must be refused");
        assert!(err.to_string().contains("RSA"), "{err}");
    }

    #[test]
    fn signatures_verify_under_the_matching_public_key() {
        use sha2::{Digest, Sha256};
        use tpt_crypto_sig::ecdsa::Signature;

        let msg = b"transcript bytes";
        let p = TptKeyProvider;

        // Ed25519: the 64-byte signature verifies under the key's public half.
        let ed_der = load("leaf_ed25519.key");
        let ed_pkcs8 = match &ed_der {
            PrivateKeyDer::Pkcs8(p) => p.secret_pkcs8_der().to_vec(),
            _ => unreachable!("fixture is PKCS#8"),
        };
        let ed_seed = encoding::ed25519_seed_from_pkcs8(&ed_pkcs8).expect("seed");
        let ed_key = ed25519::SigningKey::from_seed(ed_seed);
        let ed = p.load_private_key(ed_der).expect("ed25519");
        let sig = ed
            .choose_scheme(&[SignatureScheme::ED25519])
            .expect("scheme")
            .sign(msg)
            .expect("sign");
        let sig: [u8; 64] = sig.try_into().expect("64 bytes");
        ed_key
            .verifying_key()
            .verify(msg, &ed25519::Signature::from_bytes(sig))
            .expect("ed25519 signature verifies");

        // ECDSA P-256: SHA-256 of the message, DER signature, verified with tpt-crypto.
        let p256_der = load("leaf_p256.key");
        let p256_pkcs8 = match &p256_der {
            PrivateKeyDer::Pkcs8(p) => p.secret_pkcs8_der().to_vec(),
            _ => unreachable!("fixture is PKCS#8"),
        };
        let p256_key = encoding::p256_private_from_pkcs8(&p256_pkcs8).expect("p256");
        let signer = p.load_private_key(p256_der).expect("p256 key");
        let der = signer
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .expect("scheme")
            .sign(msg)
            .expect("sign");
        let sig = Signature::<P256>::from_der(&der).expect("DER signature parses");
        let digest = Sha256::digest(msg);
        p256_key
            .verifying_key()
            .verify_prehash(&digest, &sig)
            .expect("P-256 signature verifies");
    }
}
