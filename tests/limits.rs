// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) TPT Solutions

//! Confidentiality limits: the record count after which rustls must update the
//! traffic keys. AES-GCM suites use rustls's value (`1 << 24`); ChaCha20-Poly1305
//! keeps `u64::MAX`, as rustls does.

use rustls::SupportedCipherSuite;

fn limit(suite: SupportedCipherSuite) -> u64 {
    match suite {
        SupportedCipherSuite::Tls13(s) => s.common.confidentiality_limit,
        SupportedCipherSuite::Tls12(s) => s.common.confidentiality_limit,
    }
}

#[test]
fn aes_gcm_suites_use_the_rustls_limit() {
    let gcm = [
        tpt_crypto_rustls::TLS13_AES_128_GCM_SHA256,
        tpt_crypto_rustls::TLS13_AES_256_GCM_SHA384,
        tpt_crypto_rustls::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        tpt_crypto_rustls::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        tpt_crypto_rustls::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        tpt_crypto_rustls::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ];
    for suite in gcm {
        assert_eq!(limit(suite), 1 << 24, "{:?}", suite.suite());
    }
}

#[test]
fn chacha_suites_keep_the_unbounded_limit() {
    let chacha = [
        tpt_crypto_rustls::TLS13_CHACHA20_POLY1305_SHA256,
        tpt_crypto_rustls::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        tpt_crypto_rustls::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    for suite in chacha {
        assert_eq!(limit(suite), u64::MAX, "{:?}", suite.suite());
    }
}
