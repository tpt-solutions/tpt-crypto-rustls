// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) TPT Solutions

//! Key update at the confidentiality limit.
//!
//! The AES-GCM suites set `confidentiality_limit = 1 << 24`. When a connection
//! has sent that many records, rustls sends a TLS 1.3 `KeyUpdate` before the
//! next application record. This test sends more than the limit over an
//! in-memory connection and checks three things:
//!
//! 1. exactly one `KeyUpdate` record is sent, at the limit;
//! 2. the server decrypts every record, including those after the update;
//! 3. the record sizes agree with the framing, so the classification is sound.
//!
//! It sends 2^24 + 16 records, so it is `#[ignore]`d. Run it in release mode:
//! `cargo test --release --test key_update -- --ignored`.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// On the wire, a record is a 5-byte header, the encrypted content, and a 16-byte tag.
/// An application record carries 1 byte of data and 1 byte of content type.
const APP_RECORD_LEN: usize = 5 + 2 + 16;
/// A KeyUpdate handshake message is 4 bytes of header plus 1 byte of body; with
/// the content type that is a 6-byte plaintext.
const KEY_UPDATE_RECORD_LEN: usize = 5 + 6 + 16;
const LIMIT: u64 = 1 << 24;

fn certs(name: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(&std::fs::read(format!("{FIXTURES}/{name}")).unwrap())
        .collect::<Result<_, _>>()
        .unwrap()
}

fn key(name: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(&std::fs::read(format!("{FIXTURES}/{name}")).unwrap()).unwrap()
}

fn connections() -> (ClientConnection, ServerConnection) {
    let mut provider = tpt_crypto_rustls::provider();
    provider.cipher_suites = vec![tpt_crypto_rustls::TLS13_AES_128_GCM_SHA256];
    provider.kx_groups = vec![&tpt_crypto_rustls::X25519];
    let provider = Arc::new(provider);

    let mut roots = RootCertStore::empty();
    for ca in certs("ca_p256.pem") {
        roots.add(ca).unwrap();
    }
    let client = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs("leaf_p256.pem"), key("leaf_p256.key"))
        .unwrap();

    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    (
        ClientConnection::new(Arc::new(client), name).unwrap(),
        ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

/// Moves handshake bytes between the two ends until neither has more to send.
fn complete_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
    loop {
        let mut to_server = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut to_server).unwrap();
        }
        if !to_server.is_empty() {
            server.read_tls(&mut &to_server[..]).unwrap();
            server.process_new_packets().unwrap();
        }

        let mut to_client = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut to_client).unwrap();
        }
        if !to_client.is_empty() {
            client.read_tls(&mut &to_client[..]).unwrap();
            client.process_new_packets().unwrap();
        }

        if to_server.is_empty() && to_client.is_empty() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
}

#[test]
#[ignore = "sends 2^24 + 16 records; run with --release --ignored"]
fn key_update_is_sent_at_the_aes_gcm_limit_and_decrypts() {
    let (mut client, mut server) = connections();
    complete_handshake(&mut client, &mut server);

    // Each write of one byte produces exactly one application record, so the
    // wire length of each batch identifies what was sent.
    let total = LIMIT + 16;
    let mut wire = Vec::with_capacity(64);
    let mut scratch = [0u8; 1];
    let mut key_update_at: Vec<u64> = Vec::new();
    let mut received: u64 = 0;

    for sent in 0..total {
        client.writer().write_all(b"x").unwrap();
        wire.clear();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        match wire.len() {
            APP_RECORD_LEN => {}
            KEY_UPDATE_RECORD_LEN => key_update_at.push(sent),
            // A KeyUpdate and the application record can share one batch.
            n if n == KEY_UPDATE_RECORD_LEN + APP_RECORD_LEN => key_update_at.push(sent),
            n => panic!("record #{sent}: unexpected wire length {n}"),
        }

        server.read_tls(&mut &wire[..]).unwrap();
        server.process_new_packets().unwrap();
        match server.reader().read(&mut scratch) {
            Ok(n) => received += n as u64,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => panic!("record #{sent}: server read failed: {e}"),
        }
    }

    // The server should have decrypted and delivered every byte.
    loop {
        match server.reader().read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => received += n as u64,
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => panic!("final drain failed: {e}"),
        }
    }
    assert_eq!(received, total, "server did not decrypt every record");

    assert_eq!(
        key_update_at.len(),
        1,
        "expected one KeyUpdate, found {key_update_at:?}"
    );
    let at = key_update_at[0];
    assert!(
        at.abs_diff(LIMIT) <= 1,
        "KeyUpdate sent at record #{at}, expected at the limit {LIMIT}"
    );
}
