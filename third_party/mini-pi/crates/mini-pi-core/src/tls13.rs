//! RFC 8446 TLS 1.3 Client (`TLS_CHACHA20_POLY1305_SHA256` `0x1303`, `x25519` `0x001d`).
//!
//! Zero external dependencies, `#![no_std]` + `alloc`, 100% pure-integer constant-time crypto,
//! fail-closed cryptographic SPKI SHA-256 certificate pinning, and volatile zeroization of all
//! ephemeral and handshake key material.

use crate::crypto::chacha20::{ChaCha20Poly1305, KEY_LEN, NONCE_LEN, TAG_LEN};
use crate::crypto::ed25519;
use crate::crypto::p256;
use crate::crypto::rsa_pss;
use crate::crypto::sha256::{
    SHA256_LEN, Sha256, ct_eq, derive_secret, hkdf_expand_label, hkdf_extract, hmac_sha256, sha256,
};
use crate::crypto::x25519::{x25519, x25519_public_key};
use crate::crypto::x509::{PublicKey, X509Error, parse_certificate};
use crate::crypto::zeroize;
use crate::protocol::parse_ipv4;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// TLS 1.3 cipher suite `TLS_CHACHA20_POLY1305_SHA256`.
pub const CIPHER_SUITE_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// TLS 1.3 NamedGroup `x25519`.
pub const NAMED_GROUP_X25519: u16 = 0x001d;
/// TLS 1.3 protocol version.
pub const TLS_VERSION_1_3: u16 = 0x0304;
/// TLS 1.2 legacy record/handshake version.
const TLS_VERSION_1_2: u16 = 0x0303;

/// Maximum TLS 1.3 plaintext record fragment length (RFC 8446 §5.1).
pub const MAX_PLAINTEXT_RECORD: usize = 16_384;
/// Maximum TLS 1.3 encrypted record length including inner content type, padding, and AEAD tag (RFC 8446 §5.2).
pub const MAX_CIPHERTEXT_RECORD: usize = MAX_PLAINTEXT_RECORD + 256;
/// Maximum single handshake message size accepted (64 KiB cap to protect bounded sandboxes).
const MAX_HANDSHAKE_MSG_LEN: usize = 64 * 1024;
/// Maximum consecutive ChangeCipherSpec or empty records tolerated.
const MAX_SKIPPED_RECORDS: usize = 8;

// Record content types (RFC 8446 §5.1)
const CT_CHANGE_CIPHER_SPEC: u8 = 20;
const CT_ALERT: u8 = 21;
const CT_HANDSHAKE: u8 = 22;
const CT_APPLICATION_DATA: u8 = 23;

// Handshake message types (RFC 8446 §4)
const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

// Extension types
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;

// TLS 1.3 SignatureScheme identifiers (RFC 8446 §4.2.3)
const SIG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
const SIG_ED25519: u16 = 0x0807;

// Alert descriptions
const ALERT_WARNING: u8 = 1;
const ALERT_CLOSE_NOTIFY: u8 = 0;

/// RFC 8446 §4.1.3 special ServerHello.random sentinel indicating HelloRetryRequest.
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Underlying byte-stream transport (TCP socket on VexelOS, `TcpStream` in host tests).
pub trait TlsTransport {
    fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError>;
    fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, TlsError>;
}

/// TLS 1.3 client configuration (fail-closed pinning by default).
#[derive(Debug, Clone, Copy)]
pub struct TlsConfig<'a> {
    /// Optional SNI hostname (sent only for non-IP DNS hostnames per RFC 6066 §3).
    pub server_name: Option<&'a str>,
    /// SHA-256 hash of the server leaf certificate's DER `SubjectPublicKeyInfo` (`SPKI`).
    /// REQUIRED unless `allow_unpinned == true`.
    pub pinned_spki_sha256: Option<[u8; 32]>,
    /// Explicit opt-in to skip SPKI pin verification (default `false` — fail-closed!).
    pub allow_unpinned: bool,
}

impl<'a> Default for TlsConfig<'a> {
    fn default() -> Self {
        Self {
            server_name: None,
            pinned_spki_sha256: None,
            allow_unpinned: false,
        }
    }
}

/// TLS 1.3 error type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsError {
    Transport(String),
    PinRequired,
    CertificatePinMismatch { expected: [u8; 32], actual: [u8; 32] },
    BadCertificateVerify,
    BadFinished,
    HelloRetryRequestUnsupported,
    UnsupportedVersion(u16),
    UnsupportedCipherSuite(u16),
    InvalidKeyShare,
    LowOrderPeerKey,
    CertificateParseError(X509Error),
    UnexpectedMessage,
    RecordTooLarge,
    DecryptFailed,
    Alert { level: u8, description: u8 },
    UnexpectedEof,
    SequenceOverflow,
    Protocol(&'static str),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(msg) => write!(f, "TLS transport error: {msg}"),
            Self::PinRequired => write!(f, "TLS SPKI pin required (allow_unpinned is false)"),
            Self::CertificatePinMismatch { .. } => {
                write!(f, "TLS server certificate SPKI SHA-256 pin mismatch")
            }
            Self::BadCertificateVerify => {
                write!(f, "TLS server CertificateVerify cryptographic signature verification failed")
            }
            Self::BadFinished => write!(f, "TLS server Finished verify_data mismatch"),
            Self::HelloRetryRequestUnsupported => {
                write!(f, "TLS server sent unsupported HelloRetryRequest")
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported TLS version 0x{v:04x}"),
            Self::UnsupportedCipherSuite(cs) => write!(f, "unsupported TLS cipher suite 0x{cs:04x}"),
            Self::InvalidKeyShare => write!(f, "invalid or missing TLS x25519 key_share"),
            Self::LowOrderPeerKey => write!(f, "TLS peer sent low-order x25519 key share"),
            Self::CertificateParseError(e) => write!(f, "TLS certificate parse error: {e}"),
            Self::UnexpectedMessage => write!(f, "unexpected TLS handshake or record message"),
            Self::RecordTooLarge => write!(f, "TLS record exceeds RFC 8446 maximum size"),
            Self::DecryptFailed => write!(f, "TLS AEAD record decryption/authentication failed"),
            Self::Alert { level, description } => {
                write!(f, "TLS peer sent alert (level={level}, desc={description})")
            }
            Self::UnexpectedEof => write!(f, "unexpected EOF during TLS stream read"),
            Self::SequenceOverflow => write!(f, "TLS record sequence number overflow"),
            Self::Protocol(msg) => write!(f, "TLS protocol error: {msg}"),
        }
    }
}

struct TrafficCipher {
    aead: ChaCha20Poly1305,
    iv: [u8; NONCE_LEN],
    seq: u64,
}

impl Drop for TrafficCipher {
    fn drop(&mut self) {
        zeroize(&mut self.iv);
    }
}

impl TrafficCipher {
    fn from_traffic_secret(secret: &[u8; SHA256_LEN]) -> Result<Self, TlsError> {
        let mut key = [0u8; KEY_LEN];
        let mut iv = [0u8; NONCE_LEN];
        hkdf_expand_label(secret, b"key", b"", &mut key)
            .map_err(|_| TlsError::Protocol("HKDF key derivation failed"))?;
        hkdf_expand_label(secret, b"iv", b"", &mut iv)
            .map_err(|_| TlsError::Protocol("HKDF iv derivation failed"))?;
        let aead = ChaCha20Poly1305::new(&key);
        zeroize(&mut key);
        Ok(Self { aead, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> Result<[u8; NONCE_LEN], TlsError> {
        if self.seq == u64::MAX {
            return Err(TlsError::SequenceOverflow);
        }
        let seq_bytes = self.seq.to_be_bytes();
        self.seq += 1;
        let mut nonce = self.iv;
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        Ok(nonce)
    }

    fn encrypt_record(
        &mut self,
        inner_ct: u8,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        if payload.len() > MAX_PLAINTEXT_RECORD {
            return Err(TlsError::RecordTooLarge);
        }
        let ct_len = payload.len() + 1 + TAG_LEN;
        if ct_len > MAX_CIPHERTEXT_RECORD {
            return Err(TlsError::RecordTooLarge);
        }

        let header = [
            CT_APPLICATION_DATA,
            (TLS_VERSION_1_2 >> 8) as u8,
            TLS_VERSION_1_2 as u8,
            (ct_len >> 8) as u8,
            ct_len as u8,
        ];
        out.clear();
        out.reserve(5 + ct_len);
        out.extend_from_slice(&header);
        out.extend_from_slice(payload);
        out.push(inner_ct);
        out.resize(5 + ct_len, 0);

        let nonce = self.next_nonce()?;
        self.aead
            .seal_in_place(&nonce, &header, &mut out[5..])
            .map_err(|_| TlsError::Protocol("AEAD seal failed"))?;
        Ok(())
    }

    fn decrypt_record(&mut self, header: &[u8; 5], body: &mut [u8]) -> Result<(u8, usize), TlsError> {
        if body.len() < 1 + TAG_LEN || body.len() > MAX_CIPHERTEXT_RECORD {
            return Err(TlsError::RecordTooLarge);
        }
        let nonce = self.next_nonce()?;
        let pt_len = self
            .aead
            .open_in_place(&nonce, header, body)
            .map_err(|_| TlsError::DecryptFailed)?;

        // RFC 8446 §5.4: strip trailing zero padding; last non-zero byte is inner content type
        let mut end = pt_len;
        while end > 0 && body[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(TlsError::Protocol("TLSInnerPlaintext missing content type"));
        }
        let inner_ct = body[end - 1];
        Ok((inner_ct, end - 1))
    }
}

/// Stateful RFC 8446 TLS 1.3 client over any [`TlsTransport`].
pub struct Tls13Client<T: TlsTransport> {
    transport: Option<T>,
    tx: TrafficCipher,
    rx: TrafficCipher,
    peer_spki_sha256: [u8; 32],
    record_buf: Vec<u8>,
    app_rx_buf: Vec<u8>,
    app_rx_pos: usize,
    post_hs_buf: Vec<u8>,
    eof: bool,
    closed_tx: bool,
}

impl<T: TlsTransport> Drop for Tls13Client<T> {
    fn drop(&mut self) {
        zeroize(&mut self.record_buf);
        zeroize(&mut self.app_rx_buf);
        zeroize(&mut self.post_hs_buf);
    }
}

impl<T: TlsTransport> Tls13Client<T> {
    /// Perform a full RFC 8446 TLS 1.3 handshake (`TLS_CHACHA20_POLY1305_SHA256`, `x25519`)
    /// using a 64-byte CSPRNG seed (`seed[0..32]` = `client_random`, `seed[32..64]` = `x25519_sk`).
    pub fn connect(
        mut transport: T,
        config: &TlsConfig<'_>,
        mut csprng_seed: [u8; 64],
    ) -> Result<Self, TlsError> {
        // Fail-closed before emitting any handshake bytes if no pin is configured
        if config.pinned_spki_sha256.is_none() && !config.allow_unpinned {
            zeroize(&mut csprng_seed);
            return Err(TlsError::PinRequired);
        }

        let mut client_random = [0u8; 32];
        let mut x25519_sk = [0u8; 32];
        client_random.copy_from_slice(&csprng_seed[..32]);
        x25519_sk.copy_from_slice(&csprng_seed[32..64]);
        zeroize(&mut csprng_seed);

        let client_pk = x25519_public_key(&x25519_sk);
        let mut transcript = Sha256::new();
        let mut record_buf = Vec::new();

        // 1. Build and transmit ClientHello
        let (ch_msg, offered_sni) = build_client_hello(&client_random, &client_pk, config.server_name);
        transcript.update(&ch_msg);

        let mut ch_record = Vec::with_capacity(5 + ch_msg.len());
        ch_record.push(CT_HANDSHAKE);
        ch_record.push(0x03);
        ch_record.push(0x01); // RFC 8446 §5.1 legacy_record_version for initial ClientHello
        ch_record.push((ch_msg.len() >> 8) as u8);
        ch_record.push(ch_msg.len() as u8);
        ch_record.extend_from_slice(&ch_msg);

        if let Err(e) = transport.write_all(&ch_record) {
            zeroize(&mut x25519_sk);
            return Err(e);
        }

        // 2. Receive plaintext ServerHello (ignoring any compatibility ChangeCipherSpec records)
        let mut hs_buf = Vec::new();
        let sh_raw = match read_next_handshake_msg(&mut transport, None, &mut hs_buf, &mut record_buf)
        {
            Ok(m) => m,
            Err(e) => {
                zeroize(&mut x25519_sk);
                return Err(e);
            }
        };
        if !hs_buf.is_empty() {
            zeroize(&mut x25519_sk);
            return Err(TlsError::UnexpectedMessage);
        }
        if sh_raw[0] != HS_SERVER_HELLO {
            zeroize(&mut x25519_sk);
            return Err(TlsError::UnexpectedMessage);
        }

        let server_pk = match parse_server_hello(&sh_raw[4..]) {
            Ok(pk) => pk,
            Err(e) => {
                zeroize(&mut x25519_sk);
                return Err(e);
            }
        };

        // 3. X25519 ECDHE & RFC 8446 §7.1 Handshake Key Schedule
        let mut shared_secret = match x25519(&x25519_sk, &server_pk) {
            Ok(s) => s,
            Err(_) => {
                zeroize(&mut x25519_sk);
                return Err(TlsError::LowOrderPeerKey);
            }
        };
        zeroize(&mut x25519_sk);

        transcript.update(&sh_raw);
        let ch_sh_hash = transcript.clone().finalize();
        let empty_hash = sha256(b"");

        let mut early_secret = hkdf_extract(&[0u8; SHA256_LEN], &[0u8; SHA256_LEN]);
        let mut derived_early = derive_secret(&early_secret, b"derived", &empty_hash);
        let mut handshake_secret = hkdf_extract(&derived_early, &shared_secret);
        let mut c_hs_traffic = derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash);
        let mut s_hs_traffic = derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash);
        let mut derived_hs = derive_secret(&handshake_secret, b"derived", &empty_hash);
        let mut master_secret = hkdf_extract(&derived_hs, &[0u8; SHA256_LEN]);

        zeroize(&mut shared_secret);
        zeroize(&mut early_secret);
        zeroize(&mut derived_early);
        zeroize(&mut handshake_secret);
        zeroize(&mut derived_hs);

        let hs_res = complete_encrypted_handshake(
            &mut transport,
            config,
            offered_sni,
            &mut transcript,
            &mut hs_buf,
            &mut record_buf,
            &c_hs_traffic,
            &s_hs_traffic,
            &master_secret,
        );

        zeroize(&mut c_hs_traffic);
        zeroize(&mut s_hs_traffic);
        zeroize(&mut master_secret);
        zeroize(&mut hs_buf);

        let (tx, rx, peer_spki_sha256) = match hs_res {
            Ok(v) => v,
            Err(e) => {
                zeroize(&mut record_buf);
                return Err(e);
            }
        };

        Ok(Self {
            transport: Some(transport),
            tx,
            rx,
            peer_spki_sha256,
            record_buf,
            app_rx_buf: Vec::new(),
            app_rx_pos: 0,
            post_hs_buf: Vec::new(),
            eof: false,
            closed_tx: false,
        })
    }

    /// SHA-256 digest of the verified peer leaf certificate's DER `SubjectPublicKeyInfo`.
    pub fn peer_spki_sha256(&self) -> [u8; 32] {
        self.peer_spki_sha256
    }

    /// Encrypt and send application data (automatically chunked to RFC 8446 16 KiB max records).
    pub fn write_app_data(&mut self, data: &[u8]) -> Result<(), TlsError> {
        if self.closed_tx {
            return Err(TlsError::Protocol("TLS connection already closed for writing"));
        }
        for chunk in data.chunks(MAX_PLAINTEXT_RECORD) {
            self.tx
                .encrypt_record(CT_APPLICATION_DATA, chunk, &mut self.record_buf)?;
            self.transport
                .as_mut()
                .expect("Tls13Client transport present")
                .write_all(&self.record_buf)?;
        }
        Ok(())
    }

    /// Decrypt and read application data into `out`.
    ///
    /// Automatically skips post-handshake `NewSessionTicket (4)` messages and returns `Ok(0)`
    /// cleanly on `CloseNotify (0)` alert or clean record-boundary EOF.
    pub fn read_app_data(&mut self, out: &mut [u8]) -> Result<usize, TlsError> {
        if out.is_empty() {
            return Ok(0);
        }

        if self.app_rx_pos < self.app_rx_buf.len() {
            let avail = self.app_rx_buf.len() - self.app_rx_pos;
            let take = avail.min(out.len());
            out[..take].copy_from_slice(&self.app_rx_buf[self.app_rx_pos..self.app_rx_pos + take]);
            self.app_rx_pos += take;
            if self.app_rx_pos >= self.app_rx_buf.len() {
                self.app_rx_buf.clear();
                self.app_rx_pos = 0;
            }
            return Ok(take);
        }

        if self.eof {
            return Ok(0);
        }

        let mut skipped = 0usize;
        loop {
            let Some((outer_ct, header, body_len)) = read_raw_record(
                self.transport
                    .as_mut()
                    .expect("Tls13Client transport present"),
                &mut self.record_buf,
                true,
            )?
            else {
                self.eof = true;
                return Ok(0);
            };

            // RFC 8446 §5: all records in the encrypted application phase MUST be AEAD-protected
            // (outer_ct == CT_APPLICATION_DATA). Unauthenticated plaintext alerts are rejected.
            if outer_ct != CT_APPLICATION_DATA {
                return Err(TlsError::UnexpectedMessage);
            }

            let (inner_ct, pt_len) = self
                .rx
                .decrypt_record(&header, &mut self.record_buf[..body_len])?;

            match inner_ct {
                CT_APPLICATION_DATA => {
                    if pt_len == 0 {
                        skipped += 1;
                        if skipped > MAX_SKIPPED_RECORDS {
                            return Err(TlsError::Protocol("too many empty application records"));
                        }
                        continue;
                    }
                    let take = pt_len.min(out.len());
                    out[..take].copy_from_slice(&self.record_buf[..take]);
                    if take < pt_len {
                        self.app_rx_buf.clear();
                        self.app_rx_buf.extend_from_slice(&self.record_buf[take..pt_len]);
                        self.app_rx_pos = 0;
                    }
                    return Ok(take);
                }
                CT_HANDSHAKE => {
                    // RFC 8446 §5.4: zero-length Handshake fragments MUST NOT be sent.
                    if pt_len == 0 {
                        return Err(TlsError::Protocol("zero-length handshake record fragment"));
                    }
                    // Consume post-handshake NewSessionTicket (4) messages cleanly
                    self.post_hs_buf.extend_from_slice(&self.record_buf[..pt_len]);
                    drain_post_handshake_messages(&mut self.post_hs_buf)?;
                    skipped += 1;
                    if skipped > MAX_SKIPPED_RECORDS * 2 {
                        return Err(TlsError::Protocol("excessive post-handshake messages"));
                    }
                }
                CT_ALERT => {
                    if pt_len != 2 {
                        return Err(TlsError::Protocol("malformed encrypted alert record"));
                    }
                    let level = self.record_buf[0];
                    let desc = self.record_buf[1];
                    if desc == ALERT_CLOSE_NOTIFY {
                        self.eof = true;
                        return Ok(0);
                    }
                    return Err(TlsError::Alert {
                        level,
                        description: desc,
                    });
                }
                _ => return Err(TlsError::UnexpectedMessage),
            }
        }
    }

    /// Send an encrypted `close_notify` alert to cleanly shut down the TLS session.
    pub fn close(&mut self) -> Result<(), TlsError> {
        if self.closed_tx {
            return Ok(());
        }
        self.closed_tx = true;
        let alert = [ALERT_WARNING, ALERT_CLOSE_NOTIFY];
        self.tx.encrypt_record(CT_ALERT, &alert, &mut self.record_buf)?;
        let record_buf = &self.record_buf;
        self.transport
            .as_mut()
            .expect("Tls13Client transport present")
            .write_all(record_buf)
    }

    /// Consume the client and return the underlying transport.
    pub fn into_inner(mut self) -> T {
        self.transport
            .take()
            .expect("Tls13Client transport present")
    }
}

#[allow(clippy::too_many_arguments)]
fn complete_encrypted_handshake<T: TlsTransport>(
    transport: &mut T,
    config: &TlsConfig<'_>,
    offered_sni: bool,
    transcript: &mut Sha256,
    hs_buf: &mut Vec<u8>,
    record_buf: &mut Vec<u8>,
    c_hs_traffic: &[u8; SHA256_LEN],
    s_hs_traffic: &[u8; SHA256_LEN],
    master_secret: &[u8; SHA256_LEN],
) -> Result<(TrafficCipher, TrafficCipher, [u8; 32]), TlsError> {
    let mut tx_hs = TrafficCipher::from_traffic_secret(c_hs_traffic)?;
    let mut rx_hs = TrafficCipher::from_traffic_secret(s_hs_traffic)?;

    // 4a. EncryptedExtensions (8)
    let ee_raw = read_next_handshake_msg(transport, Some(&mut rx_hs), hs_buf, record_buf)?;
    if ee_raw[0] != HS_ENCRYPTED_EXTENSIONS {
        return Err(TlsError::UnexpectedMessage);
    }
    validate_encrypted_extensions(&ee_raw[4..], offered_sni)?;
    transcript.update(&ee_raw);

    // 4b. Certificate (11)
    let cert_raw = read_next_handshake_msg(transport, Some(&mut rx_hs), hs_buf, record_buf)?;
    if cert_raw[0] != HS_CERTIFICATE {
        return Err(TlsError::UnexpectedMessage);
    }
    let leaf_der = parse_certificate_message(&cert_raw[4..])?;
    let cert_info = parse_certificate(leaf_der).map_err(TlsError::CertificateParseError)?;
    let peer_spki_sha256 = cert_info.spki_sha256;

    if let Some(expected_pin) = config.pinned_spki_sha256 {
        if !ct_eq(&peer_spki_sha256, &expected_pin) {
            return Err(TlsError::CertificatePinMismatch {
                expected: expected_pin,
                actual: peer_spki_sha256,
            });
        }
    } else if !config.allow_unpinned {
        return Err(TlsError::PinRequired);
    } else if let Some(host) = config.server_name {
        if !cert_info.matches_host(host) {
            return Err(TlsError::Protocol("certificate SAN/CN mismatch"));
        }
    }
    transcript.update(&cert_raw);

    // 4c. CertificateVerify (15) — cryptographic verification over Transcript-Hash(CH..Certificate)
    let cv_raw = read_next_handshake_msg(transport, Some(&mut rx_hs), hs_buf, record_buf)?;
    if cv_raw[0] != HS_CERTIFICATE_VERIFY {
        return Err(TlsError::UnexpectedMessage);
    }
    let cv_transcript_hash = transcript.clone().finalize();
    verify_certificate_verify(&cv_raw[4..], &cv_transcript_hash, &cert_info.public_key)?;
    transcript.update(&cv_raw);

    // 4d. Server Finished (20)
    let sfin_raw = read_next_handshake_msg(transport, Some(&mut rx_hs), hs_buf, record_buf)?;
    if sfin_raw[0] != HS_FINISHED {
        return Err(TlsError::UnexpectedMessage);
    }
    if !hs_buf.is_empty() {
        return Err(TlsError::UnexpectedMessage);
    }
    let server_verify_data = &sfin_raw[4..];
    if server_verify_data.len() != SHA256_LEN {
        return Err(TlsError::BadFinished);
    }

    let pre_sfin_hash = transcript.clone().finalize();
    let mut s_fin_key = [0u8; SHA256_LEN];
    hkdf_expand_label(s_hs_traffic, b"finished", b"", &mut s_fin_key)
        .map_err(|_| TlsError::Protocol("HKDF server finished key failed"))?;
    let expected_sfin = hmac_sha256(&s_fin_key, &pre_sfin_hash);
    zeroize(&mut s_fin_key);

    if !ct_eq(&expected_sfin, server_verify_data) {
        return Err(TlsError::BadFinished);
    }
    transcript.update(&sfin_raw);
    let sfin_hash = transcript.clone().finalize();

    // 5. Client Finished (20) encrypted with client handshake traffic keys
    let mut c_fin_key = [0u8; SHA256_LEN];
    hkdf_expand_label(c_hs_traffic, b"finished", b"", &mut c_fin_key)
        .map_err(|_| TlsError::Protocol("HKDF client finished key failed"))?;
    let c_verify_data = hmac_sha256(&c_fin_key, &sfin_hash);
    zeroize(&mut c_fin_key);

    let mut cfin_msg = [0u8; 4 + SHA256_LEN];
    cfin_msg[0] = HS_FINISHED;
    cfin_msg[1] = 0;
    cfin_msg[2] = 0;
    cfin_msg[3] = SHA256_LEN as u8;
    cfin_msg[4..].copy_from_slice(&c_verify_data);

    tx_hs.encrypt_record(CT_HANDSHAKE, &cfin_msg, record_buf)?;
    transport.write_all(record_buf)?;

    // 6. Derive Application Traffic Secrets from Transcript-Hash(ClientHello..server Finished)
    let mut c_ap_traffic = derive_secret(master_secret, b"c ap traffic", &sfin_hash);
    let mut s_ap_traffic = derive_secret(master_secret, b"s ap traffic", &sfin_hash);

    let tx_ap = TrafficCipher::from_traffic_secret(&c_ap_traffic);
    let rx_ap = TrafficCipher::from_traffic_secret(&s_ap_traffic);
    zeroize(&mut c_ap_traffic);
    zeroize(&mut s_ap_traffic);

    Ok((tx_ap?, rx_ap?, peer_spki_sha256))
}

fn drain_post_handshake_messages(buf: &mut Vec<u8>) -> Result<(), TlsError> {
    let mut pos = 0usize;
    while buf.len() - pos >= 4 {
        let msg_type = buf[pos];
        let msg_len = ((usize::from(buf[pos + 1])) << 16)
            | ((usize::from(buf[pos + 2])) << 8)
            | usize::from(buf[pos + 3]);
        if msg_len > MAX_HANDSHAKE_MSG_LEN {
            return Err(TlsError::RecordTooLarge);
        }
        if msg_type != HS_NEW_SESSION_TICKET {
            return Err(TlsError::UnexpectedMessage);
        }
        let total = 4 + msg_len;
        if buf.len() - pos < total {
            break;
        }
        pos += total;
    }
    if pos > 0 {
        buf.drain(..pos);
    }
    if buf.len() > MAX_HANDSHAKE_MSG_LEN {
        return Err(TlsError::RecordTooLarge);
    }
    Ok(())
}

fn read_exact_from<T: TlsTransport>(
    transport: &mut T,
    buf: &mut [u8],
    allow_eof_at_start: bool,
) -> Result<bool, TlsError> {
    let mut off = 0usize;
    while off < buf.len() {
        let n = transport.read_some(&mut buf[off..])?;
        if n == 0 {
            if off == 0 && allow_eof_at_start {
                return Ok(false);
            }
            return Err(TlsError::UnexpectedEof);
        }
        off += n;
    }
    Ok(true)
}

fn read_raw_record<T: TlsTransport>(
    transport: &mut T,
    record_buf: &mut Vec<u8>,
    allow_clean_eof: bool,
) -> Result<Option<(u8, [u8; 5], usize)>, TlsError> {
    let mut header = [0u8; 5];
    if !read_exact_from(transport, &mut header, allow_clean_eof)? {
        return Ok(None);
    }

    let content_type = header[0];
    let version = u16::from_be_bytes([header[1], header[2]]);
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));

    // Accept TLS 1.0..1.2 legacy record versions (RFC 8446 §5.1)
    if version != TLS_VERSION_1_2 && version != 0x0301 && version != 0x0302 {
        return Err(TlsError::UnsupportedVersion(version));
    }
    if len > MAX_CIPHERTEXT_RECORD {
        return Err(TlsError::RecordTooLarge);
    }

    record_buf.resize(len, 0);
    if len > 0 {
        read_exact_from(transport, &mut record_buf[..len], false)?;
    }

    Ok(Some((content_type, header, len)))
}

fn read_next_handshake_msg<T: TlsTransport>(
    transport: &mut T,
    mut rx_cipher: Option<&mut TrafficCipher>,
    hs_buf: &mut Vec<u8>,
    record_buf: &mut Vec<u8>,
) -> Result<Vec<u8>, TlsError> {
    let mut ccs_seen = 0usize;
    loop {
        if hs_buf.len() >= 4 {
            let msg_len = ((usize::from(hs_buf[1])) << 16)
                | ((usize::from(hs_buf[2])) << 8)
                | usize::from(hs_buf[3]);
            if msg_len > MAX_HANDSHAKE_MSG_LEN {
                return Err(TlsError::RecordTooLarge);
            }
            let total = 4 + msg_len;
            if hs_buf.len() >= total {
                let msg = hs_buf[..total].to_vec();
                hs_buf.drain(..total);
                return Ok(msg);
            }
        }

        let Some((outer_ct, header, body_len)) = read_raw_record(transport, record_buf, false)?
        else {
            return Err(TlsError::UnexpectedEof);
        };

        // RFC 8446 §5 middlebox compatibility: silently ignore valid unencrypted ChangeCipherSpec
        if outer_ct == CT_CHANGE_CIPHER_SPEC {
            if body_len != 1 || record_buf[0] != 1 {
                return Err(TlsError::Protocol("invalid ChangeCipherSpec record"));
            }
            ccs_seen += 1;
            if ccs_seen > MAX_SKIPPED_RECORDS {
                return Err(TlsError::Protocol("too many ChangeCipherSpec records"));
            }
            continue;
        }

        if outer_ct == CT_ALERT {
            if body_len == 2 {
                return Err(TlsError::Alert {
                    level: record_buf[0],
                    description: record_buf[1],
                });
            }
            return Err(TlsError::Protocol("malformed plaintext alert"));
        }

        match rx_cipher.as_deref_mut() {
            None => {
                if outer_ct != CT_HANDSHAKE || body_len == 0 {
                    return Err(TlsError::UnexpectedMessage);
                }
                if hs_buf.len() + body_len > MAX_HANDSHAKE_MSG_LEN + 4 {
                    return Err(TlsError::RecordTooLarge);
                }
                hs_buf.extend_from_slice(&record_buf[..body_len]);
            }
            Some(cipher) => {
                if outer_ct != CT_APPLICATION_DATA {
                    return Err(TlsError::UnexpectedMessage);
                }
                let (inner_ct, pt_len) = cipher.decrypt_record(&header, &mut record_buf[..body_len])?;
                match inner_ct {
                    CT_HANDSHAKE => {
                        // RFC 8446 §5.4: zero-length Handshake fragments MUST NOT be sent.
                        if pt_len == 0 {
                            return Err(TlsError::Protocol("zero-length handshake record fragment"));
                        }
                        if hs_buf.len() + pt_len > MAX_HANDSHAKE_MSG_LEN + 4 {
                            return Err(TlsError::RecordTooLarge);
                        }
                        hs_buf.extend_from_slice(&record_buf[..pt_len]);
                    }
                    CT_ALERT => {
                        if pt_len != 2 {
                            return Err(TlsError::Protocol("malformed encrypted alert"));
                        }
                        return Err(TlsError::Alert {
                            level: record_buf[0],
                            description: record_buf[1],
                        });
                    }
                    _ => return Err(TlsError::UnexpectedMessage),
                }
            }
        }
    }
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn build_client_hello(
    client_random: &[u8; 32],
    client_pk: &[u8; 32],
    server_name: Option<&str>,
) -> (Vec<u8>, bool) {
    let mut exts = Vec::with_capacity(128);
    let mut offered_sni = false;

    // 1. Optional SNI extension (RFC 6066 §3: ONLY for DNS hostnames, never literal IPv4/IPv6)
    if let Some(name) = server_name {
        let trimmed = name.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 255
            && parse_ipv4(trimmed).is_none()
            && !trimmed.contains(':')
        {
            let name_bytes = trimmed.as_bytes();
            let entry_len = 1 + 2 + name_bytes.len();
            let ext_len = 2 + entry_len;
            push_u16(&mut exts, EXT_SERVER_NAME);
            push_u16(&mut exts, ext_len as u16);
            push_u16(&mut exts, entry_len as u16);
            exts.push(0x00); // host_name
            push_u16(&mut exts, name_bytes.len() as u16);
            exts.extend_from_slice(name_bytes);
            offered_sni = true;
        }
    }

    // 2. supported_versions (0x002b): [0x0304]
    push_u16(&mut exts, EXT_SUPPORTED_VERSIONS);
    push_u16(&mut exts, 3);
    exts.push(2);
    push_u16(&mut exts, TLS_VERSION_1_3);

    // 3. supported_groups (0x000a): [x25519 (0x001d)]
    push_u16(&mut exts, EXT_SUPPORTED_GROUPS);
    push_u16(&mut exts, 4);
    push_u16(&mut exts, 2);
    push_u16(&mut exts, NAMED_GROUP_X25519);

    // 4. key_share (0x0033): [x25519(client_pk)]
    push_u16(&mut exts, EXT_KEY_SHARE);
    push_u16(&mut exts, 38); // 2 + (2 + 2 + 32)
    push_u16(&mut exts, 36); // client_shares length
    push_u16(&mut exts, NAMED_GROUP_X25519);
    push_u16(&mut exts, 32);
    exts.extend_from_slice(client_pk);

    // 5. signature_algorithms (0x000d) — strictly restricted to cryptographically verified schemes
    const SIG_ALGS: &[u16] = &[
        SIG_ECDSA_SECP256R1_SHA256, // 0x0403
        SIG_ED25519,                // 0x0807
        SIG_RSA_PSS_RSAE_SHA256,    // 0x0804
    ];
    let sig_list_len = (SIG_ALGS.len() * 2) as u16;
    push_u16(&mut exts, EXT_SIGNATURE_ALGORITHMS);
    push_u16(&mut exts, sig_list_len + 2);
    push_u16(&mut exts, sig_list_len);
    for &alg in SIG_ALGS {
        push_u16(&mut exts, alg);
    }

    let mut body = Vec::with_capacity(64 + exts.len());
    push_u16(&mut body, TLS_VERSION_1_2); // legacy_version
    body.extend_from_slice(client_random); // random (32B)
    body.push(0); // legacy_session_id (0B)
    push_u16(&mut body, 2); // cipher_suites len
    push_u16(&mut body, CIPHER_SUITE_CHACHA20_POLY1305_SHA256);
    body.push(1); // legacy_compression_methods len
    body.push(0); // null compression
    push_u16(&mut body, exts.len() as u16);
    body.extend_from_slice(&exts);

    let body_len = body.len();
    let mut msg = Vec::with_capacity(4 + body_len);
    msg.push(HS_CLIENT_HELLO);
    msg.push((body_len >> 16) as u8);
    msg.push((body_len >> 8) as u8);
    msg.push(body_len as u8);
    msg.extend_from_slice(&body);
    (msg, offered_sni)
}

fn parse_server_hello(body: &[u8]) -> Result<[u8; 32], TlsError> {
    if body.len() < 2 + 32 + 1 {
        return Err(TlsError::Protocol("ServerHello truncated"));
    }
    let legacy_ver = u16::from_be_bytes([body[0], body[1]]);
    if legacy_ver != TLS_VERSION_1_2 {
        return Err(TlsError::UnsupportedVersion(legacy_ver));
    }

    let server_random = &body[2..34];
    if server_random == HELLO_RETRY_REQUEST_RANDOM {
        return Err(TlsError::HelloRetryRequestUnsupported);
    }

    let sid_len = usize::from(body[34]);
    let mut pos = 35 + sid_len;
    if sid_len != 0 || pos + 5 > body.len() {
        return Err(TlsError::Protocol("invalid ServerHello session_id or length"));
    }

    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;
    if cipher_suite != CIPHER_SUITE_CHACHA20_POLY1305_SHA256 {
        return Err(TlsError::UnsupportedCipherSuite(cipher_suite));
    }

    let comp = body[pos];
    pos += 1;
    if comp != 0 {
        return Err(TlsError::Protocol("non-zero ServerHello compression method"));
    }

    let ext_total = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if pos + ext_total != body.len() {
        return Err(TlsError::Protocol("ServerHello extensions length mismatch"));
    }

    let mut selected_version: Option<u16> = None;
    let mut server_x25519_pk: Option<[u8; 32]> = None;

    let end = pos + ext_total;
    while pos < end {
        if pos + 4 > end {
            return Err(TlsError::Protocol("truncated ServerHello extension header"));
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + ext_len > end {
            return Err(TlsError::Protocol("truncated ServerHello extension body"));
        }
        let ext_data = &body[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            EXT_SUPPORTED_VERSIONS => {
                if selected_version.is_some() {
                    return Err(TlsError::Protocol("duplicate supported_versions extension"));
                }
                if ext_data.len() != 2 {
                    return Err(TlsError::Protocol("invalid supported_versions extension"));
                }
                selected_version = Some(u16::from_be_bytes([ext_data[0], ext_data[1]]));
            }
            EXT_KEY_SHARE => {
                if server_x25519_pk.is_some() {
                    return Err(TlsError::Protocol("duplicate key_share extension"));
                }
                if ext_data.len() != 36 {
                    return Err(TlsError::InvalidKeyShare);
                }
                let group = u16::from_be_bytes([ext_data[0], ext_data[1]]);
                let key_len = u16::from_be_bytes([ext_data[2], ext_data[3]]);
                if group != NAMED_GROUP_X25519 || key_len != 32 {
                    return Err(TlsError::InvalidKeyShare);
                }
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&ext_data[4..36]);
                server_x25519_pk = Some(pk);
            }
            _ => {
                return Err(TlsError::Protocol("unsolicited ServerHello extension"));
            }
        }
    }

    match selected_version {
        Some(TLS_VERSION_1_3) => {}
        Some(other) => return Err(TlsError::UnsupportedVersion(other)),
        None => return Err(TlsError::UnsupportedVersion(legacy_ver)),
    }

    server_x25519_pk.ok_or(TlsError::InvalidKeyShare)
}

fn validate_encrypted_extensions(body: &[u8], offered_sni: bool) -> Result<(), TlsError> {
    if body.len() < 2 {
        return Err(TlsError::Protocol("EncryptedExtensions truncated"));
    }
    let ext_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if 2 + ext_len != body.len() {
        return Err(TlsError::Protocol("EncryptedExtensions length mismatch"));
    }
    let mut seen_sni = false;
    let mut seen_supported_groups = false;
    let mut pos = 2;
    while pos < body.len() {
        if pos + 4 > body.len() {
            return Err(TlsError::Protocol("EncryptedExtensions entry truncated"));
        }
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let item_len = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if pos + item_len > body.len() {
            return Err(TlsError::Protocol("EncryptedExtensions item truncated"));
        }
        match ext_type {
            EXT_SERVER_NAME => {
                if !offered_sni {
                    return Err(TlsError::Protocol(
                        "unsolicited server_name in EncryptedExtensions",
                    ));
                }
                if seen_sni {
                    return Err(TlsError::Protocol(
                        "duplicate server_name in EncryptedExtensions",
                    ));
                }
                if item_len != 0 {
                    return Err(TlsError::Protocol(
                        "non-empty server_name in EncryptedExtensions",
                    ));
                }
                seen_sni = true;
            }
            EXT_SUPPORTED_GROUPS => {
                if seen_supported_groups {
                    return Err(TlsError::Protocol(
                        "duplicate supported_groups in EncryptedExtensions",
                    ));
                }
                seen_supported_groups = true;
            }
            _ => {
                return Err(TlsError::Protocol("unsolicited EncryptedExtensions extension"));
            }
        }
        pos += item_len;
    }
    Ok(())
}

fn parse_certificate_message(body: &[u8]) -> Result<&[u8], TlsError> {
    if body.len() < 4 {
        return Err(TlsError::Protocol("Certificate message truncated"));
    }
    let ctx_len = usize::from(body[0]);
    if ctx_len != 0 {
        return Err(TlsError::Protocol(
            "non-empty certificate_request_context in server Certificate",
        ));
    }
    let list_len = ((usize::from(body[1])) << 16)
        | ((usize::from(body[2])) << 8)
        | usize::from(body[3]);
    if 4 + list_len != body.len() || list_len == 0 {
        return Err(TlsError::Protocol("invalid Certificate list length"));
    }

    let mut pos = 4usize;
    let end = body.len();
    let mut leaf_der: Option<&[u8]> = None;

    while pos < end {
        if pos + 3 > end {
            return Err(TlsError::Protocol("truncated CertificateEntry length"));
        }
        let cert_len = ((usize::from(body[pos])) << 16)
            | ((usize::from(body[pos + 1])) << 8)
            | usize::from(body[pos + 2]);
        pos += 3;
        if cert_len == 0 || pos + cert_len + 2 > end {
            return Err(TlsError::Protocol("truncated CertificateEntry data"));
        }
        if leaf_der.is_none() {
            leaf_der = Some(&body[pos..pos + cert_len]);
        }
        pos += cert_len;

        let ext_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
        pos += 2;
        if pos + ext_len > end {
            return Err(TlsError::Protocol("truncated CertificateEntry extensions"));
        }
        pos += ext_len;
    }

    leaf_der.ok_or(TlsError::Protocol("empty server Certificate chain"))
}

/// Cryptographically verify RFC 8446 §4.4.3 `CertificateVerify` against the leaf certificate's
/// parsed `SubjectPublicKeyInfo` and the pre-`CertificateVerify` handshake transcript hash.
fn verify_certificate_verify(
    body: &[u8],
    cv_transcript_hash: &[u8; SHA256_LEN],
    public_key: &PublicKey,
) -> Result<(), TlsError> {
    if body.len() < 4 {
        return Err(TlsError::Protocol("CertificateVerify truncated"));
    }
    let sig_alg = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if sig_len == 0 || 4 + sig_len != body.len() {
        return Err(TlsError::Protocol("CertificateVerify signature length mismatch"));
    }
    let sig = &body[4..];

    // RFC 8446 §4.4.3 signed content (130 bytes):
    // 64 * 0x20 || "TLS 1.3, server CertificateVerify" || 0x00 || Transcript-Hash(CH..Cert)
    const CONTEXT: &[u8] = b"TLS 1.3, server CertificateVerify\0";
    let mut signed_content = [0x20u8; 64 + CONTEXT.len() + SHA256_LEN];
    signed_content[64..64 + CONTEXT.len()].copy_from_slice(CONTEXT);
    signed_content[64 + CONTEXT.len()..].copy_from_slice(cv_transcript_hash);

    let verified = match (sig_alg, public_key) {
        (SIG_ECDSA_SECP256R1_SHA256, PublicKey::EcP256(pk)) => {
            p256::verify(pk, &signed_content, sig)
        }
        (SIG_ED25519, PublicKey::Ed25519(pk)) => ed25519::verify(pk, &signed_content, sig),
        (SIG_RSA_PSS_RSAE_SHA256, PublicKey::Rsa { n, e }) => {
            rsa_pss::verify_sha256(n, e, &signed_content, sig)
        }
        _ => false,
    };

    if !verified {
        return Err(TlsError::BadCertificateVerify);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyTransport;
    impl TlsTransport for DummyTransport {
        fn write_all(&mut self, _data: &[u8]) -> Result<(), TlsError> {
            Ok(())
        }
        fn read_some(&mut self, _buf: &mut [u8]) -> Result<usize, TlsError> {
            Ok(0)
        }
    }

    #[test]
    fn fails_closed_when_pin_missing_and_unpinned_not_allowed() {
        let cfg = TlsConfig::default();
        assert!(!cfg.allow_unpinned);
        assert!(cfg.pinned_spki_sha256.is_none());

        let res = Tls13Client::connect(DummyTransport, &cfg, [0x42u8; 64]);
        assert!(matches!(res, Err(TlsError::PinRequired)));
    }

    #[test]
    fn client_hello_omits_sni_for_ipv4_and_includes_for_dns() {
        let (ch_ip, sni_ip) = build_client_hello(&[1u8; 32], &[2u8; 32], Some("10.0.2.2"));
        let (ch_none, sni_none) = build_client_hello(&[1u8; 32], &[2u8; 32], None);
        assert!(!sni_ip);
        assert!(!sni_none);
        assert_eq!(ch_ip, ch_none);

        let (ch_dns, sni_dns) = build_client_hello(&[1u8; 32], &[2u8; 32], Some("api.openai.com"));
        assert!(sni_dns);
        assert!(ch_dns.len() > ch_none.len());
        assert!(
            ch_dns
                .windows(b"api.openai.com".len())
                .any(|w| w == b"api.openai.com")
        );
    }

    #[test]
    fn server_hello_rejects_hello_retry_request() {
        let mut sh = Vec::new();
        push_u16(&mut sh, TLS_VERSION_1_2);
        sh.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        sh.push(0); // sid
        push_u16(&mut sh, CIPHER_SUITE_CHACHA20_POLY1305_SHA256);
        sh.push(0);
        push_u16(&mut sh, 0);
        assert_eq!(
            parse_server_hello(&sh),
            Err(TlsError::HelloRetryRequestUnsupported)
        );
    }

    #[test]
    fn traffic_cipher_roundtrip_and_sequence_overflow_guard() {
        let secret = [0x5au8; 32];
        let mut tx = TrafficCipher::from_traffic_secret(&secret).unwrap();
        let mut rx = TrafficCipher::from_traffic_secret(&secret).unwrap();

        let mut wire = Vec::new();
        tx.encrypt_record(CT_APPLICATION_DATA, b"hello tls 1.3", &mut wire)
            .unwrap();
        let mut header = [0u8; 5];
        header.copy_from_slice(&wire[..5]);
        let (ct, pt_len) = rx.decrypt_record(&header, &mut wire[5..]).unwrap();
        assert_eq!(ct, CT_APPLICATION_DATA);
        assert_eq!(&wire[5..5 + pt_len], b"hello tls 1.3");

        tx.seq = u64::MAX;
        assert_eq!(
            tx.encrypt_record(CT_APPLICATION_DATA, b"overflow", &mut wire),
            Err(TlsError::SequenceOverflow)
        );
    }

    #[test]
    fn server_hello_and_encrypted_extensions_reject_duplicates_and_unsolicited() {
        let valid_key_share = {
            let mut ext = Vec::new();
            push_u16(&mut ext, EXT_KEY_SHARE);
            push_u16(&mut ext, 36);
            push_u16(&mut ext, NAMED_GROUP_X25519);
            push_u16(&mut ext, 32);
            ext.extend_from_slice(&[0x33u8; 32]);
            ext
        };
        let valid_sv = {
            let mut ext = Vec::new();
            push_u16(&mut ext, EXT_SUPPORTED_VERSIONS);
            push_u16(&mut ext, 2);
            push_u16(&mut ext, TLS_VERSION_1_3);
            ext
        };
        let make_sh = |exts: &[u8]| {
            let mut sh = Vec::new();
            push_u16(&mut sh, TLS_VERSION_1_2);
            sh.extend_from_slice(&[0x11u8; 32]);
            sh.push(0); // sid
            push_u16(&mut sh, CIPHER_SUITE_CHACHA20_POLY1305_SHA256);
            sh.push(0);
            push_u16(&mut sh, exts.len() as u16);
            sh.extend_from_slice(exts);
            sh
        };

        // Duplicate supported_versions rejected
        let mut dup_sv = Vec::new();
        dup_sv.extend_from_slice(&valid_sv);
        dup_sv.extend_from_slice(&valid_sv);
        dup_sv.extend_from_slice(&valid_key_share);
        assert!(matches!(
            parse_server_hello(&make_sh(&dup_sv)),
            Err(TlsError::Protocol(_))
        ));

        // Duplicate key_share rejected
        let mut dup_ks = Vec::new();
        dup_ks.extend_from_slice(&valid_sv);
        dup_ks.extend_from_slice(&valid_key_share);
        dup_ks.extend_from_slice(&valid_key_share);
        assert!(matches!(
            parse_server_hello(&make_sh(&dup_ks)),
            Err(TlsError::Protocol(_))
        ));

        // Unsolicited extension in ServerHello rejected
        let mut unsol_sh = Vec::new();
        unsol_sh.extend_from_slice(&valid_sv);
        unsol_sh.extend_from_slice(&valid_key_share);
        push_u16(&mut unsol_sh, 0x0010); // ALPN (not offered)
        push_u16(&mut unsol_sh, 0);
        assert!(matches!(
            parse_server_hello(&make_sh(&unsol_sh)),
            Err(TlsError::Protocol(_))
        ));

        // EncryptedExtensions: server_name allowed only when offered, never duplicated
        let ee_sni = [0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
        assert!(validate_encrypted_extensions(&ee_sni, true).is_ok());
        assert!(matches!(
            validate_encrypted_extensions(&ee_sni, false),
            Err(TlsError::Protocol(_))
        ));

        let ee_dup_sni = [0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(matches!(
            validate_encrypted_extensions(&ee_dup_sni, true),
            Err(TlsError::Protocol(_))
        ));

        // Unsolicited extension (ALPN 0x0010) in EncryptedExtensions rejected
        let ee_unsol = [0x00, 0x04, 0x00, 0x10, 0x00, 0x00];
        assert!(matches!(
            validate_encrypted_extensions(&ee_unsol, true),
            Err(TlsError::Protocol(_))
        ));
    }

    struct VecTransport {
        rx_data: Vec<u8>,
        rx_pos: usize,
        tx_data: Vec<u8>,
    }

    impl VecTransport {
        fn new(rx_data: Vec<u8>) -> Self {
            Self {
                rx_data,
                rx_pos: 0,
                tx_data: Vec::new(),
            }
        }
    }

    impl TlsTransport for VecTransport {
        fn write_all(&mut self, data: &[u8]) -> Result<(), TlsError> {
            self.tx_data.extend_from_slice(data);
            Ok(())
        }
        fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, TlsError> {
            let rem = self.rx_data.len().saturating_sub(self.rx_pos);
            if rem == 0 {
                return Ok(0);
            }
            let take = rem.min(buf.len());
            buf[..take].copy_from_slice(&self.rx_data[self.rx_pos..self.rx_pos + take]);
            self.rx_pos += take;
            Ok(take)
        }
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(tag);
        if val.len() < 0x80 {
            out.push(val.len() as u8);
        } else if val.len() <= 0xff {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push(val.len() as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn build_synthetic_ed25519_cert(ed25519_pk: &[u8; 32]) -> Vec<u8> {
        let ver = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]));
        let issuer = der_tlv(0x30, &[]);
        let validity = der_tlv(0x30, &[]);
        let subject = der_tlv(0x30, &[]);

        let mut spki_body = Vec::new();
        spki_body.extend_from_slice(&der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70])));
        let mut bit_val = Vec::with_capacity(33);
        bit_val.push(0x00);
        bit_val.extend_from_slice(ed25519_pk);
        spki_body.extend_from_slice(&der_tlv(0x03, &bit_val));
        let spki = der_tlv(0x30, &spki_body);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&ver);
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject);
        tbs_body.extend_from_slice(&spki);
        let tbs = der_tlv(0x30, &tbs_body);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01, 0x02]));
        der_tlv(0x30, &cert_body)
    }

    fn wrap_hs_msg(hs_type: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + body.len());
        out.push(hs_type);
        out.push((body.len() >> 16) as u8);
        out.push((body.len() >> 8) as u8);
        out.push(body.len() as u8);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn active_mitm_forged_certificate_verify_with_valid_pin_and_finished_is_rejected() {
        // Real RFC 8032 Ed25519 public key embedded in a pinned leaf certificate
        let leaf_ed25519_pk: [u8; 32] = [
            0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
            0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
            0xf7, 0x07, 0x51, 0x1a,
        ];
        let leaf_cert = build_synthetic_ed25519_cert(&leaf_ed25519_pk);
        let cert_info = parse_certificate(&leaf_cert).expect("valid synthetic Ed25519 cert");
        let expected_pin = cert_info.spki_sha256;

        // Deterministic client seed and MITM ephemeral X25519 key
        let mut seed = [0x42u8; 64];
        seed[32..64].copy_from_slice(&[0x11u8; 32]);
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&seed[..32]);
        let mut client_sk = [0u8; 32];
        client_sk.copy_from_slice(&seed[32..64]);
        let client_pk = x25519_public_key(&client_sk);

        let mitm_sk = [0x22u8; 32];
        let mitm_pk = x25519_public_key(&mitm_sk);

        // Compute identical ClientHello transcript and MITM-known handshake traffic secrets
        let (ch_msg, _) = build_client_hello(&client_random, &client_pk, None);
        let mut transcript = Sha256::new();
        transcript.update(&ch_msg);

        // ServerHello with MITM key_share
        let mut sh_exts = Vec::new();
        push_u16(&mut sh_exts, EXT_SUPPORTED_VERSIONS);
        push_u16(&mut sh_exts, 2);
        push_u16(&mut sh_exts, TLS_VERSION_1_3);
        push_u16(&mut sh_exts, EXT_KEY_SHARE);
        push_u16(&mut sh_exts, 36);
        push_u16(&mut sh_exts, NAMED_GROUP_X25519);
        push_u16(&mut sh_exts, 32);
        sh_exts.extend_from_slice(&mitm_pk);

        let mut sh_body = Vec::new();
        push_u16(&mut sh_body, TLS_VERSION_1_2);
        sh_body.extend_from_slice(&[0x99u8; 32]);
        sh_body.push(0);
        push_u16(&mut sh_body, CIPHER_SUITE_CHACHA20_POLY1305_SHA256);
        sh_body.push(0);
        push_u16(&mut sh_body, sh_exts.len() as u16);
        sh_body.extend_from_slice(&sh_exts);
        let sh_msg = wrap_hs_msg(HS_SERVER_HELLO, &sh_body);
        transcript.update(&sh_msg);

        let ch_sh_hash = transcript.clone().finalize();
        let shared = x25519(&mitm_sk, &client_pk).unwrap();
        let empty_hash = sha256(b"");
        let early = hkdf_extract(&[0u8; 32], &[0u8; 32]);
        let derived_early = derive_secret(&early, b"derived", &empty_hash);
        let hs_secret = hkdf_extract(&derived_early, &shared);
        let s_hs_traffic = derive_secret(&hs_secret, b"s hs traffic", &ch_sh_hash);
        let mut server_tx = TrafficCipher::from_traffic_secret(&s_hs_traffic).unwrap();

        // Build wire stream: plaintext ServerHello + encrypted EE + Certificate + forged CV + valid Finished
        let mut wire = Vec::new();
        wire.push(CT_HANDSHAKE);
        wire.push(0x03);
        wire.push(0x03);
        push_u16(&mut wire, sh_msg.len() as u16);
        wire.extend_from_slice(&sh_msg);

        let ee_msg = wrap_hs_msg(HS_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
        transcript.update(&ee_msg);

        // Certificate message carrying the real pinned leaf cert
        let mut cert_body = Vec::new();
        cert_body.push(0); // context len = 0
        let entry_len = 3 + leaf_cert.len() + 2;
        cert_body.push((entry_len >> 16) as u8);
        cert_body.push((entry_len >> 8) as u8);
        cert_body.push(entry_len as u8);
        cert_body.push((leaf_cert.len() >> 16) as u8);
        cert_body.push((leaf_cert.len() >> 8) as u8);
        cert_body.push(leaf_cert.len() as u8);
        cert_body.extend_from_slice(&leaf_cert);
        push_u16(&mut cert_body, 0); // entry extensions len = 0
        let cert_msg = wrap_hs_msg(HS_CERTIFICATE, &cert_body);
        transcript.update(&cert_msg);

        // Forged CertificateVerify (correct algorithm 0x0807, valid 64-byte length, bogus signature!)
        let mut cv_body = Vec::new();
        push_u16(&mut cv_body, SIG_ED25519);
        push_u16(&mut cv_body, 64);
        cv_body.extend_from_slice(&[0xaau8; 64]);
        let cv_msg = wrap_hs_msg(HS_CERTIFICATE_VERIFY, &cv_body);
        transcript.update(&cv_msg);

        // Valid Server Finished HMAC computed with MITM's s_hs_traffic
        let pre_fin_hash = transcript.clone().finalize();
        let mut s_fin_key = [0u8; 32];
        hkdf_expand_label(&s_hs_traffic, b"finished", b"", &mut s_fin_key).unwrap();
        let fin_mac = hmac_sha256(&s_fin_key, &pre_fin_hash);
        let fin_msg = wrap_hs_msg(HS_FINISHED, &fin_mac);

        let mut hs_flight = Vec::new();
        hs_flight.extend_from_slice(&ee_msg);
        hs_flight.extend_from_slice(&cert_msg);
        hs_flight.extend_from_slice(&cv_msg);
        hs_flight.extend_from_slice(&fin_msg);
        let mut rec = Vec::new();
        server_tx
            .encrypt_record(CT_HANDSHAKE, &hs_flight, &mut rec)
            .unwrap();
        wire.extend_from_slice(&rec);

        let cfg = TlsConfig {
            server_name: None,
            pinned_spki_sha256: Some(expected_pin),
            allow_unpinned: false,
        };
        let err = Tls13Client::connect(VecTransport::new(wire), &cfg, seed)
            .err()
            .expect("MITM forged CertificateVerify MUST be rejected");
        assert_eq!(err, TlsError::BadCertificateVerify);
    }

    #[test]
    fn encrypted_app_phase_rejects_plaintext_alert_and_zero_length_handshake() {
        let tx_secret = [0x33u8; 32];
        let rx_secret = [0x44u8; 32];

        // 1. Plaintext CT_ALERT(close_notify) injected in encrypted app phase MUST fail closed
        let plaintext_close_notify = alloc::vec![CT_ALERT, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
        let mut client = Tls13Client {
            transport: Some(VecTransport::new(plaintext_close_notify)),
            tx: TrafficCipher::from_traffic_secret(&tx_secret).unwrap(),
            rx: TrafficCipher::from_traffic_secret(&rx_secret).unwrap(),
            peer_spki_sha256: [0u8; 32],
            record_buf: Vec::new(),
            app_rx_buf: Vec::new(),
            app_rx_pos: 0,
            post_hs_buf: Vec::new(),
            eof: false,
            closed_tx: false,
        };
        let mut out = [0u8; 64];
        assert_eq!(client.read_app_data(&mut out), Err(TlsError::UnexpectedMessage));

        // 2. Zero-length encrypted CT_HANDSHAKE record in app phase MUST fail immediately
        let mut peer_tx = TrafficCipher::from_traffic_secret(&rx_secret).unwrap();
        let mut empty_hs_rec = Vec::new();
        peer_tx
            .encrypt_record(CT_HANDSHAKE, &[], &mut empty_hs_rec)
            .unwrap();
        let mut client2 = Tls13Client {
            transport: Some(VecTransport::new(empty_hs_rec.clone())),
            tx: TrafficCipher::from_traffic_secret(&tx_secret).unwrap(),
            rx: TrafficCipher::from_traffic_secret(&rx_secret).unwrap(),
            peer_spki_sha256: [0u8; 32],
            record_buf: Vec::new(),
            app_rx_buf: Vec::new(),
            app_rx_pos: 0,
            post_hs_buf: Vec::new(),
            eof: false,
            closed_tx: false,
        };
        assert_eq!(
            client2.read_app_data(&mut out),
            Err(TlsError::Protocol("zero-length handshake record fragment"))
        );

        // 3. Zero-length encrypted CT_HANDSHAKE record during handshake MUST also fail immediately
        let mut transport = VecTransport::new(empty_hs_rec);
        let mut rx_hs = TrafficCipher::from_traffic_secret(&rx_secret).unwrap();
        let mut hs_buf = Vec::new();
        let mut rec_buf = Vec::new();
        assert_eq!(
            read_next_handshake_msg(&mut transport, Some(&mut rx_hs), &mut hs_buf, &mut rec_buf),
            Err(TlsError::Protocol("zero-length handshake record fragment"))
        );
    }
}
