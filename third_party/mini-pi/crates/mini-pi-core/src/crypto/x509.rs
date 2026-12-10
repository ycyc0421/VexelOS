//! Minimal zero-panic ASN.1 DER parser for leaf X.509 certificates.
//!
//! Extracts the exact raw DER `SubjectPublicKeyInfo` (`SPKI`) byte slice and its SHA-256 digest
//! for cryptographic certificate pinning, plus Subject Common Name (`CN`) and optional
//! `SubjectAlternativeName` (OID `2.5.29.17`) DNS / IPv4 entries.

use crate::crypto::sha256::sha256;
use crate::protocol::parse_ipv4;
use alloc::vec::Vec;
use core::fmt;

/// ASN.1 DER / X.509 parsing error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Error {
    Truncated,
    InvalidLength,
    UnexpectedTag { expected: u8, actual: u8 },
    TrailingData,
    MalformedExtension,
}

impl fmt::Display for X509Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated X.509 ASN.1 DER input"),
            Self::InvalidLength => write!(f, "invalid ASN.1 DER length encoding"),
            Self::UnexpectedTag { expected, actual } => {
                write!(
                    f,
                    "unexpected ASN.1 DER tag: expected 0x{expected:02x}, got 0x{actual:02x}"
                )
            }
            Self::TrailingData => write!(f, "unexpected trailing bytes in X.509 DER certificate"),
            Self::MalformedExtension => write!(f, "malformed X.509 extension"),
        }
    }
}

/// Typed leaf certificate public key extracted from `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// SEC1 uncompressed NIST P-256 (`prime256v1`) point (`0x04 || X || Y`).
    EcP256([u8; 65]),
    /// RFC 8410 Ed25519 32-byte compressed public key.
    Ed25519([u8; 32]),
    /// PKCS#1 `RSAPublicKey` big-endian unsigned modulus `n` and public exponent `e`.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// Any other key type or malformed inner key encoding.
    Unsupported,
}

/// Parsed fields from a leaf X.509 DER certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo<'a> {
    /// Exact raw DER TLV bytes of `SubjectPublicKeyInfo` (outer `SEQUENCE` tag + length + value).
    pub spki_der: &'a [u8],
    /// SHA-256 digest of `spki_der` (matches `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256`).
    pub spki_sha256: [u8; 32],
    /// Parsed public key from `SubjectPublicKeyInfo` for TLS 1.3 `CertificateVerify`.
    pub public_key: PublicKey,
    /// Subject `CN` (`2.5.4.3`), if present and valid UTF-8/ASCII.
    pub subject_cn: Option<&'a str>,
    /// `SubjectAlternativeName` (`2.5.29.17`) `dNSName` entries.
    pub san_dns: Vec<&'a str>,
    /// `SubjectAlternativeName` (`2.5.29.17`) 4-byte IPv4 `iPAddress` entries.
    pub san_ips: Vec<[u8; 4]>,
}

impl<'a> CertificateInfo<'a> {
    /// Check whether this certificate matches a DNS hostname or IPv4 address.
    pub fn matches_host(&self, host: &str) -> bool {
        if let Some(ip) = parse_ipv4(host) {
            if !self.san_ips.is_empty() {
                return self.san_ips.iter().any(|&san_ip| san_ip == ip);
            }
            if let Some(cn) = self.subject_cn {
                return parse_ipv4(cn) == Some(ip);
            }
            return false;
        }

        if !self.san_dns.is_empty() {
            return self
                .san_dns
                .iter()
                .any(|&pattern| dns_name_matches(pattern, host));
        }

        if let Some(cn) = self.subject_cn {
            return dns_name_matches(cn, host);
        }
        false
    }
}

fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim_end_matches('.');
    let h = host.trim_end_matches('.');
    if p.is_empty() || h.is_empty() {
        return false;
    }
    if p.eq_ignore_ascii_case(h) {
        return true;
    }
    // Single-label left-most wildcard `*.example.com` (RFC 6125)
    if let Some(suffix) = p.strip_prefix("*.") {
        if suffix.contains('*') || !suffix.contains('.') {
            return false;
        }
        if let Some(dot_idx) = h.find('.') {
            let label = &h[..dot_idx];
            let rest = &h[dot_idx + 1..];
            return !label.is_empty() && rest.eq_ignore_ascii_case(suffix);
        }
    }
    false
}

/// Bounded zero-panic ASN.1 DER cursor.
struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    /// Read one TLV element, returning `(tag, full_tlv_slice, value_slice)`.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), X509Error> {
        let start = self.pos;
        let tag = *self.data.get(self.pos).ok_or(X509Error::Truncated)?;
        self.pos += 1;

        let len_byte = *self.data.get(self.pos).ok_or(X509Error::Truncated)?;
        self.pos += 1;

        let value_len = if len_byte < 0x80 {
            usize::from(len_byte)
        } else {
            let num_octets = usize::from(len_byte & 0x7f);
            // Reject indefinite length (0x80) and > 4-byte lengths (certs cannot exceed 4 GiB)
            if num_octets == 0 || num_octets > 4 {
                return Err(X509Error::InvalidLength);
            }
            let end_len = self
                .pos
                .checked_add(num_octets)
                .ok_or(X509Error::InvalidLength)?;
            if end_len > self.data.len() {
                return Err(X509Error::Truncated);
            }
            // DER requires minimal-length encoding (no leading 0x00 and value >= 128)
            if self.data[self.pos] == 0x00 {
                return Err(X509Error::InvalidLength);
            }
            let mut len = 0usize;
            for &b in &self.data[self.pos..end_len] {
                len = (len << 8) | usize::from(b);
            }
            if len < 0x80 {
                return Err(X509Error::InvalidLength);
            }
            self.pos = end_len;
            len
        };

        let value_start = self.pos;
        let value_end = value_start
            .checked_add(value_len)
            .ok_or(X509Error::InvalidLength)?;
        if value_end > self.data.len() {
            return Err(X509Error::Truncated);
        }
        self.pos = value_end;

        Ok((
            tag,
            &self.data[start..value_end],
            &self.data[value_start..value_end],
        ))
    }

    fn read_expected(&mut self, expected: u8) -> Result<(&'a [u8], &'a [u8]), X509Error> {
        let (tag, full, val) = self.read_tlv()?;
        if tag != expected {
            return Err(X509Error::UnexpectedTag {
                expected,
                actual: tag,
            });
        }
        Ok((full, val))
    }
}

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_CTX_0_EXPLICIT: u8 = 0xa0;
const TAG_CTX_3_EXPLICIT: u8 = 0xa3;

/// OID `2.5.4.3` (commonName) in DER value form.
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// OID `2.5.29.17` (subjectAltName) in DER value form.
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
/// OID `1.2.840.10045.2.1` (`id-ecPublicKey`) in DER value form.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// OID `1.2.840.10045.3.1.7` (`prime256v1` / `secp256r1`) in DER value form.
const OID_PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// OID `1.3.101.112` (`id-Ed25519`) in DER value form.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// OID `1.2.840.113549.1.1.1` (`rsaEncryption`) in DER value form.
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Parse a DER-encoded X.509 certificate without panicking on any malformed or truncated input.
pub fn parse_certificate(der: &[u8]) -> Result<CertificateInfo<'_>, X509Error> {
    let mut root = DerReader::new(der);
    let (_, cert_val) = root.read_expected(TAG_SEQUENCE)?;
    if !root.is_empty() {
        return Err(X509Error::TrailingData);
    }

    let mut cert = DerReader::new(cert_val);
    let (_, tbs_val) = cert.read_expected(TAG_SEQUENCE)?;
    // Verify signatureAlgorithm (SEQUENCE) and signatureValue (BIT STRING) exist cleanly
    let _ = cert.read_expected(TAG_SEQUENCE)?;
    let _ = cert.read_expected(TAG_BIT_STRING)?;
    if !cert.is_empty() {
        return Err(X509Error::TrailingData);
    }

    let mut tbs = DerReader::new(tbs_val);

    // Optional [0] EXPLICIT Version
    if tbs.peek_tag() == Some(TAG_CTX_0_EXPLICIT) {
        let _ = tbs.read_tlv()?;
    }
    // serialNumber (INTEGER)
    let _ = tbs.read_expected(TAG_INTEGER)?;
    // signature (AlgorithmIdentifier SEQUENCE)
    let _ = tbs.read_expected(TAG_SEQUENCE)?;
    // issuer (Name SEQUENCE)
    let _ = tbs.read_expected(TAG_SEQUENCE)?;
    // validity (Validity SEQUENCE)
    let _ = tbs.read_expected(TAG_SEQUENCE)?;
    // subject (Name SEQUENCE)
    let (_, subject_val) = tbs.read_expected(TAG_SEQUENCE)?;
    let subject_cn = parse_subject_cn(subject_val)?;
    // subjectPublicKeyInfo (SubjectPublicKeyInfo SEQUENCE) -> capture full TLV slice!
    let (spki_der, spki_val) = tbs.read_expected(TAG_SEQUENCE)?;
    let spki_sha256 = sha256(spki_der);
    let public_key = parse_spki_public_key(spki_val)?;

    let mut san_dns = Vec::new();
    let mut san_ips = Vec::new();

    // Scan remaining optional TBSCertificate fields for [3] EXPLICIT Extensions
    while !tbs.is_empty() {
        let (tag, _, val) = tbs.read_tlv()?;
        if tag == TAG_CTX_3_EXPLICIT {
            parse_extensions(val, &mut san_dns, &mut san_ips)?;
            break;
        }
    }

    Ok(CertificateInfo {
        spki_der,
        spki_sha256,
        public_key,
        subject_cn,
        san_dns,
        san_ips,
    })
}

/// Extract a canonical positive DER `INTEGER` as unsigned big-endian magnitude (no leading `0x00`).
fn parse_positive_der_uint<'a>(reader: &mut DerReader<'a>) -> Option<&'a [u8]> {
    let (_, val) = reader.read_expected(TAG_INTEGER).ok()?;
    if val.is_empty() || (val[0] & 0x80) != 0 {
        return None;
    }
    let mag = if val[0] == 0x00 {
        if val.len() == 1 || (val[1] & 0x80) == 0 {
            return None;
        }
        &val[1..]
    } else {
        val
    };
    if mag.is_empty() {
        return None;
    }
    Some(mag)
}

/// Parse `SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }`.
fn parse_spki_public_key(spki_val: &[u8]) -> Result<PublicKey, X509Error> {
    let mut spki = DerReader::new(spki_val);
    let (_, alg_val) = spki.read_expected(TAG_SEQUENCE)?;
    let (_, spk_bits) = spki.read_expected(TAG_BIT_STRING)?;
    if !spki.is_empty() {
        return Err(X509Error::TrailingData);
    }
    // BIT STRING requires leading unused-bits count octet == 0
    if spk_bits.is_empty() || spk_bits[0] != 0 {
        return Ok(PublicKey::Unsupported);
    }
    let key_bytes = &spk_bits[1..];

    let mut alg = DerReader::new(alg_val);
    let (_, alg_oid) = alg.read_expected(TAG_OID)?;

    if alg_oid == OID_EC_PUBLIC_KEY {
        let Ok((_, param_oid)) = alg.read_expected(TAG_OID) else {
            return Ok(PublicKey::Unsupported);
        };
        if !alg.is_empty() || param_oid != OID_PRIME256V1 {
            return Ok(PublicKey::Unsupported);
        }
        if key_bytes.len() == 65 && key_bytes[0] == 0x04 {
            let mut pk = [0u8; 65];
            pk.copy_from_slice(key_bytes);
            return Ok(PublicKey::EcP256(pk));
        }
        return Ok(PublicKey::Unsupported);
    }

    if alg_oid == OID_ED25519 {
        // RFC 8410 §3: parameters MUST be absent for id-Ed25519
        if !alg.is_empty() || key_bytes.len() != 32 {
            return Ok(PublicKey::Unsupported);
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(key_bytes);
        return Ok(PublicKey::Ed25519(pk));
    }

    if alg_oid == OID_RSA_ENCRYPTION {
        // RFC 3279 §2.3.1: parameters are NULL (or omitted)
        if !alg.is_empty() {
            let Ok((_, null_val)) = alg.read_expected(TAG_NULL) else {
                return Ok(PublicKey::Unsupported);
            };
            if !null_val.is_empty() || !alg.is_empty() {
                return Ok(PublicKey::Unsupported);
            }
        }
        let mut rsa_outer = DerReader::new(key_bytes);
        let Ok((_, rsa_seq_val)) = rsa_outer.read_expected(TAG_SEQUENCE) else {
            return Ok(PublicKey::Unsupported);
        };
        if !rsa_outer.is_empty() {
            return Ok(PublicKey::Unsupported);
        }
        let mut rsa_seq = DerReader::new(rsa_seq_val);
        let Some(n) = parse_positive_der_uint(&mut rsa_seq) else {
            return Ok(PublicKey::Unsupported);
        };
        let Some(e) = parse_positive_der_uint(&mut rsa_seq) else {
            return Ok(PublicKey::Unsupported);
        };
        if !rsa_seq.is_empty() {
            return Ok(PublicKey::Unsupported);
        }
        return Ok(PublicKey::Rsa {
            n: n.to_vec(),
            e: e.to_vec(),
        });
    }

    Ok(PublicKey::Unsupported)
}

fn parse_subject_cn<'a>(subject_val: &'a [u8]) -> Result<Option<&'a str>, X509Error> {
    let mut rdns = DerReader::new(subject_val);
    let mut found_cn = None;
    while !rdns.is_empty() {
        let (_, rdn_set_val) = rdns.read_expected(TAG_SET)?;
        let mut atvs = DerReader::new(rdn_set_val);
        while !atvs.is_empty() {
            let (_, atv_val) = atvs.read_expected(TAG_SEQUENCE)?;
            let mut atv = DerReader::new(atv_val);
            let (_, oid_val) = atv.read_expected(TAG_OID)?;
            let (val_tag, _, str_bytes) = atv.read_tlv()?;
            if oid_val == OID_COMMON_NAME && is_asn1_string_tag(val_tag) {
                if let Ok(s) = core::str::from_utf8(str_bytes) {
                    found_cn = Some(s);
                }
            }
        }
    }
    Ok(found_cn)
}

#[inline]
fn is_asn1_string_tag(tag: u8) -> bool {
    matches!(tag, 0x0c | 0x13 | 0x14 | 0x16)
}

fn parse_extensions<'a>(
    ctx3_val: &'a [u8],
    san_dns: &mut Vec<&'a str>,
    san_ips: &mut Vec<[u8; 4]>,
) -> Result<(), X509Error> {
    let mut outer = DerReader::new(ctx3_val);
    let (_, exts_seq) = outer.read_expected(TAG_SEQUENCE)?;
    let mut exts = DerReader::new(exts_seq);

    while !exts.is_empty() {
        let (_, ext_val) = exts.read_expected(TAG_SEQUENCE)?;
        let mut ext = DerReader::new(ext_val);
        let (_, oid_val) = ext.read_expected(TAG_OID)?;
        if ext.peek_tag() == Some(TAG_BOOLEAN) {
            let _ = ext.read_tlv()?;
        }
        let (_, extn_val) = ext.read_expected(TAG_OCTET_STRING)?;
        if oid_val == OID_SUBJECT_ALT_NAME {
            parse_san(extn_val, san_dns, san_ips)?;
        }
    }
    Ok(())
}

fn parse_san<'a>(
    san_der: &'a [u8],
    san_dns: &mut Vec<&'a str>,
    san_ips: &mut Vec<[u8; 4]>,
) -> Result<(), X509Error> {
    let mut outer = DerReader::new(san_der);
    let (_, names_seq) = outer.read_expected(TAG_SEQUENCE)?;
    let mut names = DerReader::new(names_seq);

    while !names.is_empty() {
        let (tag, _, val) = names.read_tlv()?;
        match tag {
            0x82 => {
                // [2] IMPLICIT IA5String (dNSName)
                if let Ok(dns) = core::str::from_utf8(val) {
                    san_dns.push(dns);
                }
            }
            0x87 => {
                // [7] IMPLICIT OCTET STRING (iPAddress); record IPv4 (4 bytes)
                if val.len() == 4 {
                    san_ips.push([val[0], val[1], val[2], val[3]]);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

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

    fn build_synthetic_cert() -> (Vec<u8>, Vec<u8>) {
        // Version [0] EXPLICIT INTEGER 2 (v3)
        let ver = der_tlv(TAG_CTX_0_EXPLICIT, &der_tlv(TAG_INTEGER, &[0x02]));
        let serial = der_tlv(TAG_INTEGER, &[0x01]);
        let sig_alg = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
        let issuer = der_tlv(TAG_SEQUENCE, &[]);
        let validity = der_tlv(TAG_SEQUENCE, &[]);

        // Subject: CN=mini-pi.local
        let mut cn_atv = Vec::new();
        cn_atv.extend_from_slice(&der_tlv(TAG_OID, OID_COMMON_NAME));
        cn_atv.extend_from_slice(&der_tlv(0x0c, b"mini-pi.local"));
        let subject = der_tlv(TAG_SEQUENCE, &der_tlv(TAG_SET, &der_tlv(TAG_SEQUENCE, &cn_atv)));

        // SPKI
        let mut spki_body = Vec::new();
        spki_body.extend_from_slice(&der_tlv(TAG_SEQUENCE, &der_tlv(TAG_OID, &[0x2b, 0x65, 0x70])));
        spki_body.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00, 1, 2, 3, 4, 5, 6, 7, 8]));
        let spki = der_tlv(TAG_SEQUENCE, &spki_body);

        // SAN extension: DNS:localhost, DNS:*.example.com, IP:10.0.2.2
        let mut san_items = Vec::new();
        san_items.extend_from_slice(&der_tlv(0x82, b"localhost"));
        san_items.extend_from_slice(&der_tlv(0x82, b"*.example.com"));
        san_items.extend_from_slice(&der_tlv(0x87, &[10, 0, 2, 2]));
        let san_val = der_tlv(TAG_OCTET_STRING, &der_tlv(TAG_SEQUENCE, &san_items));
        let mut san_ext_body = Vec::new();
        san_ext_body.extend_from_slice(&der_tlv(TAG_OID, OID_SUBJECT_ALT_NAME));
        san_ext_body.extend_from_slice(&san_val);
        let exts = der_tlv(
            TAG_CTX_3_EXPLICIT,
            &der_tlv(TAG_SEQUENCE, &der_tlv(TAG_SEQUENCE, &san_ext_body)),
        );

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&ver);
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject);
        tbs_body.extend_from_slice(&spki);
        tbs_body.extend_from_slice(&exts);
        let tbs = der_tlv(TAG_SEQUENCE, &tbs_body);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&der_tlv(TAG_BIT_STRING, &[0x00, 0xaa, 0xbb]));
        let cert = der_tlv(TAG_SEQUENCE, &cert_body);
        (cert, spki)
    }

    #[test]
    fn extracts_spki_sha256_cn_and_san_from_cert() {
        let (cert, spki) = build_synthetic_cert();
        let info = parse_certificate(&cert).expect("valid synthetic cert");
        assert_eq!(info.spki_der, spki.as_slice());
        assert_eq!(info.spki_sha256, sha256(&spki));
        assert_eq!(info.subject_cn, Some("mini-pi.local"));
        assert_eq!(info.san_dns, vec!["localhost", "*.example.com"]);
        assert_eq!(info.san_ips, vec![[10, 0, 2, 2]]);

        assert!(info.matches_host("localhost"));
        assert!(info.matches_host("api.example.com"));
        assert!(!info.matches_host("a.b.example.com"));
        assert!(info.matches_host("10.0.2.2"));
        assert!(!info.matches_host("127.0.0.1"));
    }

    #[test]
    fn malformed_and_truncated_der_never_panics() {
        let (cert, _) = build_synthetic_cert();

        // Every strict prefix of a valid cert must cleanly return Err without panicking
        for cut in 0..cert.len() {
            assert!(
                parse_certificate(&cert[..cut]).is_err(),
                "expected error at truncation length {cut}"
            );
        }

        // Trailing garbage rejected
        let mut with_trailing = cert.clone();
        with_trailing.push(0x00);
        assert_eq!(parse_certificate(&with_trailing), Err(X509Error::TrailingData));

        // Indefinite length (0x80) rejected
        assert_eq!(parse_certificate(&[0x30, 0x80, 0x00, 0x00]), Err(X509Error::InvalidLength));

        // Overflowing/huge length (0x84 0xff 0xff 0xff 0xff) rejected without panic
        assert_eq!(
            parse_certificate(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00]),
            Err(X509Error::Truncated)
        );

        // Non-minimal long-form length (0x81 0x05) rejected
        assert_eq!(
            parse_certificate(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]),
            Err(X509Error::InvalidLength)
        );

        // 5-byte length (0x85 ...) rejected
        assert_eq!(
            parse_certificate(&[0x30, 0x85, 0x01, 0, 0, 0, 0]),
            Err(X509Error::InvalidLength)
        );

        // Wrong outer tag
        assert_eq!(
            parse_certificate(&[0x02, 0x01, 0x00]),
            Err(X509Error::UnexpectedTag {
                expected: 0x30,
                actual: 0x02
            })
        );
    }
}
