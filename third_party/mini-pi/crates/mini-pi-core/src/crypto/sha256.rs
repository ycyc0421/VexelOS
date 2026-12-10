//! FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256,
//! and RFC 8446 §7.1 TLS 1.3 `HKDF-Expand-Label` / `Derive-Secret`.

use crate::crypto::{zeroize, zeroize_u32};
use core::fmt;
use core::hint::black_box;

/// SHA-256 digest length in bytes.
pub const SHA256_LEN: usize = 32;

/// SHA-256 block length in bytes.
const BLOCK_LEN: usize = 64;

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Streaming FIPS 180-4 SHA-256 hasher (cloneable for TLS 1.3 transcript snapshots).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize_u32(&mut self.state);
        zeroize(&mut self.buf);
    }
}

impl Sha256 {
    /// Initialize a fresh SHA-256 hasher.
    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Feed input bytes into the running hash.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = BLOCK_LEN - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..BLOCK_LEN].copy_from_slice(&data[..need]);
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf_len = 0;
            data = &data[need..];
        }

        while data.len() >= BLOCK_LEN {
            let mut block = [0u8; BLOCK_LEN];
            block.copy_from_slice(&data[..BLOCK_LEN]);
            compress(&mut self.state, &block);
            data = &data[BLOCK_LEN..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Finalize and return the 32-byte SHA-256 digest.
    pub fn finalize(mut self) -> [u8; SHA256_LEN] {
        let bit_len = self.total_len.wrapping_mul(8);

        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..BLOCK_LEN] {
                *b = 0;
            }
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf = [0u8; BLOCK_LEN];
            self.buf_len = 0;
        } else {
            for b in &mut self.buf[self.buf_len..56] {
                *b = 0;
            }
        }

        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.state, &block);

        let mut out = [0u8; SHA256_LEN];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[inline]
fn compress(state: &mut [u32; 8], block: &[u8; BLOCK_LEN]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// One-shot FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Constant-time byte-slice equality check (never short-circuits on content mismatch).
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    black_box(diff) == 0
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; SHA256_LEN] {
    let mut k_pad = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let mut hashed = sha256(key);
        k_pad[..SHA256_LEN].copy_from_slice(&hashed);
        zeroize(&mut hashed);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();

    zeroize(&mut inner_hash);
    zeroize(&mut k_pad);
    zeroize(&mut ipad);
    zeroize(&mut opad);
    out
}

/// HKDF error for out-of-bounds output/label/context lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HkdfError {
    OutputTooLong,
    LabelTooLong,
    ContextTooLong,
}

impl fmt::Display for HkdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputTooLong => write!(f, "HKDF output length exceeds maximum"),
            Self::LabelTooLong => write!(f, "TLS 1.3 HKDF label exceeds 255 bytes"),
            Self::ContextTooLong => write!(f, "TLS 1.3 HKDF context exceeds 255 bytes"),
        }
    }
}

/// RFC 5869 §2.2 `HKDF-Extract(salt, IKM) -> PRK`.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; SHA256_LEN] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; SHA256_LEN], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// RFC 5869 §2.3 `HKDF-Expand(PRK, info, L) -> OKM`.
pub fn hkdf_expand(prk: &[u8; SHA256_LEN], info: &[u8], out: &mut [u8]) -> Result<(), HkdfError> {
    const MAX_OUT: usize = 255 * SHA256_LEN;
    if out.len() > MAX_OUT {
        return Err(HkdfError::OutputTooLong);
    }
    if out.is_empty() {
        return Ok(());
    }

    let mut prev = [0u8; SHA256_LEN];
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    let mut counter: u8 = 1;

    while offset < out.len() {
        let mut k_pad = [0u8; BLOCK_LEN];
        k_pad[..SHA256_LEN].copy_from_slice(prk);
        let mut ipad = [0x36u8; BLOCK_LEN];
        let mut opad = [0x5cu8; BLOCK_LEN];
        for i in 0..BLOCK_LEN {
            ipad[i] ^= k_pad[i];
            opad[i] ^= k_pad[i];
        }

        let mut inner = Sha256::new();
        inner.update(&ipad);
        if prev_len > 0 {
            inner.update(&prev[..prev_len]);
        }
        inner.update(info);
        inner.update(&[counter]);
        let mut inner_hash = inner.finalize();

        let mut outer = Sha256::new();
        outer.update(&opad);
        outer.update(&inner_hash);
        prev = outer.finalize();
        prev_len = SHA256_LEN;

        zeroize(&mut inner_hash);
        zeroize(&mut k_pad);
        zeroize(&mut ipad);
        zeroize(&mut opad);

        let take = (out.len() - offset).min(SHA256_LEN);
        out[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }

    zeroize(&mut prev);
    Ok(())
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)`.
pub fn hkdf_expand_label(
    secret: &[u8; SHA256_LEN],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), HkdfError> {
    const PREFIX: &[u8] = b"tls13 ";
    if out.len() > u16::MAX as usize {
        return Err(HkdfError::OutputTooLong);
    }
    let full_label_len = PREFIX.len().saturating_add(label.len());
    if full_label_len > 255 {
        return Err(HkdfError::LabelTooLong);
    }
    if context.len() > 255 {
        return Err(HkdfError::ContextTooLong);
    }

    // Max HkdfLabel size: 2 (len) + 1 + 255 (label) + 1 + 255 (context) = 514 bytes
    let mut hkdf_label = [0u8; 516];
    let mut pos = 0usize;
    let out_len_be = (out.len() as u16).to_be_bytes();
    hkdf_label[pos..pos + 2].copy_from_slice(&out_len_be);
    pos += 2;

    hkdf_label[pos] = full_label_len as u8;
    pos += 1;
    hkdf_label[pos..pos + PREFIX.len()].copy_from_slice(PREFIX);
    pos += PREFIX.len();
    hkdf_label[pos..pos + label.len()].copy_from_slice(label);
    pos += label.len();

    hkdf_label[pos] = context.len() as u8;
    pos += 1;
    hkdf_label[pos..pos + context.len()].copy_from_slice(context);
    pos += context.len();

    hkdf_expand(secret, &hkdf_label[..pos], out)
}

/// RFC 8446 §7.1 `Derive-Secret(Secret, Label, Transcript-Hash)`.
pub fn derive_secret(
    secret: &[u8; SHA256_LEN],
    label: &[u8],
    transcript_hash: &[u8; SHA256_LEN],
) -> [u8; SHA256_LEN] {
    let mut out = [0u8; SHA256_LEN];
    hkdf_expand_label(secret, label, transcript_hash, &mut out)
        .expect("TLS 1.3 Derive-Secret label/context always fit within RFC 8446 limits");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn decode_hex(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(bytes.len() % 2, 0);
        for chunk in bytes.chunks_exact(2) {
            let hi = match chunk[0] {
                b'0'..=b'9' => chunk[0] - b'0',
                b'a'..=b'f' => chunk[0] - b'a' + 10,
                b'A'..=b'F' => chunk[0] - b'A' + 10,
                _ => panic!("bad hex"),
            };
            let lo = match chunk[1] {
                b'0'..=b'9' => chunk[1] - b'0',
                b'a'..=b'f' => chunk[1] - b'a' + 10,
                b'A'..=b'F' => chunk[1] - b'A' + 10,
                _ => panic!("bad hex"),
            };
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn nist_sha256_official_vectors() {
        // Empty string
        assert_eq!(
            sha256(b"").as_slice(),
            decode_hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").as_slice()
        );
        // "abc"
        assert_eq!(
            sha256(b"abc").as_slice(),
            decode_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").as_slice()
        );
        // Two-block message (FIPS 180-4)
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").as_slice(),
            decode_hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1").as_slice()
        );
        // Streaming chunked update matches one-shot
        let msg = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        let mut h = Sha256::new();
        for chunk in msg.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(
            h.finalize().as_slice(),
            decode_hex("cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1").as_slice()
        );
        // 1,000,000 'a's
        let mut h = Sha256::new();
        let blk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&blk);
        }
        assert_eq!(
            h.finalize().as_slice(),
            decode_hex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0").as_slice()
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_vectors() {
        // Test Case 1
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        assert_eq!(
            hmac_sha256(&key1, data1).as_slice(),
            decode_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7").as_slice()
        );
        // Test Case 2 ("Jefe")
        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?").as_slice(),
            decode_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843").as_slice()
        );
        // Test Case 6 (key > 64 bytes)
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hmac_sha256(&key6, data6).as_slice(),
            decode_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54").as_slice()
        );
    }

    #[test]
    fn rfc5869_hkdf_sha256_test_case_1() {
        let ikm = decode_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let expected_prk =
            decode_hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let expected_okm = decode_hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );

        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(prk.as_slice(), expected_prk.as_slice());

        let mut okm = vec![0u8; 42];
        hkdf_expand(&prk, &info, &mut okm).unwrap();
        assert_eq!(okm, expected_okm);
    }

    #[test]
    fn rfc8446_tls13_key_schedule_early_and_derive_secret_vectors() {
        // RFC 8448 §3 official TLS 1.3 SHA-256 key schedule vectors:
        // early_secret = HKDF-Extract(0, 0)
        let early_secret = hkdf_extract(&[0u8; 32], &[0u8; 32]);
        assert_eq!(
            early_secret.as_slice(),
            decode_hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")
                .as_slice()
        );

        // derived_secret = Derive-Secret(early_secret, "derived", SHA-256(""))
        let empty_hash = sha256(b"");
        let derived = derive_secret(&early_secret, b"derived", &empty_hash);
        assert_eq!(
            derived.as_slice(),
            decode_hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
                .as_slice()
        );

        // RFC 8448 §3 handshake key & IV derivation from server handshake traffic secret:
        let mut s_hs_traffic = [0u8; 32];
        s_hs_traffic.copy_from_slice(&decode_hex(
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38",
        ));
        let mut s_hs_key = [0u8; 16];
        let mut s_hs_iv = [0u8; 12];
        hkdf_expand_label(&s_hs_traffic, b"key", b"", &mut s_hs_key).unwrap();
        hkdf_expand_label(&s_hs_traffic, b"iv", b"", &mut s_hs_iv).unwrap();
        assert_eq!(
            s_hs_key.as_slice(),
            decode_hex("3fce516009c21727d0f2e4e86ee403bc").as_slice()
        );
        assert_eq!(
            s_hs_iv.as_slice(),
            decode_hex("5d313eb2671276ee13000b30").as_slice()
        );
    }

    #[test]
    fn ct_eq_checks_all_bytes_and_lengths() {
        assert!(ct_eq(b"hello", b"hello"));
        assert!(!ct_eq(b"hello", b"hellp"));
        assert!(!ct_eq(b"hello", b"hell"));
        assert!(ct_eq(b"", b""));
    }
}
