//! RFC 8439 pure-integer ChaCha20, Poly1305 (5-limb 26-bit constant-time arithmetic),
//! and AEAD `ChaCha20Poly1305`.

use crate::crypto::sha256::ct_eq;
use crate::crypto::{zeroize, zeroize_u32};
use core::fmt;

/// ChaCha20-Poly1305 key length in bytes.
pub const KEY_LEN: usize = 32;
/// ChaCha20-Poly1305 nonce length in bytes.
pub const NONCE_LEN: usize = 12;
/// Poly1305 authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// Maximum RFC 8439 §2.8 AEAD plaintext length: `(2^32 - 1) * 64` bytes (block 0 is Poly1305 OTK).
const MAX_AEAD_PLAINTEXT_LEN: u64 = (u32::MAX as u64) * 64;

/// AEAD encryption/decryption error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    BufferTooShort,
    TagMismatch,
    CounterOverflow,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooShort => write!(f, "AEAD buffer shorter than 16-byte tag"),
            Self::TagMismatch => write!(f, "AEAD Poly1305 authentication tag mismatch"),
            Self::CounterOverflow => write!(f, "ChaCha20 32-bit block counter overflow"),
        }
    }
}

/// RFC 8439 §2.1 ChaCha20 quarter-round on indices `(a, b, c, d)`.
#[inline]
pub fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

#[inline]
fn read_le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// RFC 8439 §2.3 ChaCha20 block function producing 64 keystream bytes.
pub fn chacha20_block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; 64] {
    let mut initial: [u32; 16] = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        read_le_u32(&key[0..4]),
        read_le_u32(&key[4..8]),
        read_le_u32(&key[8..12]),
        read_le_u32(&key[12..16]),
        read_le_u32(&key[16..20]),
        read_le_u32(&key[20..24]),
        read_le_u32(&key[24..28]),
        read_le_u32(&key[28..32]),
        counter,
        read_le_u32(&nonce[0..4]),
        read_le_u32(&nonce[4..8]),
        read_le_u32(&nonce[8..12]),
    ];

    let mut working = initial;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    zeroize_u32(&mut initial);
    zeroize_u32(&mut working);
    out
}

/// RFC 8439 §2.4 XOR `data` in place with ChaCha20 keystream starting at `initial_counter`.
///
/// Rejects any `(initial_counter, data.len())` pair that would overflow the 32-bit block counter.
pub fn chacha20_xor(
    key: &[u8; KEY_LEN],
    initial_counter: u32,
    nonce: &[u8; NONCE_LEN],
    data: &mut [u8],
) -> Result<(), AeadError> {
    let blocks = (data.len() as u64).div_ceil(64);
    if u64::from(initial_counter) + blocks > u64::from(u32::MAX) + 1 {
        return Err(AeadError::CounterOverflow);
    }

    let mut counter = initial_counter;
    let mut offset = 0usize;
    while offset < data.len() {
        let mut block = chacha20_block(key, counter, nonce);
        let chunk_len = (data.len() - offset).min(64);
        for i in 0..chunk_len {
            data[offset + i] ^= block[i];
        }
        zeroize(&mut block);
        offset += chunk_len;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// RFC 8439 §2.5 streaming Poly1305 authenticator using pure-integer 5x26-bit limbs.
pub struct Poly1305 {
    r: [u32; 5],
    s: [u32; 4], // r[1..5] * 5
    h: [u32; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        zeroize_u32(&mut self.r);
        zeroize_u32(&mut self.s);
        zeroize_u32(&mut self.h);
        zeroize_u32(&mut self.pad);
        zeroize(&mut self.buf);
        self.buf_len = 0;
    }
}

impl Poly1305 {
    /// Initialize Poly1305 with a 32-byte one-time key (`r || s`).
    pub fn new(key: &[u8; 32]) -> Self {
        let t0 = read_le_u32(&key[0..4]);
        let t1 = read_le_u32(&key[3..7]);
        let t2 = read_le_u32(&key[6..10]);
        let t3 = read_le_u32(&key[9..13]);
        let t4 = read_le_u32(&key[12..16]);

        // RFC 8439 §2.5 clamping masks embedded directly into 26-bit limbs
        let r0 = t0 & 0x03ff_ffff;
        let r1 = (t1 >> 2) & 0x03ff_ff03;
        let r2 = (t2 >> 4) & 0x03ff_c0ff;
        let r3 = (t3 >> 6) & 0x03f0_3fff;
        let r4 = (t4 >> 8) & 0x000f_ffff;

        let pad = [
            read_le_u32(&key[16..20]),
            read_le_u32(&key[20..24]),
            read_le_u32(&key[24..28]),
            read_le_u32(&key[28..32]),
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad,
            buf: [0; 16],
            buf_len: 0,
        }
    }

    #[inline]
    fn process_block(&mut self, block: &[u8; 16], is_final_partial: bool) {
        let hibit: u32 = if is_final_partial { 0 } else { 1 << 24 };

        let h0 = self.h[0] + (read_le_u32(&block[0..4]) & 0x03ff_ffff);
        let h1 = self.h[1] + ((read_le_u32(&block[3..7]) >> 2) & 0x03ff_ffff);
        let h2 = self.h[2] + ((read_le_u32(&block[6..10]) >> 4) & 0x03ff_ffff);
        let h3 = self.h[3] + ((read_le_u32(&block[9..13]) >> 6) & 0x03ff_ffff);
        let h4 = self.h[4] + ((read_le_u32(&block[12..16]) >> 8) | hibit);

        let r0 = u64::from(self.r[0]);
        let r1 = u64::from(self.r[1]);
        let r2 = u64::from(self.r[2]);
        let r3 = u64::from(self.r[3]);
        let r4 = u64::from(self.r[4]);

        let s1 = u64::from(self.s[0]);
        let s2 = u64::from(self.s[1]);
        let s3 = u64::from(self.s[2]);
        let s4 = u64::from(self.s[3]);

        let h0 = u64::from(h0);
        let h1 = u64::from(h1);
        let h2 = u64::from(h2);
        let h3 = u64::from(h3);
        let h4 = u64::from(h4);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let c = (d0 >> 26) as u32;
        let mut nh0 = (d0 as u32) & 0x03ff_ffff;
        d1 += u64::from(c);

        let c = (d1 >> 26) as u32;
        let mut nh1 = (d1 as u32) & 0x03ff_ffff;
        d2 += u64::from(c);

        let c = (d2 >> 26) as u32;
        let nh2 = (d2 as u32) & 0x03ff_ffff;
        d3 += u64::from(c);

        let c = (d3 >> 26) as u32;
        let nh3 = (d3 as u32) & 0x03ff_ffff;
        d4 += u64::from(c);

        let c = (d4 >> 26) as u32;
        let nh4 = (d4 as u32) & 0x03ff_ffff;
        nh0 += c * 5;

        let c = nh0 >> 26;
        nh0 &= 0x03ff_ffff;
        nh1 += c;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }

    /// Feed message bytes into Poly1305.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..16].copy_from_slice(&data[..need]);
            let blk = self.buf;
            self.process_block(&blk, false);
            self.buf_len = 0;
            data = &data[need..];
        }

        while data.len() >= 16 {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&data[..16]);
            self.process_block(&blk, false);
            data = &data[16..];
        }

        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// Pad with `0x00` bytes up to the next 16-byte boundary (used by AEAD RFC 8439 §2.8).
    pub fn pad16(&mut self) {
        if self.buf_len > 0 {
            let zeros = [0u8; 16];
            let rem = 16 - self.buf_len;
            self.update(&zeros[..rem]);
        }
    }

    /// Finalize and return the 16-byte Poly1305 MAC tag.
    pub fn finalize(mut self) -> [u8; TAG_LEN] {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            blk[self.buf_len] = 1;
            self.process_block(&blk, true);
        }

        // Full carry propagation
        let mut h0 = self.h[0];
        let mut h1 = self.h[1];
        let mut h2 = self.h[2];
        let mut h3 = self.h[3];
        let mut h4 = self.h[4];

        let c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        let c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        let c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        let c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        let c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Constant-time conditional subtraction of p = 2^130 - 5
        let mut g0 = h0.wrapping_add(5);
        let c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1.wrapping_add(c);
        let c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2.wrapping_add(c);
        let c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3.wrapping_add(c);
        let c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // If g4 underflowed (bit 31 == 1), h < p so mask = 0; else h >= p so mask = 0xffff_ffff.
        let mask = (g4 >> 31).wrapping_sub(1);
        let nmask = !mask;
        h0 = (h0 & nmask) | (g0 & mask);
        h1 = (h1 & nmask) | (g1 & mask);
        h2 = (h2 & nmask) | (g2 & mask);
        h3 = (h3 & nmask) | (g3 & mask);
        h4 = (h4 & nmask) | (g4 & mask);

        // Pack 5x26-bit limbs into 4x32-bit little-endian words
        let w0 = h0 | (h1 << 26);
        let w1 = (h1 >> 6) | (h2 << 20);
        let w2 = (h2 >> 12) | (h3 << 14);
        let w3 = (h3 >> 18) | (h4 << 8);

        // Add s mod 2^128
        let mut f = u64::from(w0) + u64::from(self.pad[0]);
        let o0 = f as u32;
        f = u64::from(w1) + u64::from(self.pad[1]) + (f >> 32);
        let o1 = f as u32;
        f = u64::from(w2) + u64::from(self.pad[2]) + (f >> 32);
        let o2 = f as u32;
        f = u64::from(w3) + u64::from(self.pad[3]) + (f >> 32);
        let o3 = f as u32;

        let mut tag = [0u8; TAG_LEN];
        tag[0..4].copy_from_slice(&o0.to_le_bytes());
        tag[4..8].copy_from_slice(&o1.to_le_bytes());
        tag[8..12].copy_from_slice(&o2.to_le_bytes());
        tag[12..16].copy_from_slice(&o3.to_le_bytes());
        tag
    }
}

/// One-shot RFC 8439 Poly1305 MAC.
pub fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; TAG_LEN] {
    let mut st = Poly1305::new(key);
    st.update(msg);
    st.finalize()
}

/// RFC 8439 §2.8 AEAD `ChaCha20-Poly1305`.
pub struct ChaCha20Poly1305 {
    key: [u8; KEY_LEN],
}

impl Drop for ChaCha20Poly1305 {
    fn drop(&mut self) {
        zeroize(&mut self.key);
    }
}

impl ChaCha20Poly1305 {
    /// Construct a new AEAD instance from a 32-byte key.
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        Self { key: *key }
    }

    fn compute_tag(&self, nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
        let mut block0 = chacha20_block(&self.key, 0, nonce);
        let mut otk = [0u8; 32];
        otk.copy_from_slice(&block0[..32]);
        zeroize(&mut block0);

        let mut mac = Poly1305::new(&otk);
        zeroize(&mut otk);

        mac.update(aad);
        mac.pad16();
        mac.update(ciphertext);
        mac.pad16();
        mac.update(&(aad.len() as u64).to_le_bytes());
        mac.update(&(ciphertext.len() as u64).to_le_bytes());
        mac.finalize()
    }

    /// Encrypt `plaintext` in place and return the detached 16-byte Poly1305 tag.
    pub fn seal_in_place_detached(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; TAG_LEN], AeadError> {
        if (buffer.len() as u64) > MAX_AEAD_PLAINTEXT_LEN {
            return Err(AeadError::CounterOverflow);
        }
        chacha20_xor(&self.key, 1, nonce, buffer)?;
        Ok(self.compute_tag(nonce, aad, buffer))
    }

    /// Verify detached `tag` in constant time BEFORE decrypting `buffer` in place.
    /// Leaves `buffer` completely untouched on tag mismatch.
    pub fn open_in_place_detached(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), AeadError> {
        if (buffer.len() as u64) > MAX_AEAD_PLAINTEXT_LEN {
            return Err(AeadError::CounterOverflow);
        }
        let expected = self.compute_tag(nonce, aad, buffer);
        if !ct_eq(&expected, tag) {
            return Err(AeadError::TagMismatch);
        }
        chacha20_xor(&self.key, 1, nonce, buffer)?;
        Ok(())
    }

    /// Encrypt plaintext stored in `buf[..buf.len() - 16]` in place and write the 16-byte tag
    /// into `buf[buf.len() - 16..]`. Returns `Err(AeadError::BufferTooShort)` if `buf.len() < 16`.
    pub fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, AeadError> {
        if buf.len() < TAG_LEN {
            return Err(AeadError::BufferTooShort);
        }
        let ct_len = buf.len() - TAG_LEN;
        let (pt_ct, tag_slot) = buf.split_at_mut(ct_len);
        let tag = self.seal_in_place_detached(nonce, aad, pt_ct)?;
        tag_slot.copy_from_slice(&tag);
        Ok(buf.len())
    }

    /// Authenticate and decrypt `ciphertext || tag` in place.
    ///
    /// - Never panics on buffers shorter than 16 bytes (`Err(AeadError::BufferTooShort)`).
    /// - Verifies Poly1305 tag in constant time BEFORE decrypting, ensuring zero plaintext
    ///   exposure on tag mismatch (`Err(AeadError::TagMismatch)`).
    /// - Returns the plaintext length (`buf.len() - 16`) on success.
    pub fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, AeadError> {
        if buf.len() < TAG_LEN {
            return Err(AeadError::BufferTooShort);
        }
        let ct_len = buf.len() - TAG_LEN;
        let (ct, tag_slice) = buf.split_at_mut(ct_len);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(tag_slice);
        self.open_in_place_detached(nonce, aad, ct, &tag)?;
        Ok(ct_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn decode_hex(s: &str) -> Vec<u8> {
        let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(bytes.len() % 2, 0);
        let mut out = Vec::with_capacity(bytes.len() / 2);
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
    fn rfc8439_section_2_3_2_chacha20_block_vector() {
        let mut key = [0u8; 32];
        for i in 0..32 {
            key[i] = i as u8;
        }
        let nonce: [u8; 12] = [0, 0, 0, 0x09, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let block = chacha20_block(&key, 1, &nonce);
        let expected = decode_hex(
            "10f1e7e4 d13b5915 500fdd1f a32071c4 \
             c7d1f4c7 33c06803 0422aa9a c3d46c4e \
             d2826446 079faa09 14c2d705 d98b02a2 \
             b5129cd1 de164eb9 cbd083e8 a2503c4e",
        );
        assert_eq!(block.as_slice(), expected.as_slice());
    }

    #[test]
    fn rfc8439_section_2_4_2_chacha20_stream_vector() {
        let mut key = [0u8; 32];
        for i in 0..32 {
            key[i] = i as u8;
        }
        let nonce: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0];
        let mut data = b"Ladies and Gentlemen of the class of '99: \
                         If I could offer you only one tip for the future, \
                         sunscreen would be it."
            .to_vec();
        chacha20_xor(&key, 1, &nonce, &mut data).unwrap();
        let expected = decode_hex(
            "6e2e359a 2568f980 41ba0728 dd0d6981 \
             e97e7aec 1d4360c2 0a27afcc fd9fae0b \
             f91b65c5 524733ab 8f593dab cd62b357 \
             1639d624 e65152ab 8f530c35 9f0861d8 \
             07ca0dbf 500d6a61 56a38e08 8a22b65e \
             52bc514d 16ccf806 818ce91a b7793736 \
             5af90bbf 74a35be6 b40b8eed f2785e42 \
             874d",
        );
        assert_eq!(data, expected);
    }

    #[test]
    fn rfc8439_section_2_5_2_poly1305_vector() {
        let key_vec = decode_hex(
            "85d6be78 57556d33 7f4452fe 42d506a8 \
             0103808a fb0db2fd 4abff6af 4149f51b",
        );
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);
        let msg = b"Cryptographic Forum Research Group";
        let tag = poly1305_mac(&key, msg);
        let expected = decode_hex("a8061dc1 305136c6 c22b8baf 0c0127a9");
        assert_eq!(tag.as_slice(), expected.as_slice());
    }

    #[test]
    fn rfc8439_section_2_8_2_aead_vector_and_tamper_rejection() {
        let key_vec = decode_hex(
            "80818283 84858687 88898a8b 8c8d8e8f \
             90919293 94959697 98999a9b 9c9d9e9f",
        );
        let mut key = [0u8; 32];
        key.copy_from_slice(&key_vec);
        let nonce_vec = decode_hex("07000000 40414243 44454647");
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&nonce_vec);
        let aad = decode_hex("50515253 c0c1c2c3 c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: \
                          If I could offer you only one tip for the future, \
                          sunscreen would be it.";
        let expected_ct = decode_hex(
            "d31a8d34 648e60db 7b86afbc 53ef7ec2 \
             a4aded51 296e08fe a9e2b5a7 36ee62d6 \
             3dbea45e 8ca96712 82fafb69 da92728b \
             1a71de0a 9e060b29 05d6a5b6 7ecd3b36 \
             92ddbd7f 2d778b8c 9803aee3 28091b58 \
             fab324e4 fad67594 5585808b 4831d7bc \
             3ff4def0 8e4b7a9d e576d265 86cec64b \
             6116",
        );
        let expected_tag = decode_hex("1ae10b59 4f09e26a 7e902ecb d0600691");

        let aead = ChaCha20Poly1305::new(&key);

        let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
        buf.extend_from_slice(plaintext);
        buf.resize(plaintext.len() + TAG_LEN, 0);

        let sealed_len = aead.seal_in_place(&nonce, &aad, &mut buf).unwrap();
        assert_eq!(sealed_len, plaintext.len() + TAG_LEN);
        assert_eq!(&buf[..plaintext.len()], expected_ct.as_slice());
        assert_eq!(&buf[plaintext.len()..], expected_tag.as_slice());

        // Tampered tag rejected with zero plaintext exposure
        let mut bad_tag_buf = buf.clone();
        *bad_tag_buf.last_mut().unwrap() ^= 0x01;
        let snapshot = bad_tag_buf.clone();
        assert_eq!(
            aead.open_in_place(&nonce, &aad, &mut bad_tag_buf),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(bad_tag_buf, snapshot);

        // Tampered AAD rejected with zero plaintext exposure
        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 0x80;
        let mut bad_aad_buf = buf.clone();
        assert_eq!(
            aead.open_in_place(&nonce, &bad_aad, &mut bad_aad_buf),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(bad_aad_buf, buf);

        // Tampered ciphertext rejected
        let mut bad_ct_buf = buf.clone();
        bad_ct_buf[0] ^= 0x01;
        assert_eq!(
            aead.open_in_place(&nonce, &aad, &mut bad_ct_buf),
            Err(AeadError::TagMismatch)
        );

        // Short buffers (< 16 bytes) never panic
        let mut short = [0u8; 15];
        assert_eq!(
            aead.seal_in_place(&nonce, &aad, &mut short),
            Err(AeadError::BufferTooShort)
        );
        assert_eq!(
            aead.open_in_place(&nonce, &aad, &mut short),
            Err(AeadError::BufferTooShort)
        );
        let mut empty: [u8; 0] = [];
        assert_eq!(
            aead.open_in_place(&nonce, &aad, &mut empty),
            Err(AeadError::BufferTooShort)
        );

        // Valid open recovers exact plaintext
        let pt_len = aead.open_in_place(&nonce, &aad, &mut buf).unwrap();
        assert_eq!(pt_len, plaintext.len());
        assert_eq!(&buf[..pt_len], plaintext.as_slice());
    }

    #[test]
    fn rejects_chacha20_32bit_counter_overflow() {
        let key = [0x11u8; KEY_LEN];
        let nonce = [0x22u8; NONCE_LEN];

        // Exact last single block at counter = u32::MAX (64 bytes) is permitted
        let mut exact_64 = [0xaa; 64];
        assert_eq!(chacha20_xor(&key, u32::MAX, &nonce, &mut exact_64), Ok(()));

        // 65 bytes and 128 bytes at counter = u32::MAX would wrap to 0 -> must fail closed
        let mut overflow_65 = [0xbb; 65];
        assert_eq!(
            chacha20_xor(&key, u32::MAX, &nonce, &mut overflow_65),
            Err(AeadError::CounterOverflow)
        );
        assert_eq!(overflow_65, [0xbb; 65]);

        let mut overflow_128 = [0xcc; 128];
        assert_eq!(
            chacha20_xor(&key, u32::MAX, &nonce, &mut overflow_128),
            Err(AeadError::CounterOverflow)
        );
        assert_eq!(overflow_128, [0xcc; 128]);
    }
}
