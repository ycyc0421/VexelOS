//! RFC 7748 X25519 Elliptic Curve Diffie-Hellman over Curve25519 (GF(2^255 - 19)).
//!
//! Uses pure-integer 5-limb 51-bit constant-time `u64`/`u128` field arithmetic,
//! constant-time `cswap`, Fermat inversion (`z^(p-2)`), RFC 7748 scalar clamping,
//! and strict all-zero low-order shared-secret rejection.

use crate::crypto::zeroize;
use core::fmt;
use core::hint::black_box;

const MASK51: u64 = (1u64 << 51) - 1;

/// Curve25519 standard basepoint `u = 9`.
pub const BASEPOINT: [u8; 32] = [
    9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// X25519 key agreement error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X25519Error {
    /// Peer public key produced an all-zero shared secret (low-order / contributory check failed).
    LowOrderPoint,
}

impl fmt::Display for X25519Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LowOrderPoint => write!(f, "X25519 shared secret is all-zero (low-order point)"),
        }
    }
}

/// Element of GF(2^255 - 19) stored as 5 base-2^51 limbs.
#[derive(Clone, Copy)]
pub(crate) struct Fe(pub(crate) [u64; 5]);

impl Fe {
    pub(crate) const ZERO: Self = Self([0, 0, 0, 0, 0]);
    pub(crate) const ONE: Self = Self([1, 0, 0, 0, 0]);

    #[inline]
    pub(crate) const fn from_bytes(bytes: &[u8; 32]) -> Self {
        let w0 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let w1 = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let w2 = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let w3 = u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);

        // RFC 7748 §5: bit 255 is masked off via `& MASK51` on `w3 >> 12`.
        Self([
            w0 & MASK51,
            ((w0 >> 51) | (w1 << 13)) & MASK51,
            ((w1 >> 38) | (w2 << 26)) & MASK51,
            ((w2 >> 25) | (w3 << 39)) & MASK51,
            (w3 >> 12) & MASK51,
        ])
    }

    #[inline]
    fn reduce(mut h: [u64; 5]) -> Self {
        for _ in 0..2 {
            let c0 = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c0;
            let c1 = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c1;
            let c2 = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c2;
            let c3 = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c3;
            let c4 = h[4] >> 51;
            h[4] &= MASK51;
            h[0] += c4 * 19;
        }
        Self(h)
    }

    #[inline]
    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce(self.0).0;

        // Constant-time canonical reduction modulo p = 2^255 - 19
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c0 = h[0] >> 51;
        h[0] &= MASK51;
        h[1] += c0;
        let c1 = h[1] >> 51;
        h[1] &= MASK51;
        h[2] += c1;
        let c2 = h[2] >> 51;
        h[2] &= MASK51;
        h[3] += c2;
        let c3 = h[3] >> 51;
        h[3] &= MASK51;
        h[4] = (h[4] + c3) & MASK51;

        let u0 = h[0] | (h[1] << 51);
        let u1 = (h[1] >> 13) | (h[2] << 38);
        let u2 = (h[2] >> 26) | (h[3] << 25);
        let u3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&u0.to_le_bytes());
        out[8..16].copy_from_slice(&u1.to_le_bytes());
        out[16..24].copy_from_slice(&u2.to_le_bytes());
        out[24..32].copy_from_slice(&u3.to_le_bytes());
        out
    }

    #[inline]
    pub(crate) fn add(self, rhs: Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    #[inline]
    pub(crate) fn sub(self, rhs: Self) -> Self {
        // Add 4*p so subtraction never underflows even for slightly unreduced inputs (< 2^52).
        const P4_0: u64 = 4 * ((1u64 << 51) - 19);
        const P4_I: u64 = 4 * ((1u64 << 51) - 1);
        Self::reduce([
            (self.0[0] + P4_0) - rhs.0[0],
            (self.0[1] + P4_I) - rhs.0[1],
            (self.0[2] + P4_I) - rhs.0[2],
            (self.0[3] + P4_I) - rhs.0[3],
            (self.0[4] + P4_I) - rhs.0[4],
        ])
    }

    #[inline]
    pub(crate) fn mul(self, rhs: Self) -> Self {
        let a0 = u128::from(self.0[0]);
        let a1 = u128::from(self.0[1]);
        let a2 = u128::from(self.0[2]);
        let a3 = u128::from(self.0[3]);
        let a4 = u128::from(self.0[4]);

        let b0 = u128::from(rhs.0[0]);
        let b1 = u128::from(rhs.0[1]);
        let b2 = u128::from(rhs.0[2]);
        let b3 = u128::from(rhs.0[3]);
        let b4 = u128::from(rhs.0[4]);

        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let c0 = t0 >> 51;
        let mut h0 = (t0 as u64) & MASK51;
        t1 += c0;
        let c1 = t1 >> 51;
        let mut h1 = (t1 as u64) & MASK51;
        t2 += c1;
        let c2 = t2 >> 51;
        let h2 = (t2 as u64) & MASK51;
        t3 += c2;
        let c3 = t3 >> 51;
        let h3 = (t3 as u64) & MASK51;
        t4 += c3;
        let c4 = t4 >> 51;
        let h4 = (t4 as u64) & MASK51;

        h0 += (c4 as u64) * 19;
        let c = h0 >> 51;
        h0 &= MASK51;
        h1 += c;

        Self([h0, h1, h2, h3, h4])
    }

    #[inline]
    pub(crate) fn square(self) -> Self {
        self.mul(self)
    }

    #[inline]
    pub(crate) fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    #[inline]
    fn mul_a24(self) -> Self {
        const A24: u128 = 121_665;
        let t0 = u128::from(self.0[0]) * A24;
        let mut t1 = u128::from(self.0[1]) * A24;
        let mut t2 = u128::from(self.0[2]) * A24;
        let mut t3 = u128::from(self.0[3]) * A24;
        let mut t4 = u128::from(self.0[4]) * A24;

        let c0 = t0 >> 51;
        let mut h0 = (t0 as u64) & MASK51;
        t1 += c0;
        let c1 = t1 >> 51;
        let mut h1 = (t1 as u64) & MASK51;
        t2 += c1;
        let c2 = t2 >> 51;
        let h2 = (t2 as u64) & MASK51;
        t3 += c2;
        let c3 = t3 >> 51;
        let h3 = (t3 as u64) & MASK51;
        t4 += c3;
        let c4 = t4 >> 51;
        let h4 = (t4 as u64) & MASK51;

        h0 += (c4 as u64) * 19;
        let c = h0 >> 51;
        h0 &= MASK51;
        h1 += c;

        Self([h0, h1, h2, h3, h4])
    }

    pub(crate) fn pow2k(mut self, k: usize) -> Self {
        for _ in 0..k {
            self = self.square();
        }
        self
    }

    /// Compute `self^((p - 5) / 8) = self^(2^252 - 3)` for Ed25519 square root decoding.
    pub(crate) fn pow22523(self) -> Self {
        let z2 = self.square(); // 2^1
        let z9 = z2.pow2k(2).mul(self); // 9
        let z11 = z9.mul(z2); // 11
        let z_5_0 = z11.square().mul(z9); // 2^5 - 1
        let z_10_0 = z_5_0.pow2k(5).mul(z_5_0); // 2^10 - 1
        let z_20_0 = z_10_0.pow2k(10).mul(z_10_0); // 2^20 - 1
        let z_40_0 = z_20_0.pow2k(20).mul(z_20_0); // 2^40 - 1
        let z_50_0 = z_40_0.pow2k(10).mul(z_10_0); // 2^50 - 1
        let z_100_0 = z_50_0.pow2k(50).mul(z_50_0); // 2^100 - 1
        let z_200_0 = z_100_0.pow2k(100).mul(z_100_0); // 2^200 - 1
        let z_250_0 = z_200_0.pow2k(50).mul(z_50_0); // 2^250 - 1
        z_250_0.pow2k(2).mul(self) // (2^250 - 1)*4 + 1 = 2^252 - 3
    }

    /// Compute `self^(p - 2) = self^(2^255 - 21)` via the standard Curve25519 addition chain.
    fn invert(self) -> Self {
        let z2 = self.square(); // 2^1
        let z9 = z2.pow2k(2).mul(self); // 2^3 + 1 = 9
        let z11 = z9.mul(z2); // 11
        let z_5_0 = z11.square().mul(z9); // 2^5 - 1
        let z_10_0 = z_5_0.pow2k(5).mul(z_5_0); // 2^10 - 1
        let z_20_0 = z_10_0.pow2k(10).mul(z_10_0); // 2^20 - 1
        let z_40_0 = z_20_0.pow2k(20).mul(z_20_0); // 2^40 - 1
        let z_50_0 = z_40_0.pow2k(10).mul(z_10_0); // 2^50 - 1
        let z_100_0 = z_50_0.pow2k(50).mul(z_50_0); // 2^100 - 1
        let z_200_0 = z_100_0.pow2k(100).mul(z_100_0); // 2^200 - 1
        let z_250_0 = z_200_0.pow2k(50).mul(z_50_0); // 2^250 - 1
        z_250_0.pow2k(5).mul(z11) // (2^250 - 1)*32 + 11 = 2^255 - 21
    }
}

/// Constant-time conditional swap of two field elements (`swap` must be `0` or `1`).
#[inline(never)]
fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
    let mask = black_box(0u64.wrapping_sub(swap & 1));
    for i in 0..5 {
        let x = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= x;
        b.0[i] ^= x;
    }
}

/// Clamp a 32-byte scalar per RFC 7748 §5.
#[inline]
pub fn clamp_scalar(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

/// Raw RFC 7748 §5 X25519 scalar multiplication without rejecting the all-zero output.
pub fn x25519_raw(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    let mut k = clamp_scalar(*scalar);
    let x_1 = Fe::from_bytes(u_bytes);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let mut swap: u64 = 0;

    for t in (0..255).rev() {
        let k_t = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.square();
        let b = x_2.sub(z_2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).square();
        z_3 = x_1.mul(da.sub(cb).square());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(e.mul_a24()));
    }

    cswap(swap, &mut x_2, &mut x_3);
    cswap(swap, &mut z_2, &mut z_3);

    zeroize(&mut k);
    x_2.mul(z_2.invert()).to_bytes()
}

/// Derive a 32-byte X25519 public key from a 32-byte secret key.
pub fn x25519_public_key(secret: &[u8; 32]) -> [u8; 32] {
    x25519_raw(secret, &BASEPOINT)
}

/// Compute X25519 shared secret with RFC 7748 §6.1 all-zero low-order rejection.
pub fn x25519(secret: &[u8; 32], peer_public: &[u8; 32]) -> Result<[u8; 32], X25519Error> {
    let shared = x25519_raw(secret, peer_public);
    let mut acc: u8 = 0;
    for &b in &shared {
        acc |= b;
    }
    if black_box(acc) == 0 {
        return Err(X25519Error::LowOrderPoint);
    }
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn decode_hex32(s: &str) -> [u8; 32] {
        let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(bytes.len(), 64);
        let mut out = [0u8; 32];
        for i in 0..32 {
            let hi = match bytes[i * 2] {
                b'0'..=b'9' => bytes[i * 2] - b'0',
                b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
                b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
                _ => panic!("bad hex"),
            };
            let lo = match bytes[i * 2 + 1] {
                b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
                b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
                b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
                _ => panic!("bad hex"),
            };
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn rfc7748_section_5_2_scalar_mult_vectors() {
        // Test vector 1
        let k1 = decode_hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = decode_hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let exp1 = decode_hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
        assert_eq!(x25519(&k1, &u1).unwrap(), exp1);

        // Test vector 2 (high bit 255 set in u2; must be masked off per RFC 7748 §5)
        let k2 = decode_hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
        let u2 = decode_hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
        let exp2 = decode_hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957");
        assert_eq!(x25519(&k2, &u2).unwrap(), exp2);

        // Iterated test vector: 1 iteration and 1,000 iterations starting from k = u = 9
        let mut k = BASEPOINT;
        let mut u = BASEPOINT;
        let out_1 = x25519_raw(&k, &u);
        assert_eq!(
            out_1,
            decode_hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        );
        u = k;
        k = out_1;
        for _ in 1..1000 {
            let next = x25519_raw(&k, &u);
            u = k;
            k = next;
        }
        assert_eq!(
            k,
            decode_hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")
        );
    }

    #[test]
    fn rfc7748_section_6_1_alice_bob_dh_vector() {
        let alice_priv =
            decode_hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_pub_expected =
            decode_hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_priv =
            decode_hex32("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_pub_expected =
            decode_hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_expected =
            decode_hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

        let alice_pub = x25519_public_key(&alice_priv);
        let bob_pub = x25519_public_key(&bob_priv);
        assert_eq!(alice_pub, alice_pub_expected);
        assert_eq!(bob_pub, bob_pub_expected);

        let shared_ab = x25519(&alice_priv, &bob_pub).unwrap();
        let shared_ba = x25519(&bob_priv, &alice_pub).unwrap();
        assert_eq!(shared_ab, shared_expected);
        assert_eq!(shared_ba, shared_expected);
    }

    #[test]
    fn rejects_low_order_points() {
        let sk = decode_hex32("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let zero = [0u8; 32];
        let one = {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        };
        let p_minus_1 = decode_hex32(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        );
        assert_eq!(x25519(&sk, &zero), Err(X25519Error::LowOrderPoint));
        assert_eq!(x25519(&sk, &one), Err(X25519Error::LowOrderPoint));
        assert_eq!(x25519(&sk, &p_minus_1), Err(X25519Error::LowOrderPoint));
    }
}
