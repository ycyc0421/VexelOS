//! RFC 8032 pure-integer Ed25519 signature verification over GF(2^255 - 19).
//!
//! Reuses the 5x51-bit Curve25519 field arithmetic from [`crate::crypto::x25519`] and
//! FIPS 180-4 SHA-512 from [`crate::crypto::sha512`]. Enforces canonical `y < p` decoding,
//! RFC 8032 §5.1.3 `x == 0 && sign == 1` rejection, and strict `S < L` non-malleability.

use crate::crypto::sha512::Sha512;
use crate::crypto::x25519::Fe;

/// Curve25519 prime modulus `p = 2^255 - 19` in little-endian bytes.
const P_LE: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// Subgroup order `L = 2^252 + 27742317777372353535851937790883648493` in 4x64-bit LE limbs.
const L_LIMBS: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// Curve constant `d = -121665 / 121666 mod p` in little-endian bytes.
const D_LE: [u8; 32] = [
    163, 120, 89, 19, 202, 77, 235, 117, 171, 216, 65, 65, 77, 10, 112, 0, 152, 232, 121, 119, 121,
    64, 199, 140, 115, 254, 111, 43, 238, 108, 3, 82,
];

/// `sqrt(-1) = 2^((p - 1) / 4) mod p` in little-endian bytes.
const SQRT_M1_LE: [u8; 32] = [
    176, 160, 14, 74, 39, 27, 238, 196, 120, 228, 47, 173, 6, 24, 67, 47, 167, 215, 251, 61, 153,
    0, 77, 43, 11, 223, 193, 79, 128, 36, 131, 43,
];

/// Ed25519 basepoint `B_x` in little-endian bytes.
const BX_LE: [u8; 32] = [
    26, 213, 37, 143, 96, 45, 86, 201, 178, 167, 37, 149, 96, 199, 44, 105, 92, 220, 214, 253, 49,
    226, 164, 192, 254, 83, 110, 205, 211, 54, 105, 33,
];

/// Ed25519 basepoint `B_y = 4 / 5 mod p` in little-endian bytes.
const BY_LE: [u8; 32] = [
    88, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102,
    102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102,
];

const FE_D: Fe = Fe::from_bytes(&D_LE);
const FE_SQRT_M1: Fe = Fe::from_bytes(&SQRT_M1_LE);

/// Extended twisted Edwards point `(X : Y : Z : T)` with `x = X/Z`, `y = Y/Z`, `x*y = T/Z`.
#[derive(Clone, Copy)]
struct ExtPoint {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl ExtPoint {
    const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    fn basepoint() -> Self {
        let x = Fe::from_bytes(&BX_LE);
        let y = Fe::from_bytes(&BY_LE);
        Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        }
    }

    /// Complete unified addition on Ed25519 (`a = -1`, RFC 8032 §5.1.4).
    fn add(self, rhs: Self) -> Self {
        let d2 = FE_D.add(FE_D);
        let a = self.y.sub(self.x).mul(rhs.y.sub(rhs.x));
        let b = self.y.add(self.x).mul(rhs.y.add(rhs.x));
        let c = self.t.mul(d2).mul(rhs.t);
        let zz = self.z.mul(rhs.z);
        let d = zz.add(zz);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Dedicated point doubling on Ed25519 (`a = -1`, RFC 8032 §5.1.4).
    fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let z2 = self.z.square();
        let c = z2.add(z2);
        let h = a.add(b);
        let e = h.sub(self.x.add(self.y).square());
        let g = a.sub(b);
        let f = c.add(g);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    /// Double-and-add scalar multiplication `[s]P` for a 256-bit little-endian scalar.
    fn scalar_mul(self, scalar: &[u64; 4]) -> Self {
        let mut acc = Self::IDENTITY;
        for limb_idx in (0..4).rev() {
            let limb = scalar[limb_idx];
            for bit in (0..64).rev() {
                acc = acc.double();
                if ((limb >> bit) & 1) != 0 {
                    acc = acc.add(self);
                }
            }
        }
        acc
    }

    /// Projective equality check without field inversion:
    /// `X1 * Z2 == X2 * Z1` and `Y1 * Z2 == Y2 * Z1` mod `p`.
    fn eq_point(self, rhs: Self) -> bool {
        let lhs_x = self.x.mul(rhs.z).to_bytes();
        let rhs_x = rhs.x.mul(self.z).to_bytes();
        let lhs_y = self.y.mul(rhs.z).to_bytes();
        let rhs_y = rhs.y.mul(self.z).to_bytes();
        lhs_x == rhs_x && lhs_y == rhs_y
    }
}

/// Check strictly `a < b` on 32-byte little-endian unsigned integers.
fn lt_le_bytes(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Decode a compressed 32-byte Ed25519 point per RFC 8032 §5.1.3.
fn decode_point(enc: &[u8; 32]) -> Option<ExtPoint> {
    let sign = (enc[31] >> 7) & 1;
    let mut y_bytes = *enc;
    y_bytes[31] &= 0x7f;

    // Strictly reject non-canonical y >= p = 2^255 - 19
    if !lt_le_bytes(&y_bytes, &P_LE) {
        return None;
    }

    let y = Fe::from_bytes(&y_bytes);
    let y2 = y.square();
    let u = y2.sub(Fe::ONE);
    let v = FE_D.mul(y2).add(Fe::ONE);

    // Candidate root x = u * v^3 * (u * v^7)^((p - 5) / 8)
    let v2 = v.square();
    let v3 = v2.mul(v);
    let v7 = v3.square().mul(v);
    let uv3 = u.mul(v3);
    let uv7 = u.mul(v7);
    let mut x = uv3.mul(uv7.pow22523());

    let vx2 = v.mul(x.square());
    if vx2.to_bytes() == u.to_bytes() {
        // valid root
    } else if vx2.add(u).to_bytes() == [0u8; 32] {
        x = x.mul(FE_SQRT_M1);
    } else {
        return None;
    }

    let x_bytes = x.to_bytes();
    let x_is_zero = x_bytes == [0u8; 32];
    if x_is_zero && sign == 1 {
        // RFC 8032 §5.1.3: reject negative zero
        return None;
    }
    if (x_bytes[0] & 1) != sign {
        x = x.neg();
    }

    Some(ExtPoint {
        x,
        y,
        z: Fe::ONE,
        t: x.mul(y),
    })
}

fn le_bytes_to_limbs4(bytes: &[u8; 32]) -> [u64; 4] {
    [
        u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
        u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_le_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
    ]
}

fn ge_limbs4(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn sub_limbs4(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let av = u128::from(a[i]);
        let bv = u128::from(b[i]) + borrow;
        if av >= bv {
            out[i] = (av - bv) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + av - bv) as u64;
            borrow = 1;
        }
    }
    out
}

/// Exact bitwise reduction of a 512-bit little-endian integer modulo `L`.
fn reduce_512_mod_l(hash: &[u8; 64]) -> [u64; 4] {
    let mut rem = [0u64; 4];
    for bit_idx in (0..512).rev() {
        let bit = u64::from((hash[bit_idx >> 3] >> (bit_idx & 7)) & 1);
        let carry = rem[3] >> 63;
        rem[3] = (rem[3] << 1) | (rem[2] >> 63);
        rem[2] = (rem[2] << 1) | (rem[1] >> 63);
        rem[1] = (rem[1] << 1) | (rem[0] >> 63);
        rem[0] = (rem[0] << 1) | bit;
        if carry != 0 || ge_limbs4(&rem, &L_LIMBS) {
            rem = sub_limbs4(&rem, &L_LIMBS);
        }
    }
    rem
}

/// Verify an RFC 8032 Ed25519 signature over `message` under 32-byte `public_key`.
pub fn verify(public_key: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != 64 {
        return false;
    }

    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&signature[..32]);
    s_bytes.copy_from_slice(&signature[32..64]);

    // Strictly reject non-canonical S >= L (RFC 8032 §5.1.7)
    let s = le_bytes_to_limbs4(&s_bytes);
    if ge_limbs4(&s, &L_LIMBS) {
        return false;
    }

    let Some(a_point) = decode_point(public_key) else {
        return false;
    };
    let Some(r_point) = decode_point(&r_bytes) else {
        return false;
    };

    // k = SHA-512(R_bytes || A_bytes || message) mod L
    let mut hasher = Sha512::new();
    hasher.update(&r_bytes);
    hasher.update(public_key);
    hasher.update(message);
    let h = hasher.finalize();
    let k = reduce_512_mod_l(&h);

    // Verify [S]B == R + [k]A
    let lhs = ExtPoint::basepoint().scalar_mul(&s);
    let rhs = r_point.add(a_point.scalar_mul(&k));
    lhs.eq_point(rhs)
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

    fn decode_hex32(s: &str) -> [u8; 32] {
        let v = decode_hex(s);
        assert_eq!(v.len(), 32);
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    #[test]
    fn ed25519_group_invariants() {
        // [L]B == Identity
        let b = ExtPoint::basepoint();
        assert!(b.double().eq_point(b.add(b)));
        let lb = b.scalar_mul(&L_LIMBS);
        assert!(lb.eq_point(ExtPoint::IDENTITY));
        // Decoding BY_LE reproduces basepoint
        let decoded = decode_point(&BY_LE).expect("basepoint decodes");
        assert!(decoded.eq_point(b));
    }

    #[test]
    fn rfc8032_section_7_1_test_vectors_and_rejections() {
        // Test 1 (empty message)
        let pk1 = decode_hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let sig1 = decode_hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert!(verify(&pk1, b"", &sig1));

        // Bit-flipped signature and message rejected
        let mut bad_sig1 = sig1.clone();
        bad_sig1[0] ^= 0x01;
        assert!(!verify(&pk1, b"", &bad_sig1));
        assert!(!verify(&pk1, b"x", &sig1));

        // Non-canonical S >= L rejected (add L to S)
        let mut malleable = sig1.clone();
        let mut s_arr = [0u8; 32];
        s_arr.copy_from_slice(&malleable[32..64]);
        let s_limbs = le_bytes_to_limbs4(&s_arr);
        let mut carry = 0u128;
        let mut s_plus_l = [0u64; 4];
        for i in 0..4 {
            let sum = u128::from(s_limbs[i]) + u128::from(L_LIMBS[i]) + carry;
            s_plus_l[i] = sum as u64;
            carry = sum >> 64;
        }
        for i in 0..4 {
            malleable[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&s_plus_l[i].to_le_bytes());
        }
        assert!(!verify(&pk1, b"", &malleable));

        // Test 2 (1-byte message 0x72)
        let pk2 = decode_hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let sig2 = decode_hex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        assert!(verify(&pk2, &[0x72], &sig2));

        // Test 3 (2-byte message 0xaf82)
        let pk3 = decode_hex32("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let sig3 = decode_hex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        );
        assert!(verify(&pk3, &[0xaf, 0x82], &sig3));

        // Reject non-canonical public key y >= p and negative zero (x == 0, sign == 1)
        assert!(decode_point(&P_LE).is_none());
        let mut neg_zero = [0u8; 32];
        neg_zero[0] = 1; // y = 1 => x = 0
        neg_zero[31] = 0x80; // sign = 1
        assert!(decode_point(&neg_zero).is_none());
    }
}
