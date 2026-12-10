//! Pure-integer ECDSA P-256 (`secp256r1` / `prime256v1`) SHA-256 signature verification.
//!
//! Uses 4x64-bit Montgomery arithmetic for both prime field `GF(p)` and scalar field `GF(n)`,
//! Jacobian projective point arithmetic (`a = -3`), strict SEC1 uncompressed public-key on-curve
//! validation, and strict canonical ASN.1 DER `Ecdsa-Sig-Value` decoding.

use crate::crypto::sha256::sha256;

/// Prime field modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (4x64-bit LE limbs).
const P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
/// `-p[0]^{-1} mod 2^64`.
const P0_INV: u64 = 0x0000_0000_0000_0001;
/// `R mod p` (`2^256 mod p`).
const P_R: [u64; 4] = [
    0x0000_0000_0000_0001,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_fffe,
];
/// `R^2 mod p` (`2^512 mod p`).
const P_R2: [u64; 4] = [
    0x0000_0000_0000_0003,
    0xffff_fffb_ffff_ffff,
    0xffff_ffff_ffff_fffe,
    0x0000_0004_ffff_fffd,
];
/// `p - 2` for Fermat inversion in `GF(p)`.
const P_M2: [u64; 4] = [
    0xffff_ffff_ffff_fffd,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

/// Curve order `n` (4x64-bit LE limbs).
const N: [u64; 4] = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
/// `-n[0]^{-1} mod 2^64`.
const N0_INV: u64 = 0xccd1_c8aa_ee00_bc4f;
/// `R mod n` (`2^256 mod n`).
const N_R: [u64; 4] = [
    0x0c46_353d_039c_daaf,
    0x4319_0552_58e8_617b,
    0x0000_0000_0000_0000,
    0x0000_0000_ffff_ffff,
];
/// `R^2 mod n` (`2^512 mod n`).
const N_R2: [u64; 4] = [
    0x8324_4c95_be79_eea2,
    0x4699_799c_49bd_6fa6,
    0x2845_b239_2b6b_ec59,
    0x66e1_2d94_f3d9_5620,
];
/// `n - 2` for Fermat inversion in `GF(n)`.
const N_M2: [u64; 4] = [
    0xf3b9_cac2_fc63_254f,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// Curve parameter `b` (`y^2 = x^3 - 3x + b mod p`).
const B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// Generator `G` affine coordinates.
const GX: [u64; 4] = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];
const GY: [u64; 4] = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

const ZERO: [u64; 4] = [0, 0, 0, 0];

#[inline]
fn is_zero(a: &[u64; 4]) -> bool {
    (a[0] | a[1] | a[2] | a[3]) == 0
}

#[inline]
fn ge_u256(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[inline]
fn add_u256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    (out, carry as u64)
}

#[inline]
fn sub_u256(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], u64) {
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
    (out, borrow as u64)
}

#[inline]
fn add_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (sum, carry) = add_u256(a, b);
    if carry != 0 || ge_u256(&sum, m) {
        sub_u256(&sum, m).0
    } else {
        sum
    }
}

#[inline]
fn sub_mod(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4]) -> [u64; 4] {
    let (diff, borrow) = sub_u256(a, b);
    if borrow != 0 {
        add_u256(&diff, m).0
    } else {
        diff
    }
}

/// Schoolbook 256x256 -> 512-bit multiplication.
#[inline]
fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        let ai = u128::from(a[i]);
        for j in 0..4 {
            let prod = ai * u128::from(b[j]) + u128::from(t[i + j]) + carry;
            t[i + j] = prod as u64;
            carry = prod >> 64;
        }
        t[i + 4] = carry as u64;
    }
    t
}

/// Montgomery reduction: compute `T * 2^{-256} mod m` for `T < m * 2^256`.
#[inline]
fn mont_reduce(wide: [u64; 8], m: &[u64; 4], m0_inv: u64) -> [u64; 4] {
    let mut t = [
        wide[0], wide[1], wide[2], wide[3], wide[4], wide[5], wide[6], wide[7], 0u64,
    ];
    for i in 0..4 {
        let u = t[i].wrapping_mul(m0_inv);
        let mut carry = 0u128;
        let u128_u = u128::from(u);
        for j in 0..4 {
            let prod = u128_u * u128::from(m[j]) + u128::from(t[i + j]) + carry;
            t[i + j] = prod as u64;
            carry = prod >> 64;
        }
        let mut k = i + 4;
        while carry != 0 {
            let sum = u128::from(t[k]) + carry;
            t[k] = sum as u64;
            carry = sum >> 64;
            k += 1;
        }
    }
    let res = [t[4], t[5], t[6], t[7]];
    if t[8] != 0 || ge_u256(&res, m) {
        sub_u256(&res, m).0
    } else {
        res
    }
}

#[inline]
fn mont_mul(a: &[u64; 4], b: &[u64; 4], m: &[u64; 4], m0_inv: u64) -> [u64; 4] {
    mont_reduce(mul_wide(a, b), m, m0_inv)
}

fn mont_pow(base_m: [u64; 4], exp: &[u64; 4], m: &[u64; 4], m0_inv: u64, one_m: [u64; 4]) -> [u64; 4] {
    let mut acc = one_m;
    for limb_idx in (0..4).rev() {
        let limb = exp[limb_idx];
        for bit in (0..64).rev() {
            acc = mont_mul(&acc, &acc, m, m0_inv);
            if ((limb >> bit) & 1) != 0 {
                acc = mont_mul(&acc, &base_m, m, m0_inv);
            }
        }
    }
    acc
}

/// Element of `GF(p)` stored in Montgomery representation (`x * R mod p`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp([u64; 4]);

impl Fp {
    const ZERO: Self = Self(ZERO);
    const ONE: Self = Self(P_R);

    #[inline]
    fn from_u256(x: [u64; 4]) -> Self {
        Self(mont_mul(&x, &P_R2, &P, P0_INV))
    }

    #[inline]
    fn to_u256(self) -> [u64; 4] {
        mont_reduce([self.0[0], self.0[1], self.0[2], self.0[3], 0, 0, 0, 0], &P, P0_INV)
    }

    #[inline]
    fn is_zero(self) -> bool {
        is_zero(&self.0)
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(add_mod(&self.0, &rhs.0, &P))
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self(sub_mod(&self.0, &rhs.0, &P))
    }

    #[inline]
    fn double(self) -> Self {
        self.add(self)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(&self.0, &rhs.0, &P, P0_INV))
    }

    #[inline]
    fn square(self) -> Self {
        self.mul(self)
    }

    fn invert(self) -> Self {
        Self(mont_pow(self.0, &P_M2, &P, P0_INV, P_R))
    }
}

/// Element of scalar field `GF(n)` stored in Montgomery representation (`x * R mod n`).
#[derive(Clone, Copy, PartialEq, Eq)]
struct Fn([u64; 4]);

impl Fn {
    #[inline]
    fn from_u256(x: [u64; 4]) -> Self {
        let reduced = if ge_u256(&x, &N) {
            sub_u256(&x, &N).0
        } else {
            x
        };
        Self(mont_mul(&reduced, &N_R2, &N, N0_INV))
    }

    #[inline]
    fn to_u256(self) -> [u64; 4] {
        mont_reduce([self.0[0], self.0[1], self.0[2], self.0[3], 0, 0, 0, 0], &N, N0_INV)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self(mont_mul(&self.0, &rhs.0, &N, N0_INV))
    }

    fn invert(self) -> Self {
        Self(mont_pow(self.0, &N_M2, &N, N0_INV, N_R))
    }
}

/// Jacobian projective point `(X : Y : Z)` representing affine `(X / Z^2, Y / Z^3)`.
#[derive(Clone, Copy)]
struct JacPoint {
    x: Fp,
    y: Fp,
    z: Fp,
    inf: bool,
}

impl JacPoint {
    const INFINITY: Self = Self {
        x: Fp::ZERO,
        y: Fp::ONE,
        z: Fp::ZERO,
        inf: true,
    };

    fn from_affine(x: Fp, y: Fp) -> Self {
        Self {
            x,
            y,
            z: Fp::ONE,
            inf: false,
        }
    }

    fn generator() -> Self {
        Self::from_affine(Fp::from_u256(GX), Fp::from_u256(GY))
    }

    /// Jacobian doubling for P-256 (`a = -3`, EFD `dbl-2001-b`).
    fn double(self) -> Self {
        if self.inf || self.y.is_zero() {
            return Self::INFINITY;
        }
        let delta = self.z.square();
        let gamma = self.y.square();
        let beta = self.x.mul(gamma);
        let t = self.x.sub(delta).mul(self.x.add(delta));
        let alpha = t.double().add(t); // 3 * (X - Z^2) * (X + Z^2)

        let beta2 = beta.double();
        let beta4 = beta2.double();
        let beta8 = beta4.double();

        let x3 = alpha.square().sub(beta8);
        let z3 = self.y.add(self.z).square().sub(gamma).sub(delta);
        let gamma2 = gamma.square();
        let gamma2_8 = gamma2.double().double().double();
        let y3 = alpha.mul(beta4.sub(x3)).sub(gamma2_8);

        Self {
            x: x3,
            y: y3,
            z: z3,
            inf: false,
        }
    }

    /// Complete Jacobian point addition handling infinity, `P == Q`, and `P == -Q`.
    fn add(self, rhs: Self) -> Self {
        if self.inf {
            return rhs;
        }
        if rhs.inf {
            return self;
        }

        let z1z1 = self.z.square();
        let z2z2 = rhs.z.square();
        let u1 = self.x.mul(z2z2);
        let u2 = rhs.x.mul(z1z1);
        let s1 = self.y.mul(rhs.z).mul(z2z2);
        let s2 = rhs.y.mul(self.z).mul(z1z1);

        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            } else {
                return Self::INFINITY;
            }
        }

        let h = u2.sub(u1);
        let i = h.double().square();
        let j = h.mul(i);
        let r = s2.sub(s1).double();
        let v = u1.mul(i);

        let x3 = r.square().sub(j).sub(v.double());
        let y3 = r.mul(v.sub(x3)).sub(s1.mul(j).double());
        let z3 = self.z.add(rhs.z).square().sub(z1z1).sub(z2z2).mul(h);

        Self {
            x: x3,
            y: y3,
            z: z3,
            inf: false,
        }
    }

    /// Joint double-and-add (Shamir's trick) computing `u1 * G + u2 * Q`.
    fn shamir_mul(u1: &[u64; 4], g: Self, u2: &[u64; 4], q: Self) -> Self {
        let g_plus_q = g.add(q);
        let mut acc = Self::INFINITY;
        for limb_idx in (0..4).rev() {
            let l1 = u1[limb_idx];
            let l2 = u2[limb_idx];
            for bit in (0..64).rev() {
                acc = acc.double();
                let b1 = ((l1 >> bit) & 1) != 0;
                let b2 = ((l2 >> bit) & 1) != 0;
                match (b1, b2) {
                    (false, false) => {}
                    (true, false) => acc = acc.add(g),
                    (false, true) => acc = acc.add(q),
                    (true, true) => acc = acc.add(g_plus_q),
                }
            }
        }
        acc
    }

    /// Recover affine `x = X / Z^2 mod p`, returning `None` for point at infinity.
    fn affine_x(self) -> Option<[u64; 4]> {
        if self.inf || self.z.is_zero() {
            return None;
        }
        let z_inv = self.z.invert();
        let z_inv2 = z_inv.square();
        Some(self.x.mul(z_inv2).to_u256())
    }
}

fn be_bytes32_to_u256(bytes: &[u8]) -> [u64; 4] {
    let mut padded = [0u8; 32];
    let offset = 32 - bytes.len();
    padded[offset..].copy_from_slice(bytes);
    [
        u64::from_be_bytes([
            padded[24], padded[25], padded[26], padded[27], padded[28], padded[29], padded[30],
            padded[31],
        ]),
        u64::from_be_bytes([
            padded[16], padded[17], padded[18], padded[19], padded[20], padded[21], padded[22],
            padded[23],
        ]),
        u64::from_be_bytes([
            padded[8], padded[9], padded[10], padded[11], padded[12], padded[13], padded[14],
            padded[15],
        ]),
        u64::from_be_bytes([
            padded[0], padded[1], padded[2], padded[3], padded[4], padded[5], padded[6], padded[7],
        ]),
    ]
}

/// Strictly decode an ASN.1 DER TLV header (`expected_tag`, minimal definite length).
fn read_der_tlv<'a>(input: &'a [u8], expected_tag: u8) -> Option<(&'a [u8], &'a [u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return None;
    }
    let len_byte = input[1];
    let (val_len, header_len) = if len_byte < 0x80 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 2 || input.len() < 2 + num_octets {
            return None;
        }
        if input[2] == 0x00 {
            return None; // non-minimal length
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | usize::from(b);
        }
        if len < 0x80 {
            return None; // non-minimal long form
        }
        (len, 2 + num_octets)
    };
    let end = header_len.checked_add(val_len)?;
    if end > input.len() {
        return None;
    }
    Some((&input[header_len..end], &input[end..]))
}

/// Parse a strict canonical positive DER `INTEGER` into a scalar in `1..n`.
fn parse_der_positive_scalar<'a>(input: &'a [u8]) -> Option<([u64; 4], &'a [u8])> {
    let (val, rest) = read_der_tlv(input, 0x02)?;
    if val.is_empty() {
        return None;
    }
    // Reject negative integers (MSB set)
    if (val[0] & 0x80) != 0 {
        return None;
    }
    // Enforce minimal leading zero: 0x00 is ONLY permitted if next byte has MSB set
    let mag = if val[0] == 0x00 {
        if val.len() == 1 || (val[1] & 0x80) == 0 {
            return None;
        }
        &val[1..]
    } else {
        val
    };
    if mag.is_empty() || mag.len() > 32 {
        return None;
    }
    let scalar = be_bytes32_to_u256(mag);
    if is_zero(&scalar) || ge_u256(&scalar, &N) {
        return None;
    }
    Some((scalar, rest))
}

/// Strictly decode `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }`.
fn parse_der_signature(der: &[u8]) -> Option<([u64; 4], [u64; 4])> {
    let (seq_body, trailing) = read_der_tlv(der, 0x30)?;
    if !trailing.is_empty() {
        return None;
    }
    let (r, rest) = parse_der_positive_scalar(seq_body)?;
    let (s, rest2) = parse_der_positive_scalar(rest)?;
    if !rest2.is_empty() {
        return None;
    }
    Some((r, s))
}

/// Validate and decode a 65-byte SEC1 uncompressed P-256 public key (`0x04 || X || Y`).
fn decode_public_key(public_key: &[u8; 65]) -> Option<JacPoint> {
    if public_key[0] != 0x04 {
        return None;
    }
    let x_raw = be_bytes32_to_u256(&public_key[1..33]);
    let y_raw = be_bytes32_to_u256(&public_key[33..65]);
    if ge_u256(&x_raw, &P) || ge_u256(&y_raw, &P) {
        return None;
    }

    let x = Fp::from_u256(x_raw);
    let y = Fp::from_u256(y_raw);
    let b = Fp::from_u256(B);

    // On-curve check: y^2 == x^3 - 3*x + b (mod p)
    let lhs = y.square();
    let x3 = x.square().mul(x);
    let three_x = x.double().add(x);
    let rhs = x3.sub(three_x).add(b);
    if lhs != rhs {
        return None;
    }

    Some(JacPoint::from_affine(x, y))
}

/// Verify an ECDSA P-256 (`ecdsa_secp256r1_sha256`) ASN.1 DER signature over `message`.
pub fn verify(public_key: &[u8; 65], message: &[u8], der_signature: &[u8]) -> bool {
    let Some(q) = decode_public_key(public_key) else {
        return false;
    };
    let Some((r_raw, s_raw)) = parse_der_signature(der_signature) else {
        return false;
    };

    let digest = sha256(message);
    let e_raw = be_bytes32_to_u256(&digest);

    let e = Fn::from_u256(e_raw);
    let r = Fn::from_u256(r_raw);
    let s = Fn::from_u256(s_raw);

    let w = s.invert();
    let u1 = e.mul(w).to_u256();
    let u2 = r.mul(w).to_u256();

    let point = JacPoint::shamir_mul(&u1, JacPoint::generator(), &u2, q);
    let Some(mut rx) = point.affine_x() else {
        return false;
    };
    if ge_u256(&rx, &N) {
        rx = sub_u256(&rx, &N).0;
    }
    rx == r_raw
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

    fn encode_der_int(val: &[u8]) -> Vec<u8> {
        let mut s = val;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        let mut out = Vec::new();
        out.push(0x02);
        if (s[0] & 0x80) != 0 {
            out.push((s.len() + 1) as u8);
            out.push(0x00);
        } else {
            out.push(s.len() as u8);
        }
        out.extend_from_slice(s);
        out
    }

    fn encode_der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut body = encode_der_int(r);
        body.extend_from_slice(&encode_der_int(s));
        let mut seq = Vec::new();
        seq.push(0x30);
        seq.push(body.len() as u8);
        seq.extend_from_slice(&body);
        seq
    }

    #[test]
    fn p256_field_and_group_invariants() {
        // Generator G is on curve and n * G == infinity
        let g = JacPoint::generator();
        assert!(g.double().affine_x() == g.add(g).affine_x());
        let ng = JacPoint::shamir_mul(&N, g, &ZERO, JacPoint::INFINITY);
        assert!(ng.inf);

        // (G + (-G)) == infinity
        let neg_gy = Fp::ZERO.sub(Fp::from_u256(GY));
        let neg_g = JacPoint::from_affine(Fp::from_u256(GX), neg_gy);
        assert!(g.add(neg_g).inf);

        // Montgomery roundtrip & inversion
        let x = Fp::from_u256(GX);
        assert_eq!(x.to_u256(), GX);
        assert_eq!(x.mul(x.invert()).to_u256(), [1, 0, 0, 0]);
        let r = Fn::from_u256([0x1234_5678, 0x9abc_def0, 0x1111_2222, 0x3333_4444]);
        assert_eq!(r.mul(r.invert()).to_u256(), [1, 0, 0, 0]);
    }

    #[test]
    fn rfc6979_p256_sha256_vector_and_malformed_rejections() {
        // RFC 6979 Appendix A.2.5 (ECDSA, 256 Bits, P-256, SHA-256, msg = "sample")
        let pub_bytes = decode_hex(
            "04\
             60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
             7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        );
        let mut pk = [0u8; 65];
        pk.copy_from_slice(&pub_bytes);

        let r_bytes = decode_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716");
        let s_bytes = decode_hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
        let der_sig = encode_der_sig(&r_bytes, &s_bytes);

        assert!(verify(&pk, b"sample", &der_sig));

        // Message bit flip rejected
        assert!(!verify(&pk, b"samplf", &der_sig));

        // Signature r and s bit flips rejected
        let mut bad_r = r_bytes.clone();
        bad_r[0] ^= 0x01;
        assert!(!verify(&pk, b"sample", &encode_der_sig(&bad_r, &s_bytes)));

        let mut bad_s = s_bytes.clone();
        bad_s[31] ^= 0x01;
        assert!(!verify(&pk, b"sample", &encode_der_sig(&r_bytes, &bad_s)));

        // r = 0 and s = n rejected
        assert!(!verify(&pk, b"sample", &encode_der_sig(&[0x00], &s_bytes)));
        let n_be = decode_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        assert!(!verify(&pk, b"sample", &encode_der_sig(&r_bytes, &n_be)));

        // Off-curve public key rejected
        let mut off_curve = pk;
        off_curve[64] ^= 0x01;
        assert!(!verify(&off_curve, b"sample", &der_sig));

        // Trailing bytes in DER rejected
        let mut trailing = der_sig.clone();
        trailing.push(0x00);
        assert!(!verify(&pk, b"sample", &trailing));

        // Non-minimal leading zero in DER INTEGER rejected (e.g. 0x00 before 0x01)
        let non_minimal = [0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
        assert!(!verify(&pk, b"sample", &non_minimal));

        // Negative DER INTEGER (MSB=1 without 0x00 prefix) rejected
        let negative_r = [0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
        assert!(!verify(&pk, b"sample", &negative_r));
    }
}
