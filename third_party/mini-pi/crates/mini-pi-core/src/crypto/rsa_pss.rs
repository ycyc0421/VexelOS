//! Pure-integer RFC 8017 RSA-PSS-SHA256 (`rsa_pss_rsae_sha256`, `0x0804`) verification.
//!
//! Uses CIOS multi-limb (`Vec<u64>`) Montgomery modular exponentiation with zero floating-point
//! or SIMD instructions, strict modulus bounds (`2048..=4096` bits, odd `n`, odd `e >= 3`),
//! and RFC 8017 §9.1.2 `EMSA-PSS-VERIFY` with `MGF1-SHA256` and `sLen = 32`.

use crate::crypto::sha256::{SHA256_LEN, Sha256, ct_eq, sha256};
use alloc::vec;
use alloc::vec::Vec;

const MIN_MOD_BITS: usize = 2048;
const MAX_MOD_BITS: usize = 4096;
const SALT_LEN: usize = SHA256_LEN;

/// Compute `(-m0)^{-1} mod 2^64` for odd `m0` via 6 Newton-Raphson iterations.
fn neg_inv_mod_2_64(m0: u64) -> u64 {
    let mut x = 1u64;
    for _ in 0..6 {
        x = x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)));
    }
    x.wrapping_neg()
}

/// Convert big-endian unsigned bytes into `limbs` little-endian `u64` words.
fn be_bytes_to_limbs(bytes: &[u8], limbs: usize) -> Vec<u64> {
    let mut out = vec![0u64; limbs];
    for (idx, &b) in bytes.iter().rev().enumerate() {
        let limb_idx = idx / 8;
        let shift = (idx % 8) * 8;
        out[limb_idx] |= u64::from(b) << shift;
    }
    out
}

/// Convert little-endian `u64` limbs to exact `byte_len` big-endian bytes.
fn limbs_to_be_bytes(limbs: &[u64], byte_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; byte_len];
    for i in 0..byte_len {
        let limb_idx = i / 8;
        let shift = (i % 8) * 8;
        let byte = if limb_idx < limbs.len() {
            ((limbs[limb_idx] >> shift) & 0xff) as u8
        } else {
            0
        };
        out[byte_len - 1 - i] = byte;
    }
    out
}

/// Check `a >= b` on equal-length little-endian limb slices.
fn ge_limbs(a: &[u64], b: &[u64]) -> bool {
    for i in (0..a.len()).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// In-place `a -= b` (wrapping; caller guarantees `a >= b` or handles top carry).
fn sub_assign_limbs(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u128;
    for i in 0..b.len() {
        let av = u128::from(a[i]);
        let bv = u128::from(b[i]) + borrow;
        if av >= bv {
            a[i] = (av - bv) as u64;
            borrow = 0;
        } else {
            a[i] = ((1u128 << 64) + av - bv) as u64;
            borrow = 1;
        }
    }
}

/// In-place `a = (2 * a) mod m`, assuming `a < m`.
fn double_mod_assign(a: &mut [u64], m: &[u64]) {
    let mut carry = 0u64;
    for limb in a.iter_mut() {
        let next_carry = *limb >> 63;
        *limb = (*limb << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 || ge_limbs(a, m) {
        sub_assign_limbs(a, m);
    }
}

/// Compute `R^2 mod n` where `R = 2^(64 * n.len())` via modular doubling from `2^(mod_bits - 1) < n`.
fn compute_r2_mod_n(n: &[u64], mod_bits: usize) -> Vec<u64> {
    let l = n.len();
    let mut r = vec![0u64; l];
    let start_bit = mod_bits - 1;
    r[start_bit / 64] = 1u64 << (start_bit % 64);
    let doublings = 2 * 64 * l - start_bit;
    for _ in 0..doublings {
        double_mod_assign(&mut r, n);
    }
    r
}

/// CIOS Montgomery multiplication: `a * b * R^{-1} mod n` into `out` (`a, b < n`).
fn mont_mul(a: &[u64], b: &[u64], n: &[u64], n0_inv: u64, t: &mut [u64], out: &mut [u64]) {
    let l = n.len();
    for x in t.iter_mut() {
        *x = 0;
    }

    for &ai_u64 in a.iter().take(l) {
        let ai = u128::from(ai_u64);
        // Step 1: t += a[i] * b
        let mut carry = 0u128;
        for j in 0..l {
            let prod = ai * u128::from(b[j]) + u128::from(t[j]) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = u128::from(t[l]) + carry;
        t[l] = sum as u64;
        t[l + 1] = (sum >> 64) as u64;

        // Step 2: u = t[0] * n0_inv mod 2^64; t = (t + u * n) >> 64
        let u = u128::from(t[0].wrapping_mul(n0_inv));
        let prod0 = u * u128::from(n[0]) + u128::from(t[0]);
        let mut carry2 = prod0 >> 64;
        for j in 1..l {
            let prod = u * u128::from(n[j]) + u128::from(t[j]) + carry2;
            t[j - 1] = prod as u64;
            carry2 = prod >> 64;
        }
        let sum2 = u128::from(t[l]) + carry2;
        t[l - 1] = sum2 as u64;
        t[l] = t[l + 1] + (sum2 >> 64) as u64;
        t[l + 1] = 0;
    }

    out.copy_from_slice(&t[..l]);
    if t[l] != 0 || ge_limbs(out, n) {
        sub_assign_limbs(out, n);
    }
}

/// Compute `base^exp mod n` via Montgomery square-and-multiply.
fn mod_pow(base: &[u64], exp: u64, n: &[u64], mod_bits: usize) -> Vec<u64> {
    let l = n.len();
    let n0_inv = neg_inv_mod_2_64(n[0]);
    let r2 = compute_r2_mod_n(n, mod_bits);

    let mut scratch = vec![0u64; l + 2];
    let mut base_m = vec![0u64; l];
    mont_mul(base, &r2, n, n0_inv, &mut scratch, &mut base_m);

    let mut one = vec![0u64; l];
    one[0] = 1;
    let mut acc = vec![0u64; l];
    mont_mul(&one, &r2, n, n0_inv, &mut scratch, &mut acc);

    let mut tmp = vec![0u64; l];
    let top_bit = 63 - exp.leading_zeros();
    for bit in (0..=top_bit).rev() {
        mont_mul(&acc, &acc, n, n0_inv, &mut scratch, &mut tmp);
        acc.copy_from_slice(&tmp);
        if ((exp >> bit) & 1) != 0 {
            mont_mul(&acc, &base_m, n, n0_inv, &mut scratch, &mut tmp);
            acc.copy_from_slice(&tmp);
        }
    }

    // Convert out of Montgomery domain: acc * 1 * R^{-1} mod n
    mont_mul(&acc, &one, n, n0_inv, &mut scratch, &mut tmp);
    tmp
}

/// RFC 8017 Appendix B.2.1 `MGF1` using SHA-256.
fn mgf1_sha256(seed: &[u8], mask_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(mask_len + SHA256_LEN);
    let mut counter: u32 = 0;
    while out.len() < mask_len {
        let mut h = Sha256::new();
        h.update(seed);
        h.update(&counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter = counter.wrapping_add(1);
    }
    out.truncate(mask_len);
    out
}

/// Verify an RFC 8017 RSA-PSS-SHA256 (`sLen = 32`) signature.
///
/// `n_be` and `e_be` must be big-endian unsigned integers with no leading `0x00` bytes.
pub fn verify_sha256(n_be: &[u8], e_be: &[u8], message: &[u8], signature: &[u8]) -> bool {
    // Strip any accidental leading zeros safely? No: caller supplies canonical unsigned magnitude;
    // reject empty or leading-zero inputs to enforce strict DER hygiene.
    if n_be.is_empty() || n_be[0] == 0 || e_be.is_empty() || e_be[0] == 0 {
        return false;
    }

    // Enforce safe modulus bit bounds: 2048..=4096 bits and odd modulus
    let mod_bits = (n_be.len() - 1) * 8 + (8 - n_be[0].leading_zeros() as usize);
    if !(MIN_MOD_BITS..=MAX_MOD_BITS).contains(&mod_bits) {
        return false;
    }
    if (n_be[n_be.len() - 1] & 1) == 0 {
        return false;
    }

    // Enforce safe public exponent: odd 3 <= e <= u64::MAX
    if e_be.len() > 8 {
        return false;
    }
    let mut e_val: u64 = 0;
    for &b in e_be {
        e_val = (e_val << 8) | u64::from(b);
    }
    if e_val < 3 || (e_val & 1) == 0 {
        return false;
    }

    // Signature must be exact k = ceil(mod_bits / 8) bytes and strictly < n
    let k = n_be.len();
    if signature.len() != k {
        return false;
    }
    if signature >= n_be {
        return false;
    }

    // RSA verification primitive: m = s^e mod n
    let num_limbs = k.div_ceil(8);
    let n_limbs = be_bytes_to_limbs(n_be, num_limbs);
    let sig_limbs = be_bytes_to_limbs(signature, num_limbs);
    let em_limbs = mod_pow(&sig_limbs, e_val, &n_limbs, mod_bits);
    let full_em = limbs_to_be_bytes(&em_limbs, k);

    // RFC 8017 §8.1.2 & §9.1.2: emBits = modBits - 1, emLen = ceil(emBits / 8)
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let em = if em_len < k {
        // When mod_bits % 8 == 1, top byte must be 0 so m < 2^emBits
        if full_em[0] != 0 {
            return false;
        }
        &full_em[k - em_len..]
    } else {
        &full_em[..]
    };

    emsa_pss_verify_sha256(message, em, em_bits)
}

/// RFC 8017 §9.1.2 `EMSA-PSS-VERIFY(M, EM, emBits)` with `Hash = SHA-256`, `sLen = 32`.
fn emsa_pss_verify_sha256(message: &[u8], em: &[u8], em_bits: usize) -> bool {
    let em_len = em.len();
    if em_len < SHA256_LEN + SALT_LEN + 2 {
        return false;
    }
    if em[em_len - 1] != 0xbc {
        return false;
    }

    let db_len = em_len - SHA256_LEN - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..em_len - 1];

    let unused_bits = 8 * em_len - em_bits;
    let top_mask = if unused_bits == 0 {
        0u8
    } else {
        0xffu8 << (8 - unused_bits)
    };
    if (masked_db[0] & top_mask) != 0 {
        return false;
    }

    let db_mask = mgf1_sha256(h, db_len);
    let mut db = vec![0u8; db_len];
    for i in 0..db_len {
        db[i] = masked_db[i] ^ db_mask[i];
    }
    db[0] &= !top_mask;

    // Leading zero padding followed by 0x01 immediately before the 32-byte salt
    let sep_idx = em_len - SHA256_LEN - SALT_LEN - 2;
    for &b in &db[..sep_idx] {
        if b != 0x00 {
            return false;
        }
    }
    if db[sep_idx] != 0x01 {
        return false;
    }

    let salt = &db[sep_idx + 1..];
    debug_assert_eq!(salt.len(), SALT_LEN);

    let m_hash = sha256(message);
    let mut m_prime = [0u8; 8 + SHA256_LEN + SALT_LEN];
    m_prime[8..8 + SHA256_LEN].copy_from_slice(&m_hash);
    m_prime[8 + SHA256_LEN..].copy_from_slice(salt);
    let h_prime = sha256(&m_prime);

    ct_eq(h, &h_prime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn montgomery_mod_pow_matches_small_reference() {
        // Verify CIOS Montgomery mod_pow on a 256-bit odd modulus against known values
        let n = [0xf3b9_cac2_fc63_2551, 0xbce6_faad_a717_9e84, 0xffff_ffff_ffff_ffff, 0xffff_ffff_0000_0000];
        let base = [3u64, 0, 0, 0];
        // 3^3 mod n = 27
        assert_eq!(mod_pow(&base, 3, &n, 256), vec![27, 0, 0, 0]);
        // 2^65537 mod n check: (2^65537) == (2^65536 * 2) mod n
        let two = [2u64, 0, 0, 0];
        let p1 = mod_pow(&two, 65537, &n, 256);
        let p0 = mod_pow(&two, 65536, &n, 256);
        let mut p0_x2 = p0;
        double_mod_assign(&mut p0_x2, &n);
        assert_eq!(p1, p0_x2);
    }

    #[test]
    fn emsa_pss_verify_rejects_bad_trailer_salt_and_padding() {
        // Construct a synthetic valid EMSA-PSS-SHA256 encoded message (256 bytes, 2047 bits)
        let msg = b"TLS 1.3 RSA-PSS-SHA256 test payload";
        let m_hash = sha256(msg);
        let salt = [0x5au8; SALT_LEN];
        let mut m_prime = [0u8; 8 + SHA256_LEN + SALT_LEN];
        m_prime[8..40].copy_from_slice(&m_hash);
        m_prime[40..72].copy_from_slice(&salt);
        let h = sha256(&m_prime);

        let em_len = 256usize;
        let em_bits = 2047usize;
        let db_len = em_len - SHA256_LEN - 1;
        let mut db = vec![0u8; db_len];
        let sep_idx = em_len - SHA256_LEN - SALT_LEN - 2;
        db[sep_idx] = 0x01;
        db[sep_idx + 1..].copy_from_slice(&salt);

        let mask = mgf1_sha256(&h, db_len);
        let mut em = Vec::with_capacity(em_len);
        for i in 0..db_len {
            em.push(db[i] ^ mask[i]);
        }
        em[0] &= 0x7f; // clear top 1 unused bit
        em.extend_from_slice(&h);
        em.push(0xbc);

        assert!(emsa_pss_verify_sha256(msg, &em, em_bits));
        assert!(!emsa_pss_verify_sha256(b"wrong message", &em, em_bits));

        // Bad trailer byte
        let mut bad_trailer = em.clone();
        bad_trailer[em_len - 1] = 0xbd;
        assert!(!emsa_pss_verify_sha256(msg, &bad_trailer, em_bits));

        // Non-zero top unused bit
        let mut bad_top = em.clone();
        bad_top[0] |= 0x80;
        assert!(!emsa_pss_verify_sha256(msg, &bad_top, em_bits));

        // Corrupted salt / DB bit
        let mut bad_db = em.clone();
        bad_db[db_len - 1] ^= 0x01;
        assert!(!emsa_pss_verify_sha256(msg, &bad_db, em_bits));
    }

    #[test]
    fn verify_rejects_short_modulus_even_modulus_and_bad_exponent() {
        let short_n = vec![0xffu8; 128]; // 1024-bit (< 2048)
        let e = [0x01, 0x00, 0x01];
        let sig = vec![0x01u8; 128];
        assert!(!verify_sha256(&short_n, &e, b"msg", &sig));

        let mut even_n = vec![0xffu8; 256];
        even_n[255] = 0xfe;
        let sig256 = vec![0x01u8; 256];
        assert!(!verify_sha256(&even_n, &e, b"msg", &sig256));

        let odd_n = vec![0xffu8; 256];
        assert!(!verify_sha256(&odd_n, &[0x02], b"msg", &sig256)); // even exponent
        assert!(!verify_sha256(&odd_n, &[0x01], b"msg", &sig256)); // e < 3
        assert!(!verify_sha256(&odd_n, &e, b"msg", &odd_n)); // sig >= n
    }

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
    fn verifies_real_openssl_rsa2048_pss_sha256_signature() {
        let n = decode_hex(
            "CA527289CE7F11A4D531F45373E31EA6FCFE9410BC25332ABAF313ADBCD67B14\
             A9E16FF7476EE66FE8A0285D8E2EF162DE82FE1A6BC107CD92C3E7CCBD2AB5B8\
             0DC05BDA716E56C320F015ED547AAA516E2453F1F612EDCD3B916BDFDF01620E\
             76D5785F7994B8D14F16355ECE337979DC2F22E35018E115BC29CC4F08A61EC1\
             E919992A81133CE20E142F2454A97B2037962CDF297657160FB67AB1039A0CA4\
             90EB9AAD2E5A3446BEE44ACEC4D2EEBD3F9A8E1A7C95438242D00E1DB1C42952\
             325E2EB403D9A7CB558658A17AF872652772F3002CC311DC3AE18292244139D1\
             963C17AB0014B37A6FC4699C8F2B2325595C2E08EA1366EDB80669F58E6E73E7",
        );
        let e = [0x01, 0x00, 0x01];
        let sig = decode_hex(
            "ad46a5a63daa94e152872eb953453c75566b240f629404a7a26d256b21139cb5\
             c286d66fba50fd1b3ec6bde1a6e320a5853847b91a24993f8252b6c807eb6670\
             5182881cdd45eacc73ef795c793e939c7330c7eaf74adbbc35f81de4b90072b1\
             37b3e11ca35529e78d7342d0769a01397038eec94a064a13f6b29744a2c0bb9c\
             040da868718f2a677eaf4b612dba49b62aab59a08e37e46ab6c85484c0770c0e\
             306872b0e07715e4cac84477aec24c2922bdf944edf7bf7e3e0a1462a4578806\
             ea765bf226fb0551060ea22ee77772db0e07dc27e99068e75a503f1d6fed1507\
             90a4b5d16df6819e7a878e822f3598a7cbb0c4e894ff86186e274686f4fefba7",
        );
        let msg = b"mini-pi RFC 8017 RSA-PSS-SHA256 2048-bit vector";
        assert!(verify_sha256(&n, &e, msg, &sig));

        // Bit-flipped signature and wrong message rejected
        let mut bad_sig = sig.clone();
        bad_sig[128] ^= 0x01;
        assert!(!verify_sha256(&n, &e, msg, &bad_sig));
        assert!(!verify_sha256(&n, &e, b"tampered", &sig));
    }
}
