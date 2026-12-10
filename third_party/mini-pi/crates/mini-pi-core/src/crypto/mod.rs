//! Pure-integer, constant-time, zero-dependency cryptographic primitives for TLS 1.3.
//!
//! Designed strictly for `#![no_std]` + `alloc` targets without floating-point, SIMD, or CRC32
//! instructions (`xmm=0 x87=0 crc32=0`).

pub mod chacha20;
pub mod ed25519;
pub mod p256;
pub mod rsa_pss;
pub mod sha256;
pub mod sha512;
pub mod x25519;
pub mod x509;

use core::ptr::write_volatile;
use core::sync::atomic::{Ordering, compiler_fence};

/// Wipe sensitive byte buffers using volatile writes and a compiler fence so the optimizer
/// cannot elide secret erasure.
#[inline(never)]
pub fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            write_volatile(b as *mut u8, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Wipe sensitive `u32` state arrays using volatile writes and a compiler fence.
#[inline(never)]
pub fn zeroize_u32(buf: &mut [u32]) {
    for w in buf.iter_mut() {
        unsafe {
            write_volatile(w as *mut u32, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Wipe sensitive `u64` state arrays using volatile writes and a compiler fence.
#[inline(never)]
pub fn zeroize_u64(buf: &mut [u64]) {
    for w in buf.iter_mut() {
        unsafe {
            write_volatile(w as *mut u64, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Parse a 64-character ASCII hexadecimal string (case-insensitive) into a 32-byte digest.
pub fn parse_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.trim().as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_rejects_invalid_hex_32() {
        let valid = "0123456789abcdefABCDEF00112233445566778899aabbccddeeff0011223344";
        let bytes = parse_hex_32(valid).expect("valid 64-hex");
        assert_eq!(bytes[0], 0x01);
        assert_eq!(bytes[7], 0xef);
        assert_eq!(bytes[8], 0xab);
        assert_eq!(bytes[31], 0x44);

        assert!(parse_hex_32("short").is_none());
        assert!(parse_hex_32("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_none());
    }
}
