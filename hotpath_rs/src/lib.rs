// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Pure `#![no_std]` Rust Edition 2024 AArch64 NEON128 + ARMv8 HW CRC32C hot-path
//! core for Android `libziparchive`.
//!
//! Covers `IsValidEntryName` (NEON128 16B ASCII fast-path + exact AOSP UTF-8 validator),
//! `CdEntryMapZip32::ComputeHash` (ARMv8 HW CRC32C), and `FindCentralDirectoryInfo`
//! backward EOCD signature scan (NEON128 16B reverse scanner). Zero SVE/SVE2, zero alloc.

#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(clippy::all)]

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
use core::arch::aarch64::{vceqq_u8, vdupq_n_u8, vld1q_u8, vmaxvq_u8, vminvq_u8};

#[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
use core::arch::aarch64::{__crc32cb, __crc32cd, __crc32ch, __crc32cw};

/// 16-byte AArch64 NEON128 accelerated `IsValidEntryName` matching `entry_name_utils-inl.h`.
///
/// Rejects `length > u16::MAX`, any NUL byte (`0x00`), or invalid UTF-8 sequences.
/// 99.9% of APK/JAR/APEX entry names are pure non-NUL ASCII and clear 16 bytes per iteration.
///
/// # Safety
/// When `length > 0`, `entry_name` must be readable for `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn yasvara_zip_is_valid_entry_name_neon(
    entry_name: *const u8,
    length: usize,
) -> bool {
    if length > u16::MAX as usize {
        return false;
    }
    if length == 0 {
        return true;
    }
    if entry_name.is_null() {
        return false;
    }

    let mut i = 0usize;

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: Baseline AArch64 NEON128 16-byte unaligned loads within `entry_name[..length]`.
        unsafe {
            while i + 16 <= length {
                let v = vld1q_u8(entry_name.add(i));
                if vminvq_u8(v) == 0 {
                    return false;
                }
                if vmaxvq_u8(v) >= 0x80 {
                    break;
                }
                i += 16;
            }
        }
    }

    while i < length {
        // SAFETY: `i < length`.
        let byte = unsafe { *entry_name.add(i) };
        if byte == 0 {
            return false;
        } else if (byte & 0x80) == 0 {
            i += 1;
            // Re-enter NEON fast path if enough bytes remain after a UTF-8 sequence.
            #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
            {
                // SAFETY: `i + 16 <= length` checked before each load.
                unsafe {
                    while i + 16 <= length {
                        let v = vld1q_u8(entry_name.add(i));
                        if vminvq_u8(v) == 0 {
                            return false;
                        }
                        if vmaxvq_u8(v) >= 0x80 {
                            break;
                        }
                        i += 16;
                    }
                }
            }
            continue;
        } else if (byte & 0xC0) == 0x80 || (byte & 0xFE) == 0xFE {
            return false;
        } else {
            let mut first = (byte & 0x7F) << 1;
            while (first & 0x80) != 0 {
                i += 1;
                if i == length {
                    return false;
                }
                // SAFETY: `i < length`.
                let cont = unsafe { *entry_name.add(i) };
                if (cont & 0xC0) != 0x80 {
                    return false;
                }
                first = (first & 0x7F) << 1;
            }
            i += 1;
        }
    }

    true
}

/// ARMv8 HW CRC32C hash for `CdEntryMapZip32` entry-name lookup.
/// Uses 8B/4B/2B/1B hardware instructions on AArch64 (`+crc`), with software CRC32C fallback.
///
/// # Safety
/// When `len > 0`, `data` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn yasvara_zip_hash_name_crc32c(data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let mut crc: u32 = !0u32;
    let mut i = 0usize;

    #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
    {
        // SAFETY: `+crc` target feature enabled; all reads strictly within `data[..len]`.
        unsafe {
            while i + 8 <= len {
                let q = core::ptr::read_unaligned(data.add(i) as *const u64);
                crc = __crc32cd(crc, q);
                i += 8;
            }
            if i + 4 <= len {
                let w = core::ptr::read_unaligned(data.add(i) as *const u32);
                crc = __crc32cw(crc, w);
                i += 4;
            }
            if i + 2 <= len {
                let h = core::ptr::read_unaligned(data.add(i) as *const u16);
                crc = __crc32ch(crc, h);
                i += 2;
            }
            if i < len {
                crc = __crc32cb(crc, *data.add(i));
            }
        }
    }

    #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
    {
        const POLY: u32 = 0x82F6_3B78;
        while i < len {
            // SAFETY: `i < len`.
            let b = unsafe { *data.add(i) };
            crc ^= b as u32;
            let mut bit = 0;
            while bit < 8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (POLY & mask);
                bit += 1;
            }
            i += 1;
        }
    }

    let h = !crc;
    // Extra avalanche mix so low bits have full entropy for power-of-2 modulo masking.
    h ^ (h >> 16)
}

/// Handwritten backward 16-byte AArch64 NEON128 EOCD signature scanner.
/// Searches `data[0..=max_start]` in reverse for little-endian `eocd_sig` (`0x06054b50`).
/// Returns the highest matching offset `>= 0`, or `-1` if not found.
///
/// # Safety
/// When `max_start >= 0`, `data` must be readable for at least `max_start as usize + 4` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn yasvara_zip_find_eocd_neon(
    data: *const u8,
    max_start: i32,
    eocd_sig: u32,
) -> i32 {
    if data.is_null() || max_start < 0 {
        return -1;
    }

    let sig0 = (eocd_sig & 0xFF) as u8;
    let mut i = max_start;

    // Fast check: in a normal APK/ZIP without trailing comment, EOCD is right at `max_start`.
    // SAFETY: Caller guarantees `data` is readable through `max_start + 3`.
    if unsafe { *data.add(i as usize) } == sig0 {
        // SAFETY: `i + 4 <= buffer_len`.
        let cand = unsafe { core::ptr::read_unaligned(data.add(i as usize) as *const u32) };
        if cand == eocd_sig {
            return i;
        }
    }
    i -= 1;

    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        // SAFETY: Baseline AArch64 NEON128 backward 16-byte chunk scan.
        unsafe {
            let v_sig0 = vdupq_n_u8(sig0);
            while i >= 15 {
                let base = (i - 15) as usize;
                let v = vld1q_u8(data.add(base));
                let eq = vceqq_u8(v, v_sig0);
                if vmaxvq_u8(eq) != 0 {
                    // Check matching lanes in strictly descending order.
                    let mut j = i;
                    let low = i - 15;
                    while j >= low {
                        if *data.add(j as usize) == sig0 {
                            let cand = core::ptr::read_unaligned(data.add(j as usize) as *const u32);
                            if cand == eocd_sig {
                                return j;
                            }
                        }
                        j -= 1;
                    }
                }
                i -= 16;
            }
        }
    }

    while i >= 0 {
        // SAFETY: `0 <= i <= max_start`.
        if unsafe { *data.add(i as usize) } == sig0 {
            // SAFETY: `i + 4 <= buffer_len`.
            let cand = unsafe { core::ptr::read_unaligned(data.add(i as usize) as *const u32) };
            if cand == eocd_sig {
                return i;
            }
        }
        i -= 1;
    }

    -1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_entry_name_neon() {
        let ascii = b"res/drawable-xxhdpi-v4/ic_launcher_foreground.png";
        let utf8_ok = "assets/日本語_file_é.json".as_bytes();
        let with_nul = b"classes\0.dex";
        let bad_utf8: &[u8] = b"bad/\xFF\xFEname.bin";
        let truncated_utf8: &[u8] = b"trunc/\xE2\x82";
        // SAFETY: Valid slices.
        unsafe {
            assert!(yasvara_zip_is_valid_entry_name_neon(ascii.as_ptr(), ascii.len()));
            assert!(yasvara_zip_is_valid_entry_name_neon(utf8_ok.as_ptr(), utf8_ok.len()));
            assert!(!yasvara_zip_is_valid_entry_name_neon(with_nul.as_ptr(), with_nul.len()));
            assert!(!yasvara_zip_is_valid_entry_name_neon(bad_utf8.as_ptr(), bad_utf8.len()));
            assert!(!yasvara_zip_is_valid_entry_name_neon(
                truncated_utf8.as_ptr(),
                truncated_utf8.len()
            ));
            assert!(!yasvara_zip_is_valid_entry_name_neon(ascii.as_ptr(), 70_000));
        }
    }

    #[test]
    fn test_hash_name_crc32c() {
        let a = b"classes.dex";
        let b = b"classes2.dex";
        // SAFETY: Valid slices.
        unsafe {
            let ha = yasvara_zip_hash_name_crc32c(a.as_ptr(), a.len());
            let hb = yasvara_zip_hash_name_crc32c(b.as_ptr(), b.len());
            assert_ne!(ha, 0);
            assert_ne!(ha, hb);
            assert_eq!(ha, yasvara_zip_hash_name_crc32c(a.as_ptr(), a.len()));
        }
    }

    #[test]
    fn test_find_eocd_neon() {
        const SIG: u32 = 0x0605_4b50;
        let mut buf = [0xAAu8; 96];
        // Put a false 0x50 byte near the end and two valid signatures; must return highest.
        buf[12..16].copy_from_slice(&SIG.to_le_bytes());
        buf[47..51].copy_from_slice(&SIG.to_le_bytes());
        buf[70] = 0x50;
        // SAFETY: `max_start = 74`, `74 + 4 <= 96`.
        unsafe {
            assert_eq!(yasvara_zip_find_eocd_neon(buf.as_ptr(), 74, SIG), 47);
            assert_eq!(yasvara_zip_find_eocd_neon(buf.as_ptr(), 46, SIG), 12);
            assert_eq!(yasvara_zip_find_eocd_neon(buf.as_ptr(), 11, SIG), -1);
        }
    }
}
