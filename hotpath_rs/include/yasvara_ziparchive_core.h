// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

#ifndef YASVARA_ZIPARCHIVE_CORE_H_
#define YASVARA_ZIPARCHIVE_CORE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- NEON128 ZIP Entry Name UTF-8 / NUL Validator ---- */
bool yasvara_zip_is_valid_entry_name_neon(const uint8_t* entry_name, size_t length);

/* ---- ARMv8 HW CRC32C Entry Name Hash ---- */
uint32_t yasvara_zip_hash_name_crc32c(const uint8_t* data, size_t len);

/* ---- NEON128 Backward EOCD Signature Scanner ---- */
int32_t yasvara_zip_find_eocd_neon(const uint8_t* data, int32_t max_start, uint32_t eocd_sig);

#ifdef __cplusplus
}
#endif

#endif  // YASVARA_ZIPARCHIVE_CORE_H_
