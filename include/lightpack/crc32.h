#ifndef LIGHTPACK_CRC32_H
#define LIGHTPACK_CRC32_H

#include <lightc/types.h>
#include <lightpack/version.h>

/*
 * CRC-32, as gzip and zlib compute it.
 *
 * CRC-32 catches a corrupt or cut-short copy: it is gzip's check of what
 * it unpacks, and zip's and PNG's. It is no defence against bytes changed
 * on purpose.
 *
 * It takes input in pieces of any length, at any alignment, and gives the
 * CRC of all the pieces in order: a file read in buffers of any size gives
 * the CRC it would give whole. It reads the bytes it is given and none
 * before or after them, loads them a byte at a time into its words, so no
 * address needs an alignment on either arch, and keeps nothing between
 * calls but what the caller's crc holds.
 *
 * It makes no system call, does not allocate, keeps no state of its own
 * and cannot fail, so it returns a plain value, not lc_result. A signal
 * handler and the child of a raw clone may call it, and threads may call
 * it at once.
 *
 * It is portable C. The Armv8 CRC32 instructions are not used.
 */

/*
 * Add the length bytes at data to crc, a CRC-32 as gzip computes it, and
 * return the CRC-32 of the bytes added so far.
 *
 * It is the CRC of ISO 3309 and ITU-T V.42 that gzip, zip, PNG and zlib's
 * crc32() compute: the reflected polynomial 0xEDB88320, the register
 * started at 0xFFFFFFFF and the result inverted. Start with crc 0, the
 * CRC-32 of no bytes, and pass each result back with the next piece:
 * lpk_crc32_add(lpk_crc32_add(0, a, n), b, m) is the CRC-32 of the n bytes
 * at a followed by the m bytes at b, as zlib's crc32(crc, buf, len)
 * chains. The result is the value gzip's trailer holds, there least
 * significant byte first.
 *
 * It takes eight bytes at a time through eight read-only tables of 256
 * words, and the bytes left one at a time. With length 0 it reads nothing
 * and returns crc, and data may then be NULL.
 *
 *   uint32_t crc = lpk_crc32_add(0, "123456789", 9);    // 0xcbf43926
 */
[[nodiscard, gnu::pure]]
uint32_t lpk_crc32_add(uint32_t crc, const void *data, size_t length);

#endif /* LIGHTPACK_CRC32_H */
