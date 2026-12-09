/*
 * test_crc32.c: CRC-32 of <lightpack/crc32.h>.
 *
 * CRC-32 is checked against its check value, 0xcbf43926 for "123456789",
 * and against a CRC computed here one bit at a time: every entry of the
 * eight tables, by each byte value at each of the eight places of a word,
 * then lengths from 0 to 200 at every offset and in pieces.
 *
 * Guard pages that no byte may be read from lie right before and right
 * after the bytes of the reads, so a read past them dies of SIGSEGV.
 *
 * ci/crc32-check.sh checks it against gzip on lengths from 0 to 130 bytes
 * and four around 1 MiB.
 */

#include "test.h"
#include <lightpack/crc32.h>

/* --- Bytes --- */

/* The pattern of tools/crc32-check.c's -p: the bytes of splitmix64's
 * numbers from a state of 0, least significant first. */
static void pattern_fill(uint8_t *buf, size_t size) {
    uint64_t state = 0;
    for (size_t i = 0; i < size; i += 8) {
        uint64_t z = (state += 0x9e3779b97f4a7c15u);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
        z ^= z >> 31;
        for (size_t j = 0; j < 8 && i + j < size; j++)
            buf[i + j] = (uint8_t)(z >> (8 * j));
    }
}

/*
 * Three pages: the middle one readable and writable, the ones around it
 * not, so a read or write past either end of the middle page faults.
 * Returns the middle page, and its size in *page; NULL if mmap failed.
 */
static uint8_t *guarded_page(size_t *page) {
    size_t size = lc_runtime_page_size();
    uint8_t *area = lc_kernel_map_memory(NULL, 3 * size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) return NULL;
    if (lc_kernel_protect_memory(area + size, size, PROT_READ | PROT_WRITE) != 0) return NULL;
    *page = size;
    return area + size;
}

/* --- CRC-32 --- */

/* The longest length tested at every offset and in pieces, in bytes. */
#define SPAN 200

/* The CRC-32 of the length bytes at data after crc, one bit at a time, as
 * ISO 3309 defines it. */
static uint32_t crc32_by_bits(uint32_t crc, const uint8_t *data, size_t length) {
    uint32_t c = ~crc;
    for (size_t i = 0; i < length; i++) {
        c ^= data[i];
        for (int bit = 0; bit < 8; bit++)
            c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1)));
    }
    return ~c;
}

/* The check value of the CRC catalogues, and the CRCs that zlib's crc32()
 * and gzip give. */
static void test_crc32_check_value(void) {
    TEST_ASSERT_EQ(lpk_crc32_add(0, "123456789", 9), (uint32_t)0xcbf43926);
    TEST_ASSERT_EQ(lpk_crc32_add(0, "abc", 3), (uint32_t)0x352441c2);
    TEST_ASSERT_EQ(lpk_crc32_add(0, "a", 1), (uint32_t)0xe8b7be43);
    TEST_ASSERT_EQ(lpk_crc32_add(0, "", 0), (uint32_t)0);
    TEST_ASSERT_EQ(lpk_crc32_add(0, NULL, 0), (uint32_t)0);
    TEST_ASSERT_EQ(lpk_crc32_add(0xcbf43926, NULL, 0), (uint32_t)0xcbf43926);
    TEST_ASSERT_EQ(lpk_crc32_add(0, "The quick brown fox jumps over the lazy dog", 43),
                   (uint32_t)0x414fa339);

    /* Chained: the CRC of one piece and then the next is that of both. */
    TEST_ASSERT_EQ(lpk_crc32_add(lpk_crc32_add(0, "1234", 4), "56789", 5), (uint32_t)0xcbf43926);
    static const char check[] = "123456789";
    uint32_t crc = 0;
    for (size_t i = 0; i < 9; i++)
        crc = lpk_crc32_add(crc, check + i, 1);
    TEST_ASSERT_EQ(crc, (uint32_t)0xcbf43926);
}

/*
 * Every entry of the eight tables: each byte value at each of the eight
 * places of a word of 8 bytes, and of the second word of 16, the rest
 * zeros, after a crc of 0 and of another value, gives the CRC of one bit
 * at a time. The CRC is linear, so with every entry right, every input is.
 */
static void test_crc32_every_table_entry(void) {
    static const uint32_t starts[] = { 0, 0xcbf43926, 0xffffffff };
    size_t mismatches = 0;
    for (size_t s = 0; s < sizeof starts / sizeof starts[0]; s++) {
        for (size_t place = 0; place < 16; place++) {
            for (uint32_t value = 0; value < 256; value++) {
                uint8_t word[16] = { 0 };
                word[place] = (uint8_t)value;
                size_t length = place < 8 ? 8 : 16;
                uint32_t want = crc32_by_bits(starts[s], word, length);
                uint32_t got = lpk_crc32_add(starts[s], word, length);
                if (want != got && mismatches++ == 0) {
                    _test_print_text("  first mismatch: byte ");
                    lc_print_unsigned(TEST_FD, value);
                    _test_print_text(" at place ");
                    lc_print_unsigned(TEST_FD, place);
                    _test_print_text(" of ");
                    lc_print_unsigned(TEST_FD, length);
                    _test_print_text("\n");
                }
            }
        }
    }
    TEST_ASSERT_EQ(mismatches, (size_t)0);
}

/* Every length up to SPAN at each offset from 0 to 7 gives the CRC of one
 * bit at a time, and so does each length cut in two at every byte, at one
 * of the offsets, n % 8 for length n. */
static void test_crc32_any_offset_and_cut(void) {
    static _Alignas(64) uint8_t aligned[SPAN];
    static _Alignas(64) uint8_t shifted[SPAN + 8];
    pattern_fill(aligned, sizeof aligned);
    size_t mismatches = 0;
    for (size_t offset = 0; offset < 8; offset++) {
        lc_bytes_copy(shifted + offset, aligned, SPAN);
        for (size_t n = 0; n <= SPAN; n++) {
            uint32_t want = crc32_by_bits(0, aligned, n);
            if (lpk_crc32_add(0, shifted + offset, n) != want) mismatches++;
            if (n % 8 != offset) continue;
            for (size_t cut = 0; cut <= n; cut++) {
                uint32_t crc = lpk_crc32_add(0, shifted + offset, cut);
                crc = lpk_crc32_add(crc, shifted + offset + cut, n - cut);
                if (crc != want) mismatches++;
            }
        }
    }
    TEST_ASSERT_EQ(mismatches, (size_t)0);
}

/* No byte before or after the input is read: the bytes lie at the start,
 * then at the end, of a page between guard pages, for every length up to
 * SPAN. */
static void test_crc32_reads_only_its_bytes(void) {
    size_t page = 0;
    uint8_t *area = guarded_page(&page);
    TEST_REQUIRE(area != NULL);
    TEST_REQUIRE(page >= 2 * SPAN);
    static uint8_t bytes[SPAN];
    pattern_fill(bytes, sizeof bytes);
    size_t mismatches = 0;
    for (size_t n = 0; n <= SPAN; n++) {
        uint32_t want = crc32_by_bits(0, bytes, n);
        lc_bytes_copy(area, bytes, n);
        if (lpk_crc32_add(0, area, n) != want) mismatches++;
        lc_bytes_copy(area + page - n, bytes, n);
        if (lpk_crc32_add(0, area + page - n, n) != want) mismatches++;
    }
    TEST_ASSERT_EQ(mismatches, (size_t)0);
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    test_init(argc, argv);
    TEST_RUN(test_crc32_check_value);
    TEST_RUN(test_crc32_every_table_entry);
    TEST_RUN(test_crc32_any_offset_and_cut);
    TEST_RUN(test_crc32_reads_only_its_bytes);
    return test_main();
}
