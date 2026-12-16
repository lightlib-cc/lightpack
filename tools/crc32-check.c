/*
 * crc32-check: the program that ci/crc32-check.sh runs to check the CRC-32
 * of <lightpack/crc32.h> against gzip. ninja crc32-check builds it, for the
 * arch and mode configure chose, as build/crc32-check.
 *
 *   build/crc32-check -p LENGTH
 *       Writes LENGTH bytes of a fixed pattern to its output: the bytes of
 *       splitmix64's numbers from 0, least significant first, the same on
 *       every machine. The script cuts its data from them.
 *
 *   build/crc32-check FILE...
 *       Reads each file whole and takes its CRC-32 in one piece and then in
 *       pieces of odd lengths, five ways: one byte at a time; 63 bytes at
 *       a time, and 65; a cycle of lengths from 1 to 191, which start and
 *       end pieces at every offset of the eight bytes lpk_crc32_add takes
 *       at a time; and lengths drawn at random from 1 to 255, odd. Each piece is an lpk_crc32_add of the crc so
 *       far. Every way must give the CRC-32 of the one piece, which must
 *       also be the one a byte-at-a-time loop over a table of its own
 *       gives. Then it prints the line "CRC32 LENGTH FILE", the CRC-32 as
 *       eight lowercase hex digits, for the script to compare with gzip's
 *       trailer. It exits 1 when a way disagreed, after it printed what
 *       did, and 2 when a file cannot be read.
 *
 *   build/crc32-check -s
 *       Prints the speed of lpk_crc32_add on 1 MiB of the pattern, and of
 *       the byte-at-a-time loop for comparison, in MB/s (10^6 bytes a
 *       second), the best of five runs of each.
 */

#include <lightpack/crc32.h>
#include <lightc/format.h>
#include <lightc/heap.h>
#include <lightc/io.h>
#include <lightc/parse.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include <lightc/time.h>

/* --- The pattern: splitmix64's numbers from a state of 0 --- */

typedef struct {
    uint64_t state;
} pattern;

static uint64_t pattern_next(pattern *p) {
    uint64_t z = (p->state += 0x9e3779b97f4a7c15u);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}

/* Fill the size bytes at buf with the pattern's next bytes. */
static void pattern_fill(pattern *p, uint8_t *buf, size_t size) {
    for (size_t i = 0; i < size; i += 8) {
        uint64_t v = pattern_next(p);
        for (size_t j = 0; j < 8 && i + j < size; j++)
            buf[i + j] = (uint8_t)(v >> (8 * j));
    }
}

/* --- A CRC-32 a byte at a time, from a table this program makes --- */

static uint32_t byte_table[256];

static void byte_table_make(void) {
    for (uint32_t n = 0; n < 256; n++) {
        uint32_t c = n;
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ ((c & 1) ? 0xedb88320u : 0);
        byte_table[n] = c;
    }
}

static uint32_t crc32_by_bytes(uint32_t crc, const uint8_t *p, size_t length) {
    uint32_t c = ~crc;
    for (size_t i = 0; i < length; i++)
        c = (c >> 8) ^ byte_table[(c ^ p[i]) & 0xff];
    return ~c;
}

/* --- Text --- */

static void hex32(uint32_t v, char out[9]) {
    static const char digits[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++)
        out[i] = digits[(v >> (28 - 4 * i)) & 0xf];
    out[8] = '\0';
}

/* --- Pieces --- */

enum { WAY_BYTES, WAY_63, WAY_65, WAY_CYCLE, WAY_RANDOM, WAYS };

static const char *const way_names[WAYS] = {
    "one byte at a time", "63 bytes at a time", "65 bytes at a time",
    "a cycle of odd lengths", "odd lengths at random",
};

static const size_t cycle[] = { 1, 3, 5, 7, 9, 13, 31, 55, 57, 63, 65, 127, 129, 191 };

/* The length of piece number i of a way, at most left. */
static size_t piece_length(int way, size_t i, pattern *random, size_t left) {
    size_t n = 1;
    switch (way) {
    case WAY_BYTES:  n = 1; break;
    case WAY_63:     n = 63; break;
    case WAY_65:     n = 65; break;
    case WAY_CYCLE:  n = cycle[i % (sizeof cycle / sizeof cycle[0])]; break;
    case WAY_RANDOM: n = 2 * (size_t)(pattern_next(random) % 128) + 1; break;
    }
    return n < left ? n : left;
}

/* Take the file's CRC-32 every way and print its line; false when a way
 * disagreed with the one piece. */
static bool check(const char *path, const uint8_t *data, size_t size) {
    uint32_t whole = lpk_crc32_add(0, data, size);
    bool good = true;

    uint32_t by_bytes = crc32_by_bytes(0, data, size);
    if (by_bytes != whole) {
        char a[9], b[9];
        hex32(whole, a);
        hex32(by_bytes, b);
        LC_PRINT_LINE(STDERR, "crc32-check: ", path, ": lpk_crc32_add gives ", a,
                      " in one piece, a byte-at-a-time loop ", b);
        good = false;
    }

    pattern random = { size };
    for (int way = 0; way < WAYS; way++) {
        uint32_t crc = 0;
        size_t at = 0;
        for (size_t i = 0; at < size; i++) {
            size_t n = piece_length(way, i, &random, size - at);
            crc = lpk_crc32_add(crc, data + at, n);
            at += n;
        }
        if (crc != whole) {
            char a[9], b[9];
            hex32(whole, a);
            hex32(crc, b);
            LC_PRINT_LINE(STDERR, "crc32-check: ", path, ": CRC-32 ", a, " in one piece, ",
                          b, " ", way_names[way]);
            good = false;
        }
    }

    char crc_hex[9];
    hex32(whole, crc_hex);
    LC_PRINT_LINE(STDOUT, crc_hex, " ", (uint64_t)size, " ", path);
    return good;
}

/* --- The pattern to the output --- */

static int write_pattern(const char *text) {
    lc_result r = lc_parse_uint64(text, lc_string_length(text), 0, UINT64_MAX);
    if (r.error) {
        LC_PRINT_LINE(STDERR, "crc32-check: -p takes a length, not ", text);
        return 2;
    }
    static uint8_t buf[65536];
    pattern p = { 0 };
    for (uint64_t left = (uint64_t)r.value; left > 0;) {
        size_t n = left < sizeof buf ? (size_t)left : sizeof buf;
        pattern_fill(&p, buf, sizeof buf);
        if (lc_kernel_write_all(STDOUT, buf, n) != (lc_sysret)n) {
            LC_PRINT_LINE(STDERR, "crc32-check: cannot write the pattern");
            return 2;
        }
        left -= n;
    }
    return 0;
}

/* --- Speed --- */

#define SPEED_BYTES ((size_t)1 << 20)

static volatile uint32_t sink;

/* The best of five runs of rounds passes over the buffer, in MB/s: of
 * lpk_crc32_add, or of the byte-at-a-time loop. */
static uint64_t speed(bool by_bytes, const uint8_t *buf, uint32_t rounds) {
    int64_t best = INT64_MAX;
    for (int run = 0; run < 5; run++) {
        int64_t start = lc_time_now_ns(LC_CLOCK_MONOTONIC);
        for (uint32_t i = 0; i < rounds; i++)
            sink ^= by_bytes ? crc32_by_bytes(0, buf, SPEED_BYTES) : lpk_crc32_add(0, buf, SPEED_BYTES);
        int64_t ns = lc_time_now_ns(LC_CLOCK_MONOTONIC) - start;
        if (ns > 0 && ns < best) best = ns;
    }
    return (uint64_t)SPEED_BYTES * rounds * 1000 / (uint64_t)best;
}

static int print_speed(void) {
    lc_result_ptr r = lc_heap_allocate(SPEED_BYTES);
    if (r.error) {
        LC_PRINT_LINE(STDERR, "crc32-check: cannot allocate 1 MiB");
        return 2;
    }
    uint8_t *buf = r.value;
    pattern p = { 0 };
    pattern_fill(&p, buf, SPEED_BYTES);
    LC_PRINT_LINE(STDOUT, "lpk_crc32_add on 1 MiB, 8 bytes at a time: ", speed(false, buf, 64), " MB/s");
    LC_PRINT_LINE(STDOUT, "CRC-32 on 1 MiB, a byte at a time: ", speed(true, buf, 16), " MB/s");
    lc_heap_free(buf);
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    byte_table_make();
    if (argc == 3 && lc_string_equal(argv[1], lc_string_length(argv[1]), "-p", 2))
        return write_pattern(argv[2]);
    if (argc == 2 && lc_string_equal(argv[1], lc_string_length(argv[1]), "-s", 2))
        return print_speed();
    if (argc < 2 || argv[1][0] == '-') {
        LC_PRINT_LINE(STDERR, "usage: crc32-check -p LENGTH | -s | FILE...");
        return 2;
    }
    int status = 0;
    for (int i = 1; i < argc; i++) {
        uint8_t *data = NULL;
        size_t size = 0;
        lc_result r = lc_file_read_all(argv[i], &data, &size);
        if (r.error) {
            LC_PRINT_LINE(STDERR, "crc32-check: cannot read ", argv[i], ": ", lc_error_name(r.error));
            return 2;
        }
        if (!check(argv[i], data, size)) status = 1;
        lc_heap_free(data);
    }
    return status;
}
