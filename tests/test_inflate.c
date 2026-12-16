/*
 * test_inflate.c: DEFLATE and gzip decoding of <lightpack/deflate.h>.
 *
 * Streams come from two places. Some are written here, bit by bit, with
 * a writer that also keeps what they must decode to: stored, fixed and
 * dynamic blocks; every length from 3 to 258 and both ends of every
 * distance code, up to 32768; codes of 11 to 15 bits, past the decoder's
 * tables; the two incomplete codes RFC 1951 allows; and each corrupt
 * stream of deflate.h's list, with the offset of the byte where its wrong
 * field ends, from the writer's own count of bits. The rest are the
 * fixtures of tests/fixtures/deflate/, which tools/deflate-fixtures.py
 * makes with gzip 1.14, from -1 to -9, and with zlib 1.3.2's filtered,
 * Huffman-only, RLE and fixed strategies and its stored level, all of
 * original.bin, 44 KiB.
 *
 * Each stream is decoded four ways: in one piece and one byte at a time,
 * into room for the whole result and into one byte of room at a time. A
 * driver checks at each step what <lightpack/stream.h> promises of it, with
 * stream_contract.h. A corrupt stream must fail with LC_ERR_BADMSG at the
 * same offset all four ways, and with 64 zero bytes after it, which give
 * the decoder's inner loop the input it needs. A stream that gives more
 * than max_output must fail with LC_ERR_FBIG where the writer put the
 * literal, the match or the stored byte that gives the first byte too many.
 *
 * Each decoding begins in a state full of zeros, of ones or of noise, in
 * turn, so a field that lpk_inflate_start should set and does not, or a
 * table or a byte of the window read before it is written, gives a wrong
 * result in one of them.
 *
 * Guard pages that no byte may be read from or written to lie before and
 * after the input, the output and the state, for the fixtures and for
 * streams corrupted at random, decoded in pieces of random sizes.
 *
 * The fixtures are read from the source tree, the directory above the
 * suite's own, as test_index reads api/.
 */

#include "test.h"
#include "stream_contract.h"
#include <lightpack/deflate.h>
#include <lightpack/crc32.h>
#include <lightc/heap.h>
#include <lightc/io.h>

/* --- The fixtures --- */

static char root[4096];

/* Sets root to the directory above the suite's, with a trailing '/'. */
static void find_root(const char *argv0) {
    static char exe[4096];
    const char *self = argv0;
    size_t dir = 0;
    for (size_t i = 0; self[i] != '\0'; i++)
        if (self[i] == '/') dir = i + 1;
    if (dir == 0) {
        lc_sysret n = lc_kernel_readlinkat(AT_FDCWD, "/proc/self/exe", exe, sizeof exe - 1);
        if (n > 0) {
            exe[n] = '\0';
            self = exe;
            for (size_t i = 0; self[i] != '\0'; i++)
                if (self[i] == '/') dir = i + 1;
        }
    }
    if (dir + 4 >= sizeof root) dir = 0;
    lc_bytes_copy(root, self, dir);
    lc_bytes_copy(root + dir, "../", 4);
}

typedef struct {
    uint8_t *data;
    size_t size;
} blob;

/* The fixture name, or a FAIL line and an empty blob. */
static blob fixture(const char *name) {
    static char path[4096 + 128];
    static const char dir[] = "tests/fixtures/deflate/";
    size_t r = lc_string_length(root), d = sizeof dir - 1, n = lc_string_length(name);
    lc_bytes_copy(path, root, r);
    lc_bytes_copy(path + r, dir, d);
    lc_bytes_copy(path + r + d, name, n + 1);
    blob b = { NULL, 0 };
    if (lc_file_read_all(path, &b.data, &b.size).error) {
        _test_fail_start(__FILE__, __LINE__, "cannot read ");
        _test_print_text(path);
        _test_print_text("\n");
        b.data = NULL;
        b.size = 0;
    }
    return b;
}

/* --- Guard pages --- */

static size_t page_size(void) { return lc_runtime_page_size(); }

/*
 * size bytes with a page that no byte may be read from or written to right
 * after them (at_end) or right before them, or NULL. The rest of their
 * pages is mapped, and stays so.
 */
static uint8_t *guarded(size_t size, bool at_end) {
    size_t page = page_size();
    size_t pages = (size + page - 1) / page;
    if (pages == 0) pages = 1;
    uint8_t *area = lc_kernel_map_memory(NULL, (pages + 2) * page, PROT_NONE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED) return NULL;
    if (lc_kernel_protect_memory(area + page, pages * page, PROT_READ | PROT_WRITE) != 0) return NULL;
    return at_end ? area + page + pages * page - size : area + page;
}

/* size bytes that no byte may be read from or written to, in pages of
 * their own, one at least, or NULL. */
static uint8_t *no_access(size_t size) {
    size_t page = page_size(), pages = size > page ? (size + page - 1) / page : 1;
    uint8_t *p = lc_kernel_map_memory(NULL, pages * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

/* A page that no byte may be read from or written to. */
static uint8_t *no_access_page(void) { return no_access(page_size()); }

/* --- The driver --- */

/* splitmix64, for piece sizes and corruptions. */
static uint64_t next_random(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15u);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}

typedef struct {
    lc_result result;   /* of the last step */
    size_t consumed;    /* in all */
    size_t produced;
    size_t steps;
    bool broken;        /* a promise of stream.h did not hold: a FAIL line says which */
    bool full;          /* it needed room past out_cap */
} decoding;

#define BROKEN(text)                                                        \
    do {                                                                    \
        _test_fail_start(__FILE__, __LINE__, text);                         \
        _test_print_text(", at step ");                                     \
        lc_print_unsigned(TEST_FD, d.steps);                                \
        _test_print_text("\n");                                             \
        d.broken = true;                                                    \
        return d;                                                           \
    } while (0)

/* The options of a stream that nothing limits: format, and every member of
 * gzip. */
static lpk_inflate_options unlimited(lpk_inflate_format format) {
    return (lpk_inflate_options){ .format = format, .max_output = LPK_UNLIMITED };
}

/* Fill the state s with zeros, ones or noise, the next of the three each
 * time. */
static void dirty(lpk_inflate_state *s) {
    static uint8_t noise[sizeof(lpk_inflate_state)];
    static uint32_t turn;
    if (turn == 0) {
        uint64_t seed = 99;
        for (size_t i = 0; i < sizeof noise; i++) noise[i] = (uint8_t)next_random(&seed);
    }
    if (turn % 3 == 2) lc_bytes_copy(s, noise, sizeof *s);
    else lc_bytes_fill(s, turn % 3 == 0 ? 0 : 0xff, sizeof *s);
    turn++;
}

static void start(lpk_inflate_state *s, lpk_inflate_format format) {
    lpk_inflate_options options = unlimited(format);
    dirty(s);
    lpk_inflate_start(s, &options);
}

/* Call lpk_inflate_step, and keep what it was given and what it did. */
static stream_step take_step(lpk_inflate_state *s, const uint8_t *in, size_t given, bool last, uint8_t *out,
                             size_t space) {
    stream_step did = { .given = given, .last = last, .room = space, .consumed = 99999999, .produced = 99999999 };
    did.result = lpk_inflate_step(s, in, given, last, out, space, &did.consumed, &did.produced);
    did.input_total = s->input_total;
    did.output_total = s->output_total;
    did.error_offset = s->error_offset;
    return did;
}

/*
 * Decode the in_size bytes at in as options say, from lpk_inflate_start,
 * into the out_cap bytes at out: input in pieces of in_piece bytes, the
 * last marked, and room of out_piece bytes at a time; with random, pieces
 * of 1 to in_piece and room of 1 to out_piece bytes, drawn from it. Each
 * step is checked against stream.h's contract, and one more after the end.
 */
static decoding decode_with(lpk_inflate_state *s, const lpk_inflate_options *options, const uint8_t *in,
                            size_t in_size, size_t in_piece, uint8_t *out, size_t out_cap, size_t out_piece,
                            uint64_t *random) {
    decoding d = { lc_ok(0), 0, 0, 0, false, false };
    stream_contract contract = {
        .max_output = options->max_output,
        .takes_all = options->format == LPK_INFLATE_GZIP && !options->one_member,
    };
    dirty(s);
    lpk_inflate_start(s, options);
    for (;;) {
        size_t n = in_piece, space = out_piece;
        if (random != NULL) {
            n = 1 + (size_t)(next_random(random) % in_piece);
            space = 1 + (size_t)(next_random(random) % out_piece);
        }
        if (n > in_size - d.consumed) n = in_size - d.consumed;
        if (space > out_cap - d.produced) space = out_cap - d.produced;
        bool last = d.consumed + n == in_size;
        stream_step did = take_step(s, n ? in + d.consumed : NULL, n, last, space ? out + d.produced : NULL, space);
        d.result = did.result;
        d.steps++;
        const char *what = stream_contract_check(&contract, &did);
        if (what != NULL) BROKEN(what);
        d.consumed += did.consumed;
        d.produced += did.produced;
        if (d.result.error != 0 || d.result.value == LPK_DONE) break;
        if (d.result.value == LPK_NEEDS_ROOM && d.produced == out_cap) {
            d.full = true;
            return d;
        }
        if (d.steps > in_size + out_cap + 2) BROKEN("a step made no progress");
    }
    stream_step again = take_step(s, in, in_size, true, out, out_cap);
    const char *what = stream_contract_check_after_end(&contract, &again);
    if (what != NULL) BROKEN(what);
    return d;
}

/* The same with no limit, and every member of gzip. */
static decoding decode(lpk_inflate_state *s, lpk_inflate_format format, const uint8_t *in, size_t in_size,
                       size_t in_piece, uint8_t *out, size_t out_cap, size_t out_piece, uint64_t *random) {
    lpk_inflate_options options = unlimited(format);
    return decode_with(s, &options, in, in_size, in_piece, out, out_cap, out_piece, random);
}

/* The size <lightpack/deflate.h> gives, on both arches. */
static_assert(sizeof(lpk_inflate_state) == 39800, "lpk_inflate_state is not the size deflate.h says");

static lpk_inflate_state state;

/* Room for any output here, but the fixtures', which get their own. */
static uint8_t room[1 << 17];

/* The four ways: input in one piece or a byte at a time, room for all of
 * the output or a byte at a time; and for a corrupt stream a fifth. */
static const char *const way_names[5] = {
    "in one piece, into all the room", "a byte at a time, into all the room",
    "in one piece, into a byte of room at a time", "a byte at a time, into a byte of room at a time",
    "in one piece with 64 zeros after it, into all the room",
};

static void print_way(const char *what, int way) {
    _test_print_text(": ");
    _test_print_text(what);
    _test_print_text(", ");
    _test_print_text(way_names[way]);
}

/*
 * The in_size bytes at in, as options say, decode to the want_size bytes
 * at want all four ways, and consume in_consumed bytes of input, into out,
 * of out_cap bytes, where the step after the end changes none of them.
 * Returns whether all held.
 */
static bool check_decodes_with(const char *file, int line, const char *what, const lpk_inflate_options *options,
                               const uint8_t *in, size_t in_size, size_t in_consumed,
                               const uint8_t *want, size_t want_size, uint8_t *out, size_t out_cap) {
    bool all = true;
    for (int way = 0; way < 4; way++) {
        size_t in_piece = way & 1 ? 1 : in_size + 1;
        size_t out_piece = way & 2 ? 1 : out_cap;
        decoding d = decode_with(&state, options, in, in_size, in_piece, out, out_cap, out_piece, NULL);
        bool ok = !d.broken && d.result.error == 0 && d.result.value == LPK_DONE &&
                  d.consumed == in_consumed && d.produced == want_size &&
                  lc_bytes_compare(out, want, want_size) == 0;
        if (!ok && !d.broken) {
            _test_fail_start(file, line, "decodes");
            print_way(what, way);
            _test_print_text(": ");
            _test_print_text(d.result.error ? lc_error_name(d.result.error)
                             : d.full ? "out of room"
                             : d.result.value == LPK_DONE ? "done" : "not done");
            _test_print_text(", consumed ");
            lc_print_unsigned(TEST_FD, d.consumed);
            _test_print_text(" of ");
            lc_print_unsigned(TEST_FD, in_consumed);
            _test_print_text(", produced ");
            lc_print_unsigned(TEST_FD, d.produced);
            _test_print_text(" of ");
            lc_print_unsigned(TEST_FD, want_size);
            if (d.result.error) {
                _test_print_text(", error at ");
                lc_print_unsigned(TEST_FD, state.error_offset);
            }
            _test_print_text("\n");
        }
        all = all && ok;
    }
    return all;
}

/* The same with no limit, and every member of gzip. */
static bool check_decodes_into(const char *file, int line, const char *what, lpk_inflate_format format,
                               const uint8_t *in, size_t in_size, size_t in_consumed,
                               const uint8_t *want, size_t want_size, uint8_t *out, size_t out_cap) {
    lpk_inflate_options options = unlimited(format);
    return check_decodes_with(file, line, what, &options, in, in_size, in_consumed, want, want_size, out, out_cap);
}

#define CHECK_DECODES(what, format, in, in_size, in_consumed, want, want_size)                  \
    check_decodes_into(__FILE__, __LINE__, (what), (format), (in), (in_size), (in_consumed),  \
                       (want), (want_size), room, sizeof room)

/*
 * The in_size bytes at in, as format, fail with LC_ERR_BADMSG at offset
 * all four ways.
 *
 * When the error is in the stream, not that it ends early, it must also
 * be found the same with 64 zero bytes after the stream: then the decoder
 * has the input its fast loop needs, which it does not have at the end
 * of a short stream, so both its loops are checked.
 */
static bool check_corrupt(const char *file, int line, const char *what, lpk_inflate_format format,
                          const uint8_t *in, size_t in_size, uint64_t offset) {
    static uint8_t padded[100000 + 64];
    bool all = true;
    for (int way = 0; way < 5; way++) {
        size_t in_piece = way & 1 ? 1 : in_size + 1;
        size_t out_piece = way & 2 ? 1 : sizeof room;
        const uint8_t *from = in;
        size_t size = in_size;
        if (way == 4) {
            if (offset >= in_size || in_size > sizeof padded - 64) break;
            lc_bytes_copy(padded, in, in_size);
            lc_bytes_fill(padded + in_size, 0, 64);
            from = padded;
            size = in_size + 64;
            in_piece = size;
        }
        decoding d = decode(&state, format, from, size, in_piece, room, sizeof room, out_piece, NULL);
        bool ok = !d.broken && d.result.error == LC_ERR_BADMSG && state.error_offset == offset;
        if (!ok && !d.broken) {
            _test_fail_start(file, line, "is corrupt");
            print_way(what, way);
            _test_print_text(": ");
            _test_print_text(d.result.error ? lc_error_name(d.result.error)
                             : d.full ? "out of room"
                             : d.result.value == LPK_DONE ? "done" : "not done");
            _test_print_text(", at ");
            lc_print_unsigned(TEST_FD, state.error_offset);
            _test_print_text(", not ");
            lc_print_unsigned(TEST_FD, offset);
            _test_print_text("\n");
        }
        all = all && ok;
    }
    return all;
}

#define CHECK_CORRUPT(what, format, in, in_size, offset) \
    check_corrupt(__FILE__, __LINE__, (what), (format), (in), (in_size), (offset))

/* --- Writing streams --- */

/*
 * A stream written bit by bit, as DEFLATE packs them, from the least
 * significant bit of each byte up, and what it decodes to.
 */
typedef struct {
    uint8_t bytes[70000];
    size_t bits;
    uint8_t out[90000];
    uint32_t ends[90000];   /* for each byte of out, the offset of the byte where the
                             * literal, match or stored byte that gives it ends */
    size_t out_size;
} stream;

static stream writer;

static stream *new_stream(void) {
    lc_bytes_fill(&writer, 0, sizeof writer);
    return &writer;
}

/* The low n bits of value, n at most 64, the least significant first, as
 * DEFLATE puts a field of bits. */
static void put_bits(stream *w, uint64_t value, uint32_t n) {
    for (uint32_t i = 0; i < n; i++, w->bits++)
        if (value >> i & 1) w->bytes[w->bits / 8] |= (uint8_t)(1u << (w->bits % 8));
}

/* A Huffman code of n bits, its most significant bit first, as DEFLATE
 * puts a code. */
static void put_code(stream *w, uint32_t code, uint32_t n) {
    for (uint32_t i = n; i-- > 0; w->bits++)
        if (code >> i & 1) w->bytes[w->bits / 8] |= (uint8_t)(1u << (w->bits % 8));
}

/* Bytes, after the bits are made a whole number of bytes with zeros. */
static void put_bytes(stream *w, const void *data, size_t n) {
    w->bits = (w->bits + 7) / 8 * 8;
    lc_bytes_copy(w->bytes + w->bits / 8, data, n);
    w->bits += 8 * n;
}

static size_t stream_size(const stream *w) { return (w->bits + 7) / 8; }

/* The offset of the byte that holds the last bit written: where a field
 * just written ends. */
static uint64_t field_end(const stream *w) { return (w->bits - 1) / 8; }

/* The n bytes at data are what the field just written decodes to. */
static void expect_bytes(stream *w, const void *data, size_t n) {
    lc_bytes_copy(w->out + w->out_size, data, n);
    for (size_t i = 0; i < n; i++) w->ends[w->out_size + i] = (uint32_t)field_end(w);
    w->out_size += n;
}

/* The n bytes at data, just written, are stored ones, each its own field. */
static void expect_stored(stream *w, const void *data, size_t n) {
    size_t from = w->out_size;
    expect_bytes(w, data, n);
    for (size_t i = 0; i < n; i++) w->ends[from + i] = (uint32_t)(w->bits / 8 - n + i);
}

/* A stored block of the n bytes at data. */
static void put_stored(stream *w, bool final, const void *data, size_t n) {
    put_bits(w, final, 1);
    put_bits(w, 0, 2);
    uint8_t lengths[4] = { (uint8_t)n, (uint8_t)(n >> 8), (uint8_t)~n, (uint8_t)(~n >> 8) };
    put_bytes(w, lengths, 4);
    put_bytes(w, data, n);
    expect_stored(w, data, n);
}

/* A Huffman code made from code lengths, as RFC 1951's 3.2.2 numbers it. */
typedef struct {
    uint16_t code[288];
    uint8_t length[288];
} huffman;

static void make_code(huffman *h, const uint8_t *lengths, uint32_t n) {
    uint32_t count[16] = { 0 }, next[16];
    for (uint32_t s = 0; s < n; s++) count[lengths[s]]++;
    count[0] = 0;
    uint32_t code = 0;
    for (uint32_t bits = 1; bits < 16; bits++) {
        code = (code + count[bits - 1]) << 1;
        next[bits] = code;
    }
    lc_bytes_fill(h, 0, sizeof *h);
    for (uint32_t s = 0; s < n; s++) {
        h->length[s] = lengths[s];
        if (lengths[s]) h->code[s] = (uint16_t)next[lengths[s]]++;
    }
}

static void put_symbol(stream *w, const huffman *h, uint32_t symbol) {
    put_code(w, h->code[symbol], h->length[symbol]);
}

/* RFC 1951's 3.2.6: the fixed codes. */
static void fixed_codes(huffman *literals, huffman *distances) {
    uint8_t lengths[288];
    for (uint32_t s = 0; s < 288; s++) lengths[s] = s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8;
    make_code(literals, lengths, 288);
    for (uint32_t s = 0; s < 32; s++) lengths[s] = 5;
    make_code(distances, lengths, 32);
}

/* RFC 1951's 3.2.5: lengths 3 to 258 and distances 1 to 32768, by code. */
static const uint16_t rfc_length_base[29] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
};
static const uint8_t rfc_length_extra[29] = {
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
};
static const uint16_t rfc_distance_base[30] = {
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
};
static const uint8_t rfc_distance_extra[30] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
};

static void put_literal(stream *w, const huffman *literals, uint8_t byte) {
    put_symbol(w, literals, byte);
    expect_bytes(w, &byte, 1);
}

/* A match of length bytes from distance back, in the codes given. */
static void put_match(stream *w, const huffman *literals, const huffman *distances, uint32_t length,
                      uint32_t distance) {
    uint32_t i = 28;
    while (rfc_length_base[i] > length) i--;
    put_symbol(w, literals, 257 + i);
    put_bits(w, length - rfc_length_base[i], rfc_length_extra[i]);
    uint32_t j = 29;
    while (rfc_distance_base[j] > distance) j--;
    put_symbol(w, distances, j);
    put_bits(w, distance - rfc_distance_base[j], rfc_distance_extra[j]);
    if (distance > w->out_size) return; /* a corrupt stream's: it decodes to nothing */
    for (uint32_t k = 0; k < length; k++) {
        w->out[w->out_size] = w->out[w->out_size - distance];
        w->ends[w->out_size] = (uint32_t)field_end(w);
        w->out_size++;
    }
}

/* One step of a dynamic header's code lengths: a symbol of the code-length
 * code, and the value of its extra bits for 16, 17 and 18. */
typedef struct {
    uint8_t symbol;
    uint8_t extra;
} length_step;

static const uint8_t length_order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

/* A complete code-length code: 0 to 12 of 4 bits, 13 to 18 of 5. */
static const uint8_t usual_length_code[19] = { 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 5 };

/*
 * BFINAL, BTYPE 2 and a dynamic header: the nlit literal/length code
 * lengths and the ndist distance code lengths, in the code-length code of
 * length_code (19 lengths by symbol), as the nsteps steps given, or, when
 * steps is NULL, each length as its own symbol. The codes it makes go in
 * literals and distances.
 */
static void put_dynamic(stream *w, bool final, const uint8_t *lit, uint32_t nlit, const uint8_t *dist,
                        uint32_t ndist, const uint8_t *length_code, const length_step *steps, size_t nsteps,
                        huffman *literals, huffman *distances) {
    put_bits(w, final, 1);
    put_bits(w, 2, 2);
    put_bits(w, nlit - 257, 5);
    put_bits(w, ndist - 1, 5);
    uint32_t hclen = 19;
    while (hclen > 4 && length_code[length_order[hclen - 1]] == 0) hclen--;
    put_bits(w, hclen - 4, 4);
    for (uint32_t i = 0; i < hclen; i++) put_bits(w, length_code[length_order[i]], 3);
    huffman lengths;
    make_code(&lengths, length_code, 19);
    if (steps == NULL) {
        for (uint32_t i = 0; i < nlit; i++) put_symbol(w, &lengths, lit[i]);
        for (uint32_t i = 0; i < ndist; i++) put_symbol(w, &lengths, dist[i]);
    } else {
        for (size_t i = 0; i < nsteps; i++) {
            put_symbol(w, &lengths, steps[i].symbol);
            if (steps[i].symbol == 16) put_bits(w, steps[i].extra, 2);
            if (steps[i].symbol == 17) put_bits(w, steps[i].extra, 3);
            if (steps[i].symbol == 18) put_bits(w, steps[i].extra, 7);
        }
    }
    if (literals) make_code(literals, lit, nlit);
    if (distances) make_code(distances, dist, ndist);
}

/* --- gzip framing, written here --- */

/* A gzip member's ten fixed bytes: no flags, no time, OS 3. */
static const uint8_t plain_header[10] = { 31, 139, 8, 0, 0, 0, 0, 0, 0, 3 };

/* gzip's trailer for the n bytes at data: CRC-32 and size, each least
 * significant byte first. */
static void put_trailer(stream *w, const uint8_t *data, size_t n) {
    uint32_t crc = lpk_crc32_add(0, data, n);
    uint8_t t[8] = {
        (uint8_t)crc, (uint8_t)(crc >> 8), (uint8_t)(crc >> 16), (uint8_t)(crc >> 24),
        (uint8_t)n, (uint8_t)(n >> 8), (uint8_t)(n >> 16), (uint8_t)(n >> 24),
    };
    put_bytes(w, t, 8);
}

/* A member of gzip of the n bytes at data, as one stored block. */
static void put_gzip_stored(stream *w, const void *data, size_t n) {
    size_t from = w->out_size;
    put_bytes(w, plain_header, 10);
    put_stored(w, true, data, n);
    put_trailer(w, w->out + from, n);
}

/* --- Stored, fixed and dynamic blocks --- */

static void test_stored_blocks(void) {
    stream *w = new_stream();
    put_stored(w, false, "", 0);
    put_stored(w, false, "abc", 3);
    /* Padding bits of ones before the next stored block's lengths are
     * ignored. */
    put_bits(w, 0, 1);
    put_bits(w, 0, 2);
    put_bits(w, 31, 5);
    uint8_t lengths[4] = { 5, 0, (uint8_t)~5, 0xff };
    put_bytes(w, lengths, 4);
    put_bytes(w, "defgh", 5);
    expect_stored(w, "defgh", 5);
    /* The longest stored block, 65535 bytes. */
    static uint8_t big[65535];
    uint64_t seed = 1;
    for (size_t i = 0; i < sizeof big; i++) big[i] = (uint8_t)next_random(&seed);
    put_stored(w, true, big, sizeof big);
    CHECK_DECODES("stored blocks, raw", LPK_INFLATE_RAW, w->bytes, stream_size(w), stream_size(w), w->out,
                  w->out_size);

    w = new_stream();
    put_gzip_stored(w, "hello, world\n", 13);
    CHECK_DECODES("a stored block in gzip", LPK_INFLATE_GZIP, w->bytes, stream_size(w), stream_size(w),
                  w->out, w->out_size);

    /* An empty stream: one stored block of no bytes, and a gzip member of
     * it. */
    w = new_stream();
    put_stored(w, true, "", 0);
    CHECK_DECODES("an empty stored block", LPK_INFLATE_RAW, w->bytes, stream_size(w), 5, w->out, 0);
    w = new_stream();
    put_gzip_stored(w, "", 0);
    CHECK_DECODES("a gzip member of no bytes", LPK_INFLATE_GZIP, w->bytes, stream_size(w), stream_size(w),
                  w->out, 0);
}

/*
 * A fixed block with every length from 3 to 258, and both ends of every
 * distance code, after a stored block of 32768 bytes of noise, so the
 * longest distance, 32768, reaches its first byte.
 */
static void test_fixed_block_every_length_and_distance(void) {
    stream *w = new_stream();
    static uint8_t noise[32768];
    uint64_t seed = 2;
    for (size_t i = 0; i < sizeof noise; i++) noise[i] = (uint8_t)next_random(&seed);
    put_stored(w, false, noise, sizeof noise);
    huffman literals, distances;
    fixed_codes(&literals, &distances);
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    put_literal(w, &literals, 'x');
    for (uint32_t length = 3; length <= 258; length++) put_match(w, &literals, &distances, length, 1 + length % 29);
    for (uint32_t j = 0; j < 30; j++) {
        uint32_t lowest = rfc_distance_base[j];
        uint32_t highest = lowest + (1u << rfc_distance_extra[j]) - 1;
        put_match(w, &literals, &distances, 3 + j, lowest);
        put_match(w, &literals, &distances, 258 - j, highest);
    }
    put_match(w, &literals, &distances, 258, 32768);
    put_symbol(w, &literals, 256);
    TEST_ASSERT(w->out_size > 32768 + 258 * 30);
    CHECK_DECODES("every length and distance, fixed codes", LPK_INFLATE_RAW, w->bytes, stream_size(w),
                  stream_size(w), w->out, w->out_size);

    /* Length code 284 with extra bits of 31 is 258, as zlib reads it,
     * though no encoder writes it so. */
    w = new_stream();
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    put_literal(w, &literals, 'y');
    put_symbol(w, &literals, 284);
    put_bits(w, 31, 5);
    put_symbol(w, &distances, 0);
    put_symbol(w, &literals, 256);
    uint8_t want[259];
    lc_bytes_fill(want, 'y', sizeof want);
    CHECK_DECODES("length code 284 and 31", LPK_INFLATE_RAW, w->bytes, stream_size(w), stream_size(w),
                  want, sizeof want);
}

/*
 * Dynamic blocks: one with code lengths given through all three repeat
 * codes, and one whose literal/length and distance codes run to 15 bits,
 * past the decoder's tables of 10 and 8, for the end of block, lengths and
 * distances, in two blocks so the tables are made again.
 */
static void test_dynamic_blocks(void) {
    stream *w = new_stream();
    /* 'a' to 'l' and 256 to 259 of 4 bits, 16 codes, complete, the rest
     * 0; distances 0 to 3 of 2 bits. */
    uint8_t lit[260] = { 0 }, dist[4] = { 2, 2, 2, 2 };
    for (uint32_t c = 'a'; c <= 'l'; c++) lit[c] = 4;
    for (uint32_t c = 256; c < 260; c++) lit[c] = 4;
    /* The steps for lit[0..260) and dist[0..4): 97 zeros (18 with 86), 12
     * fours (4, then 16 with 3 and 16 with 2: 1 + 6 + 5), 147 zeros (18
     * with 127 and 17 with 6: 138 + 9), 4 fours (4, 16 with 0), then the
     * four distance lengths of 2 (2, 16 with 0: 1 + 3). */
    static const length_step all[] = {
        { 18, 86 }, { 4, 0 }, { 16, 3 }, { 16, 2 }, { 18, 127 }, { 17, 6 }, { 4, 0 }, { 16, 0 },
        { 2, 0 }, { 16, 0 },
    };
    huffman literals, distances;
    put_dynamic(w, false, lit, 260, dist, 4, usual_length_code, all, sizeof all / sizeof all[0],
                &literals, &distances);
    for (uint32_t c = 'a'; c <= 'l'; c++) put_literal(w, &literals, (uint8_t)c);
    put_match(w, &literals, &distances, 3, 4);
    put_match(w, &literals, &distances, 4, 3);
    put_match(w, &literals, &distances, 5, 1);
    put_match(w, &literals, &distances, 5, 2);
    put_symbol(w, &literals, 256);

    /* Codes of 1 to 15 bits: 'a' 1 bit, 'b' 2, ... 'n' 14, and the end of
     * block and length code 257 15 each, complete. Distances: 0 of 1 bit,
     * 1 of 2, ... 13 of 14, 14 and 15 of 15. */
    uint8_t lit2[258] = { 0 }, dist2[16];
    for (uint32_t i = 0; i < 14; i++) lit2['a' + i] = (uint8_t)(i + 1);
    lit2[256] = 15;
    lit2[257] = 15;
    for (uint32_t i = 0; i < 14; i++) dist2[i] = (uint8_t)(i + 1);
    dist2[14] = 15;
    dist2[15] = 15;
    put_dynamic(w, true, lit2, 258, dist2, 16, usual_length_code, NULL, 0, &literals, &distances);
    for (uint32_t i = 0; i < 210; i++) put_literal(w, &literals, (uint8_t)('a' + i % 14));
    /* Length 3 (257, 15 bits) at distances 1 to 193 (codes 0 to 15, the
     * last two of 15 bits). */
    for (uint32_t j = 0; j < 16; j++) put_match(w, &literals, &distances, 3, rfc_distance_base[j]);
    put_symbol(w, &literals, 256);
    CHECK_DECODES("dynamic blocks, repeats and codes of 15 bits", LPK_INFLATE_RAW, w->bytes, stream_size(w),
                  stream_size(w), w->out, w->out_size);
}

/* --- The two incomplete codes RFC 1951 allows --- */

/*
 * A literal/length code of a single symbol of length 1, the end of block,
 * whose other code of one bit is no symbol; and a distance code of one
 * symbol of length 1, whose other code is no distance.
 */
static void test_code_of_one_symbol_of_one_bit(void) {
    uint8_t lit[257] = { 0 }, dist[1] = { 0 };
    lit[256] = 1;
    stream *w = new_stream();
    put_dynamic(w, true, lit, 257, dist, 1, usual_length_code, NULL, 0, NULL, NULL);
    put_code(w, 0, 1); /* the end of block */
    CHECK_DECODES("a literal/length code of the end of block alone", LPK_INFLATE_RAW, w->bytes,
                  stream_size(w), stream_size(w), w->out, 0);

    w = new_stream();
    put_dynamic(w, true, lit, 257, dist, 1, usual_length_code, NULL, 0, NULL, NULL);
    put_code(w, 1, 1); /* wrong: the code of one bit that is no symbol */
    CHECK_CORRUPT("the unused code of a literal/length code of one symbol", LPK_INFLATE_RAW, w->bytes,
                  stream_size(w), field_end(w));

    /* 'a' 1 bit, 256 and 257 2 bits; the distance code 0 alone, of 1 bit. */
    uint8_t lit2[258] = { 0 }, dist2[1] = { 1 };
    lit2['a'] = 1;
    lit2[256] = 2;
    lit2[257] = 2;
    huffman literals, distances;
    w = new_stream();
    put_dynamic(w, true, lit2, 258, dist2, 1, usual_length_code, NULL, 0, &literals, &distances);
    put_literal(w, &literals, 'a');
    put_match(w, &literals, &distances, 3, 1);
    put_symbol(w, &literals, 256);
    CHECK_DECODES("a distance code of one symbol of one bit", LPK_INFLATE_RAW, w->bytes, stream_size(w),
                  stream_size(w), w->out, w->out_size);

    w = new_stream();
    put_dynamic(w, true, lit2, 258, dist2, 1, usual_length_code, NULL, 0, &literals, &distances);
    put_literal(w, &literals, 'a');
    put_symbol(w, &literals, 257);
    put_code(w, 1, 1); /* wrong: the distance code of one bit that is no symbol */
    uint64_t at = field_end(w);
    put_symbol(w, &literals, 256);
    CHECK_CORRUPT("the unused code of a distance code of one symbol", LPK_INFLATE_RAW, w->bytes,
                  stream_size(w), at);
}

/* A distance code of no symbols: a block of literals decodes, and any
 * length is an error where its code ends, as no distance can follow. */
static void test_distance_code_of_no_symbol(void) {
    uint8_t lit[258] = { 0 }, dist[1] = { 0 };
    lit['a'] = 1;
    lit[256] = 2;
    lit[257] = 2;
    huffman literals;
    stream *w = new_stream();
    put_dynamic(w, true, lit, 258, dist, 1, usual_length_code, NULL, 0, &literals, NULL);
    put_literal(w, &literals, 'a');
    put_literal(w, &literals, 'a');
    put_symbol(w, &literals, 256);
    CHECK_DECODES("literals with a distance code of no symbol", LPK_INFLATE_RAW, w->bytes, stream_size(w),
                  stream_size(w), w->out, w->out_size);

    w = new_stream();
    put_dynamic(w, true, lit, 258, dist, 1, usual_length_code, NULL, 0, &literals, NULL);
    put_literal(w, &literals, 'a');
    put_symbol(w, &literals, 257); /* wrong: a length, with no distance code */
    uint64_t at = field_end(w);
    put_symbol(w, &literals, 256);
    CHECK_CORRUPT("a length with a distance code of no symbol", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
}

/* --- Corrupt codes --- */

/*
 * Over-subscribed and incomplete codes, each found when its last length is
 * read: for the code-length code, after its HCLEN lengths; for the
 * literal/length and distance codes, after the last step of their lengths.
 */
static void test_corrupt_codes(void) {
    uint8_t dist[1] = { 1 };

    /* Literal/length: three codes of 1 bit. */
    uint8_t over[258] = { 0 };
    over['a'] = 1;
    over[256] = 1;
    over[257] = 1;
    stream *w = new_stream();
    put_dynamic(w, true, over, 258, dist, 1, usual_length_code, NULL, 0, NULL, NULL);
    uint64_t at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("an over-subscribed literal/length code", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* Literal/length: three codes of 2 bits, one left. */
    uint8_t short_of_one[258] = { 0 };
    short_of_one['a'] = 2;
    short_of_one[256] = 2;
    short_of_one[257] = 2;
    w = new_stream();
    put_dynamic(w, true, short_of_one, 258, dist, 1, usual_length_code, NULL, 0, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("an incomplete literal/length code", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* Literal/length: the end of block alone, of 2 bits. */
    uint8_t alone[257] = { 0 };
    alone[256] = 2;
    w = new_stream();
    put_dynamic(w, true, alone, 257, dist, 1, usual_length_code, NULL, 0, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("a literal/length code of one symbol of 2 bits", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    uint8_t lit[258] = { 0 };
    lit['a'] = 1;
    lit[256] = 2;
    lit[257] = 2;

    /* Distance: three codes of 1 bit. */
    uint8_t dist_over[3] = { 1, 1, 1 };
    w = new_stream();
    put_dynamic(w, true, lit, 258, dist_over, 3, usual_length_code, NULL, 0, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("an over-subscribed distance code", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* Distance: one code of 2 bits. */
    uint8_t dist_short[1] = { 2 };
    w = new_stream();
    put_dynamic(w, true, lit, 258, dist_short, 1, usual_length_code, NULL, 0, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("a distance code of one symbol of 2 bits", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* Distance: codes of 1, 2 and 3 bits, one of 3 bits left. */
    uint8_t dist_three[3] = { 1, 2, 3 };
    w = new_stream();
    put_dynamic(w, true, lit, 258, dist_three, 3, usual_length_code, NULL, 0, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("an incomplete distance code", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* The code-length code: 19 codes of 4 bits are over-subscribed. The
     * error is where the last of its HCLEN lengths ends, before any code
     * length is read with it. */
    w = new_stream();
    put_bits(w, 1, 1);
    put_bits(w, 2, 2);
    put_bits(w, 0, 5);
    put_bits(w, 0, 5);
    put_bits(w, 15, 4);
    for (uint32_t i = 0; i < 19; i++) put_bits(w, 4, 3);
    at = field_end(w);
    put_bits(w, 0, 64);
    CHECK_CORRUPT("an over-subscribed code-length code", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* The code-length code: a single symbol of 1 bit, incomplete. zlib
     * refuses it, and no stream could use it: every length it gave would
     * be the same, which makes no literal/length code. */
    w = new_stream();
    put_bits(w, 1, 1);
    put_bits(w, 2, 2);
    put_bits(w, 0, 5);
    put_bits(w, 0, 5);
    put_bits(w, 14, 4);
    for (uint32_t i = 0; i < 18; i++) put_bits(w, length_order[i] == 1 ? 1 : 0, 3);
    at = field_end(w);
    put_bits(w, 0, 64);
    CHECK_CORRUPT("a code-length code of one symbol of 1 bit", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* The code-length code: no symbol at all. */
    w = new_stream();
    put_bits(w, 1, 1);
    put_bits(w, 2, 2);
    put_bits(w, 0, 5);
    put_bits(w, 0, 5);
    put_bits(w, 0, 4);
    put_bits(w, 0, 12);
    at = field_end(w);
    put_bits(w, 0, 64);
    CHECK_CORRUPT("a code-length code of no symbol", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* No end of block: 'a' and 'b' of 1 bit, 256 of 0. */
    uint8_t no_end[257] = { 0 };
    no_end['a'] = 1;
    no_end['b'] = 1;
    w = new_stream();
    put_dynamic(w, true, no_end, 257, dist, 1, usual_length_code, NULL, 0, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("a literal/length code with no end of block", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* No code at all: 257 + 1 lengths of 0, as 18 with 127 and then 17s. */
    static const length_step zeros[] = { { 18, 127 }, { 18, 109 } };
    uint8_t none[257] = { 0 }, dist_none[1] = { 0 };
    w = new_stream();
    put_dynamic(w, true, none, 257, dist_none, 1, usual_length_code, zeros, 2, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("a dynamic block of no code at all", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
}

/* A dynamic header's counts: more than 286 literal/length codes or more
 * than 30 distance codes, found where HLIT or HDIST ends. */
static void test_corrupt_counts(void) {
    static const uint32_t hlit[] = { 30, 31 }; /* 287 and 288 */
    for (size_t i = 0; i < 2; i++) {
        stream *w = new_stream();
        put_bits(w, 0, 3); /* a stored block first, of no bytes */
        put_bytes(w, "\x00\x00\xff\xff", 4);
        put_bits(w, 1, 1);
        put_bits(w, 2, 2);
        put_bits(w, hlit[i], 5); /* wrong: HLIT past 29 */
        uint64_t at = field_end(w);
        put_bits(w, 0, 5);
        put_bits(w, 0, 64);
        CHECK_CORRUPT("HLIT past 29", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
    }
    static const uint32_t hdist[] = { 30, 31 }; /* 31 and 32 */
    for (size_t i = 0; i < 2; i++) {
        stream *w = new_stream();
        put_bits(w, 1, 1);
        put_bits(w, 2, 2);
        put_bits(w, 29, 5); /* 286, the most */
        put_bits(w, hdist[i], 5); /* wrong: HDIST past 29 */
        uint64_t at = field_end(w);
        put_bits(w, 0, 64);
        CHECK_CORRUPT("HDIST past 29", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
    }
}

/* Block type 3, found where its second bit ends: at the first byte, and
 * after a block of literals. */
static void test_corrupt_block_type(void) {
    stream *w = new_stream();
    put_bits(w, 1, 1);
    put_bits(w, 3, 2); /* wrong: BTYPE 11 */
    CHECK_CORRUPT("block type 3 first", LPK_INFLATE_RAW, w->bytes, stream_size(w), field_end(w));

    huffman literals, distances;
    fixed_codes(&literals, &distances);
    w = new_stream();
    put_bits(w, 0, 1);
    put_bits(w, 1, 2);
    for (int i = 0; i < 20; i++) put_literal(w, &literals, (uint8_t)('a' + i));
    put_symbol(w, &literals, 256);
    put_bits(w, 0, 1);
    put_bits(w, 3, 2); /* wrong: BTYPE 11 */
    uint64_t at = field_end(w);
    put_bits(w, 0, 16);
    CHECK_CORRUPT("block type 3 after a fixed block", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
}

/* Code-length repeats: 16 with no length before it, and 16, 17 and 18
 * that run past the last length, each found where its extra bits end. */
static void test_corrupt_repeats(void) {
    uint8_t lit[257] = { 0 }, dist[1] = { 0 };
    lit[256] = 1;

    static const length_step first[] = { { 16, 0 } };
    stream *w = new_stream();
    put_dynamic(w, true, lit, 257, dist, 1, usual_length_code, first, 1, NULL, NULL);
    uint64_t at = field_end(w);
    put_bits(w, 0, 64);
    CHECK_CORRUPT("a repeat of the length before, first", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* 258 lengths: 256 zeros, a 1, then 16 repeats it 3 times. */
    static const length_step past16[] = { { 18, 127 }, { 18, 107 }, { 1, 0 }, { 16, 0 } };
    w = new_stream();
    put_dynamic(w, true, lit, 257, dist, 1, usual_length_code, past16, 4, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 64);
    CHECK_CORRUPT("a repeat of the length before past the end", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* 256 zeros, a 1, then 17 of 3 zeros past 258. */
    static const length_step past17[] = { { 18, 127 }, { 18, 107 }, { 1, 0 }, { 17, 0 } };
    w = new_stream();
    put_dynamic(w, true, lit, 257, dist, 1, usual_length_code, past17, 4, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 64);
    CHECK_CORRUPT("a repeat of zeros (17) past the end", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* 138 zeros twice: 276 past 258. */
    static const length_step past18[] = { { 18, 127 }, { 18, 127 } };
    w = new_stream();
    put_dynamic(w, true, lit, 257, dist, 1, usual_length_code, past18, 2, NULL, NULL);
    at = field_end(w);
    put_bits(w, 0, 64);
    CHECK_CORRUPT("a repeat of zeros (18) past the end", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
}

/* Codes DEFLATE does not define: literal/length 286 and 287 and distance
 * 30 and 31, which the fixed codes have codes for, found where the code
 * ends. */
static void test_corrupt_undefined_codes(void) {
    huffman literals, distances;
    fixed_codes(&literals, &distances);
    for (uint32_t symbol = 286; symbol <= 287; symbol++) {
        stream *w = new_stream();
        put_bits(w, 1, 1);
        put_bits(w, 1, 2);
        put_literal(w, &literals, 'a');
        put_symbol(w, &literals, symbol); /* wrong: no such length */
        uint64_t at = field_end(w);
        put_symbol(w, &literals, 256);
        CHECK_CORRUPT("literal/length code 286 or 287", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
    }
    for (uint32_t symbol = 30; symbol <= 31; symbol++) {
        stream *w = new_stream();
        put_bits(w, 1, 1);
        put_bits(w, 1, 2);
        put_literal(w, &literals, 'a');
        put_symbol(w, &literals, 257);
        put_symbol(w, &distances, symbol); /* wrong: no such distance */
        uint64_t at = field_end(w);
        put_symbol(w, &literals, 256);
        CHECK_CORRUPT("distance code 30 or 31", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
    }
}

/*
 * Distances that reach before the start of the output, found where the
 * distance's extra bits end: past a block's output, one past the output
 * of a stored block and a match, and in gzip past the start of its
 * member, though the member before left output in the window.
 */
static void test_corrupt_distance_too_far(void) {
    huffman literals, distances;
    fixed_codes(&literals, &distances);

    stream *w = new_stream();
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    put_literal(w, &literals, 'a');
    put_literal(w, &literals, 'b');
    put_match(w, &literals, &distances, 3, 2);
    put_match(w, &literals, &distances, 4, 6); /* wrong: 5 bytes out so far */
    uint64_t at = field_end(w);
    put_symbol(w, &literals, 256);
    CHECK_CORRUPT("a distance past the output", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* 1000 bytes stored, then a distance of 1001, with extra bits. */
    static uint8_t some[1000];
    lc_bytes_fill(some, 'q', sizeof some);
    w = new_stream();
    put_stored(w, false, some, sizeof some);
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    put_match(w, &literals, &distances, 3, 1000);
    put_match(w, &literals, &distances, 3, 1004); /* wrong: 1003 bytes out */
    at = field_end(w);
    put_symbol(w, &literals, 256);
    CHECK_CORRUPT("a distance one past the output", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);

    /* gzip: a member of "abc", then one whose first match reaches back 1. */
    w = new_stream();
    put_gzip_stored(w, "abc", 3);
    size_t second = stream_size(w);
    put_bytes(w, plain_header, 10);
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    put_match(w, &literals, &distances, 3, 1); /* wrong: the member has no output */
    at = field_end(w);
    put_symbol(w, &literals, 256);
    TEST_ASSERT(at >= second);
    CHECK_CORRUPT("a distance into the member before", LPK_INFLATE_GZIP, w->bytes, stream_size(w), at);
}

/* A stored block whose LEN and NLEN disagree, found at NLEN's last byte. */
static void test_corrupt_stored_lengths(void) {
    stream *w = new_stream();
    put_stored(w, false, "abc", 3);
    put_bits(w, 1, 1);
    put_bits(w, 0, 2);
    put_bytes(w, "\x03\x00\xfc\xfe", 4); /* wrong: NLEN 0xfefc is not ~3 */
    uint64_t at = field_end(w);
    put_bytes(w, "abc", 3);
    CHECK_CORRUPT("a stored block's NLEN", LPK_INFLATE_RAW, w->bytes, stream_size(w), at);
    TEST_ASSERT_EQ(at, (uint64_t)12);
}

/* --- gzip --- */

/* The fixture name with the byte at offset made value. */
static blob changed(const char *name, size_t offset, uint8_t value) {
    blob b = fixture(name);
    if (b.data != NULL && offset < b.size) b.data[offset] = value;
    return b;
}

/* gzip's header: the magic bytes, the method and the reserved flags, each
 * found at its byte; the header CRC, found at its second byte, wrong
 * itself or for a header changed before it. */
static void test_gzip_header(void) {
    blob b = changed("gzip-6.gz", 0, 0x1e);
    TEST_REQUIRE(b.data != NULL);
    CHECK_CORRUPT("ID1 not 31", LPK_INFLATE_GZIP, b.data, b.size, 0);
    b = changed("gzip-6.gz", 1, 0x8c);
    CHECK_CORRUPT("ID2 not 139", LPK_INFLATE_GZIP, b.data, b.size, 1);
    b = changed("gzip-6.gz", 2, 7);
    CHECK_CORRUPT("method 7", LPK_INFLATE_GZIP, b.data, b.size, 2);
    for (uint32_t flag = 0x20; flag <= 0x80; flag <<= 1) {
        b = changed("gzip-6.gz", 3, (uint8_t)flag);
        CHECK_CORRUPT("a reserved flag", LPK_INFLATE_GZIP, b.data, b.size, 3);
    }

    /* gzip-fields.gz: the header CRC is after the extra field, the name
     * and the comment. */
    b = fixture("gzip-fields.gz");
    TEST_REQUIRE(b.data != NULL && b.size > 100);
    TEST_REQUIRE_EQ(b.data[3], (uint8_t)(2 | 4 | 8 | 16));
    size_t at = 10;
    at += 2 + (size_t)(b.data[10] | b.data[11] << 8);
    while (b.data[at] != 0) at++;
    at++;
    while (b.data[at] != 0) at++;
    at++;
    size_t hcrc = at;
    uint32_t crc = lpk_crc32_add(0, b.data, hcrc);
    TEST_ASSERT_EQ((uint32_t)(b.data[hcrc] | b.data[hcrc + 1] << 8), crc & 0xffff);

    b.data[hcrc + 1] ^= 0x10;
    CHECK_CORRUPT("a header CRC", LPK_INFLATE_GZIP, b.data, b.size, hcrc + 1);
    b.data[hcrc + 1] ^= 0x10;
    b.data[20] ^= 1; /* in the extra field */
    CHECK_CORRUPT("a header CRC of a changed extra field", LPK_INFLATE_GZIP, b.data, b.size, hcrc + 1);
    b.data[20] ^= 1;
    b.data[hcrc - 2] ^= 1; /* in the comment */
    CHECK_CORRUPT("a header CRC of a changed comment", LPK_INFLATE_GZIP, b.data, b.size, hcrc + 1);
    b.data[hcrc - 2] ^= 1;
    b.data[4] ^= 1; /* in MTIME */
    CHECK_CORRUPT("a header CRC of a changed time", LPK_INFLATE_GZIP, b.data, b.size, hcrc + 1);
}

/* gzip's trailer: a CRC-32, found at its fourth byte, and a size, at its
 * fourth, each wrong in any of their bytes. */
static void test_gzip_trailer(void) {
    blob b = fixture("gzip-6.gz");
    TEST_REQUIRE(b.data != NULL && b.size > 8);
    for (size_t i = 0; i < 8; i++) {
        size_t at = b.size - 8 + i;
        b.data[at] ^= 0x40;
        CHECK_CORRUPT(i < 4 ? "the CRC-32" : "the size", LPK_INFLATE_GZIP, b.data, b.size,
                      i < 4 ? b.size - 5 : b.size - 1);
        b.data[at] ^= 0x40;
    }
}

/* Input that ends before the stream does, marked as the last: every prefix
 * of a member, and of a raw stream, fails at its end, the offset of the
 * first byte missing. */
static void test_input_ends_early(void) {
    huffman literals, distances;
    fixed_codes(&literals, &distances);
    stream *w = new_stream();
    static const uint8_t header[] = { 31, 139, 8, 8 | 16, 1, 2, 3, 4, 0, 3, 'n', 0, 'c', 'c', 0 };
    put_bytes(w, header, sizeof header);
    size_t from = w->out_size;
    put_stored(w, false, "stored ", 7);
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    for (const char *p = "fixed, fixed"; *p; p++) put_literal(w, &literals, (uint8_t)*p);
    put_match(w, &literals, &distances, 10, 7);
    put_symbol(w, &literals, 256);
    put_trailer(w, w->out + from, w->out_size - from);
    size_t size = stream_size(w);
    CHECK_DECODES("the member whole", LPK_INFLATE_GZIP, w->bytes, size, size, w->out, w->out_size);
    for (size_t cut = 0; cut < size; cut++)
        if (!CHECK_CORRUPT("a member cut short", LPK_INFLATE_GZIP, w->bytes, cut, cut)) break;

    /* The same blocks as raw DEFLATE. */
    w = new_stream();
    put_stored(w, false, "stored ", 7);
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    for (const char *p = "fixed, fixed"; *p; p++) put_literal(w, &literals, (uint8_t)*p);
    put_match(w, &literals, &distances, 10, 7);
    put_symbol(w, &literals, 256);
    size = stream_size(w);
    for (size_t cut = 0; cut < size; cut++)
        if (!CHECK_CORRUPT("a raw stream cut short", LPK_INFLATE_RAW, w->bytes, cut, cut)) break;

    /* A fixture, cut in its first and last 40 bytes and every 997 between. */
    blob b = fixture("gzip-9.gz");
    TEST_REQUIRE(b.data != NULL);
    for (size_t cut = 0; cut < b.size; cut += cut < 40 || cut + 40 >= b.size ? 1 : 997) {
        decoding d = decode(&state, LPK_INFLATE_GZIP, b.data, cut, cut + 1, room, sizeof room, sizeof room, NULL);
        if (d.broken) break;
        if (d.result.error != LC_ERR_BADMSG || state.error_offset != cut) {
            _test_fail_start(__FILE__, __LINE__, "gzip-9.gz cut short fails at its end, cut at ");
            lc_print_unsigned(TEST_FD, cut);
            _test_print_text("\n");
            break;
        }
    }
}

/* Members one after another decode as one stream, zeros after the last
 * are skipped, and any other byte after a member is an error. */
static void test_gzip_members_and_what_follows(void) {
    blob one = fixture("gzip-1.gz"), nine = fixture("gzip-9.gz"), fields = fixture("gzip-fields.gz");
    blob named = fixture("gzip-named.gz"), original = fixture("original.bin");
    TEST_REQUIRE(one.data && nine.data && fields.data && named.data && original.data);
    size_t total = one.size + nine.size + fields.size + named.size;
    lc_result_ptr space = lc_heap_allocate(total + 64);
    lc_result_ptr out = lc_heap_allocate(4 * original.size);
    TEST_REQUIRE(space.error == 0 && out.error == 0);
    uint8_t *joined = space.value, *want = out.value;
    lc_bytes_copy(joined, one.data, one.size);
    lc_bytes_copy(joined + one.size, nine.data, nine.size);
    lc_bytes_copy(joined + one.size + nine.size, fields.data, fields.size);
    lc_bytes_copy(joined + one.size + nine.size + fields.size, named.data, named.size);
    for (int i = 0; i < 4; i++) lc_bytes_copy(want + i * original.size, original.data, original.size);
    static uint8_t big[4 * 45056];
    TEST_REQUIRE(sizeof big >= 4 * original.size);
    check_decodes_into(__FILE__, __LINE__, "four members", LPK_INFLATE_GZIP, joined, total, total, want,
                       4 * original.size, big, 4 * original.size);

    /* Zeros after them: consumed, and the stream is whole. */
    lc_bytes_fill(joined + total, 0, 64);
    check_decodes_into(__FILE__, __LINE__, "four members and 64 zeros", LPK_INFLATE_GZIP, joined, total + 64,
                       total + 64, want, 4 * original.size, big, 4 * original.size);

    stream *w = new_stream();
    put_gzip_stored(w, "first ", 6);
    put_gzip_stored(w, "second", 6);
    size_t two = stream_size(w);
    CHECK_DECODES("two members", LPK_INFLATE_GZIP, w->bytes, two, two, w->out, 12);
    put_bytes(w, "\0", 1);
    CHECK_DECODES("two members and a zero", LPK_INFLATE_GZIP, w->bytes, two + 1, two + 1, w->out, 12);

    w->bytes[two] = 'x'; /* wrong: neither a zero nor a member */
    CHECK_CORRUPT("a byte after the last member", LPK_INFLATE_GZIP, w->bytes, two + 1, two);
    w->bytes[two] = 31;
    w->bytes[two + 1] = 0; /* wrong: 31 then not 139 */
    CHECK_CORRUPT("31 and not 139 after a member", LPK_INFLATE_GZIP, w->bytes, two + 2, two + 1);
    w->bytes[two] = 31;
    CHECK_CORRUPT("31 alone after a member", LPK_INFLATE_GZIP, w->bytes, two + 1, two + 1);
    w->bytes[two] = 0;
    w->bytes[two + 1] = 0;
    w->bytes[two + 2] = 7; /* wrong: not a zero after a zero */
    CHECK_CORRUPT("a byte after zeros", LPK_INFLATE_GZIP, w->bytes, two + 3, two + 2);
    /* A member after zeros is not one: zeros end the stream. */
    lc_bytes_copy(w->bytes + two + 2, w->bytes, two);
    CHECK_CORRUPT("a member after zeros", LPK_INFLATE_GZIP, w->bytes, two + 2 + two, two + 2);
}

/* Raw DEFLATE ends with its last block: what follows is not consumed, and
 * the input consumed ends at the byte that holds the block's last bit, in
 * whatever pieces it came. */
static void test_raw_stream_ends_where_its_bits_do(void) {
    huffman literals, distances;
    fixed_codes(&literals, &distances);
    for (uint32_t extra = 0; extra < 8; extra++) {
        stream *w = new_stream();
        put_bits(w, 1, 1);
        put_bits(w, 1, 2);
        for (uint32_t i = 0; i < extra + 2; i++) put_literal(w, &literals, (uint8_t)('a' + i));
        put_symbol(w, &literals, 256);
        size_t size = stream_size(w);
        uint8_t trail[24];
        lc_bytes_fill(trail, 0xa5, sizeof trail);
        lc_bytes_copy(w->bytes + size, trail, sizeof trail);
        CHECK_DECODES("a raw stream and 24 bytes after it", LPK_INFLATE_RAW, w->bytes, size + sizeof trail,
                      size, w->out, w->out_size);
    }
}

/*
 * A fixture with 100 bytes after it, the fast loop's last loads past its
 * end: the four ways, then in pieces of random sizes, of input up to 4000
 * bytes and room up to 600 or 50, so that steps stop in the fast loop for
 * want of room and the stream ends in a step after. The input consumed is
 * the fixture's every way.
 */
static void check_raw_fixture_ends(const char *name, uint64_t random) {
    blob original = fixture("original.bin"), b = fixture(name);
    TEST_REQUIRE(original.data != NULL && original.size == 45056 && b.data != NULL);
    static uint8_t out[45056];
    lc_result_ptr space = lc_heap_allocate(b.size + 100);
    TEST_REQUIRE(space.error == 0);
    uint8_t *in = space.value;
    lc_bytes_copy(in, b.data, b.size);
    lc_bytes_fill(in + b.size, 0xff, 100);
    check_decodes_into(__FILE__, __LINE__, name, LPK_INFLATE_RAW, in, b.size + 100, b.size, original.data,
                       original.size, out, sizeof out);
    for (int round = 0; round < 30; round++) {
        decoding d = decode(&state, LPK_INFLATE_RAW, in, b.size + 100, 4000, out, sizeof out,
                            round < 15 ? 600 : 50, &random);
        if (d.broken) break;
        bool ok = d.result.error == 0 && d.result.value == LPK_DONE && d.consumed == b.size &&
                  d.produced == original.size && lc_bytes_compare(out, original.data, original.size) == 0;
        if (!ok) {
            _test_fail_start(__FILE__, __LINE__, name);
            _test_print_text(" and 100 bytes, in pieces of random sizes: consumed ");
            lc_print_unsigned(TEST_FD, d.consumed);
            _test_print_text(" of ");
            lc_print_unsigned(TEST_FD, b.size);
            _test_print_text(", produced ");
            lc_print_unsigned(TEST_FD, d.produced);
            _test_print_text(": ");
            _test_print_text(d.result.error ? lc_error_name(d.result.error)
                             : d.result.value == LPK_DONE ? "done" : "not done");
            _test_print_text("\n");
            break;
        }
    }
    lc_heap_free(in);
}

static void test_zlib_fixed_ends_where_its_bits_do(void) { check_raw_fixture_ends("zlib-fixed.deflate", 7); }
static void test_zlib_huffman_ends_where_its_bits_do(void) { check_raw_fixture_ends("zlib-huffman.deflate", 8); }
static void test_zlib_filtered_ends_where_its_bits_do(void) { check_raw_fixture_ends("zlib-filtered.deflate", 9); }

/* --- The state --- */

/* After an error or the end, a step returns the same and reads or writes
 * no byte of its buffers: they are pages no byte may be touched in. */
static void test_after_the_end_and_an_error(void) {
    uint8_t *nothing = no_access_page();
    TEST_REQUIRE(nothing != NULL);
    stream *w = new_stream();
    put_stored(w, true, "abc", 3);
    size_t consumed = 0, produced = 0;
    start(&state, LPK_INFLATE_RAW);
    lc_result r = lpk_inflate_step(&state, w->bytes, stream_size(w), true, room, sizeof room, &consumed, &produced);
    TEST_REQUIRE(r.error == 0 && r.value == LPK_DONE);
    for (int i = 0; i < 3; i++) {
        r = lpk_inflate_step(&state, nothing, 100, i & 1, nothing, 100, &consumed, &produced);
        TEST_ASSERT(r.error == 0 && r.value == LPK_DONE);
        TEST_ASSERT_EQ(consumed, (size_t)0);
        TEST_ASSERT_EQ(produced, (size_t)0);
    }
    TEST_ASSERT_EQ(state.input_total, (uint64_t)stream_size(w));
    TEST_ASSERT_EQ(state.output_total, (uint64_t)3);

    start(&state, LPK_INFLATE_GZIP);
    r = lpk_inflate_step(&state, "\x1f\x8c", 2, false, room, sizeof room, &consumed, &produced);
    TEST_REQUIRE_EQ(r.error, LC_ERR_BADMSG);
    TEST_ASSERT_EQ(state.error_offset, (uint64_t)1);
    for (int i = 0; i < 3; i++) {
        r = lpk_inflate_step(&state, nothing, 100, i & 1, nothing, 100, &consumed, &produced);
        TEST_ASSERT_EQ(r.error, LC_ERR_BADMSG);
        TEST_ASSERT_EQ(consumed, (size_t)0);
        TEST_ASSERT_EQ(produced, (size_t)0);
        TEST_ASSERT_EQ(state.error_offset, (uint64_t)1);
    }
}

/* The steps of one decoding, given one at a time: the contract they are
 * held to, the input consumed and the output produced. */
typedef struct {
    stream_contract contract;
    size_t at;
    size_t made;
} one_by_one;

/* Begin format in state, with no limit and every member of gzip, for
 * steps given one at a time. */
static one_by_one begin(lpk_inflate_format format) {
    start(&state, format);
    return (one_by_one){ .contract = { .max_output = LPK_UNLIMITED, .takes_all = format == LPK_INFLATE_GZIP } };
}

/* What a step said, for a FAIL line. */
static const char *said(lc_result r) {
    if (r.error != 0) return lc_error_name(r.error);
    return r.value == LPK_NEEDS_INPUT ? "LPK_NEEDS_INPUT"
           : r.value == LPK_NEEDS_ROOM ? "LPK_NEEDS_ROOM"
           : r.value == LPK_DONE      ? "LPK_DONE"
                                      : "no status";
}

/* What step_says takes for any lpk_status: no error. */
#define ANY_STATUS 0

/*
 * The next step of t: n bytes at in, marked last or not, into space bytes
 * at out. It is held to stream.h's contract, which takes the end of the
 * input from the first mark, and must say want: an lpk_status, any of them
 * for ANY_STATUS, or for want below 0 the error -want. Returns whether
 * both held, after a FAIL line that says what did not.
 */
static bool step_says(const char *file, int line, const char *what, one_by_one *t, const uint8_t *in, size_t n,
                      bool last, uint8_t *out, size_t space, int64_t want) {
    stream_step did = take_step(&state, in, n, last, out, space);
    const char *broken = stream_contract_check(&t->contract, &did);
    t->at += did.consumed;
    t->made += did.produced;
    bool right = want < 0 ? did.result.error == -want
                 : did.result.error == 0 && (want == ANY_STATUS || did.result.value == want);
    if (broken == NULL && right) return true;
    _test_fail_start(file, line, what);
    _test_print_text(": ");
    if (broken != NULL) {
        _test_print_text(broken);
    } else {
        _test_print_text(said(did.result));
        _test_print_text(", not ");
        _test_print_text(want < 0 ? lc_error_name((int32_t)-want) : want == ANY_STATUS ? "a status"
                                                                    : said(lc_ok(want)));
    }
    _test_print_text("\n");
    return false;
}

#define STEP_SAYS(what, t, in, n, last, out, space, want) \
    step_says(__FILE__, __LINE__, (what), (t), (in), (n), (last), (out), (space), (want))

/*
 * A step of t that would move the end of the input its first mark put: n
 * bytes at in, marked last or not, into space bytes at out. It fails with
 * LC_ERR_INVAL before it reads or writes a byte: it consumes and produces
 * nothing, the totals stay as they were and error_offset 0, as the
 * contract checks, and when room_seen, out is as it was. The state has
 * then failed: a step of the input left up to the end, at rest, marked,
 * which would have been right, says the same and does nothing. Returns
 * whether all held.
 */
static bool check_moves_the_end(const char *file, int line, const char *what, one_by_one *t, const uint8_t *in,
                                size_t n, bool last, uint8_t *out, size_t space, bool room_seen,
                                const uint8_t *rest) {
    if (room_seen) lc_bytes_fill(out, 0xa5, space);
    if (!step_says(file, line, what, t, in, n, last, out, space, -LC_ERR_INVAL)) return false;
    for (size_t i = 0; room_seen && i < space; i++) {
        if (out[i] != 0xa5) {
            _test_fail_start(file, line, what);
            _test_print_text(": LC_ERR_INVAL, and the step wrote to its room\n");
            return false;
        }
    }
    stream_step again = take_step(&state, rest, (size_t)(t->contract.end - t->at), true, out, space);
    const char *broken = stream_contract_check_after_end(&t->contract, &again);
    if (broken == NULL) return true;
    _test_fail_start(file, line, what);
    _test_print_text(": then the rest, marked: ");
    _test_print_text(broken);
    _test_print_text("\n");
    return false;
}

#define CHECK_MOVES_THE_END(what, t, in, n, last, out, space, room_seen, rest) \
    check_moves_the_end(__FILE__, __LINE__, (what), (t), (in), (n), (last), (out), (space), (room_seen), (rest))

/*
 * The first mark says where the stream's input ends, for the steps after
 * its own. They take the rest of the input up to there, in pieces of any
 * size, marked again only where a piece reaches it, and nothing past it.
 *
 * A fixture given whole and marked, into room for 100 bytes, needs room;
 * the rest given a byte at a time, not marked, then needs input until its
 * last byte, and ends with it. Cut short by 3 bytes, the same fails at its
 * end, where the mark said the input ends, with no further mark.
 *
 * The fixture but its trailer, marked, into room for 100 bytes, needs
 * room. Then a step that would move the end fails with LC_ERR_INVAL, and
 * fails the stream, reading and writing nothing: the rest and a byte
 * more, marked or not; the rest but a byte, marked; no input, marked, NULL
 * or not. Each is given its own input and room, then input and room in
 * pages that no byte of may be touched. Steps that keep to the end go on
 * decoding: no input, not marked, NULL or not; then the rest in pieces of
 * 1000 bytes, which need input, and the last of them, marked again, fails
 * where the trailer was cut, at the end.
 *
 * A raw stream of 4 bytes, a literal of 9 bits, a match of 258 bytes and
 * the end of its block, whose code is in the byte that ends the match's,
 * is all consumed by a step into a byte of room. Steps of no input, NULL
 * or not, then mark the end where the input consumed is, and mark it
 * again, and the stream ends with the last; a step of a byte more fails,
 * marked or not. A mark with no input of a fixture all consumed, not
 * marked, ends it.
 */
static void test_last_input_marks_where_the_input_ends(void) {
    blob b = fixture("gzip-6.gz");
    TEST_REQUIRE(b.data != NULL);
    for (size_t cut = 0; cut <= 3; cut += 3) {
        size_t size = b.size - cut, consumed = 0, produced = 0, at = 0, made = 0;
        start(&state, LPK_INFLATE_GZIP);
        lc_result r = lpk_inflate_step(&state, b.data, size, true, room, 100, &consumed, &produced);
        TEST_REQUIRE(r.error == 0 && r.value == LPK_NEEDS_ROOM);
        TEST_ASSERT(consumed < size);
        at += consumed;
        made += produced;
        while (at < size) {
            r = lpk_inflate_step(&state, b.data + at, 1, false, room + made, sizeof room - made, &consumed,
                                &produced);
            at += consumed;
            made += produced;
            if (r.error != 0 || r.value != LPK_NEEDS_INPUT) break;
        }
        TEST_ASSERT_EQ(at, size);
        if (cut == 0) {
            TEST_ASSERT(r.error == 0 && r.value == LPK_DONE);
            TEST_ASSERT_EQ(made, (size_t)45056);
        } else {
            TEST_ASSERT_EQ(r.error, LC_ERR_BADMSG);
            TEST_ASSERT_EQ(state.error_offset, (uint64_t)size);
        }
    }

    /* The fixture but its trailer, marked; then each step that would move
     * the end, with input and room of its own, and if that held, with
     * input and room that may not be touched. */
    static const char *const moves[] = {
        "the rest and a byte more, not marked", "the rest and a byte more, marked",
        "the rest but a byte, marked", "no input, marked", "no input, NULL, marked",
    };
    size_t end = b.size - 8;
    uint8_t *untouchable_in = no_access(b.size), *untouchable_out = no_access(100);
    TEST_REQUIRE(untouchable_in != NULL && untouchable_out != NULL);
    for (size_t kind = 0; kind < sizeof moves / sizeof moves[0]; kind++) {
        for (int own = 1; own >= 0; own--) {
            one_by_one t = begin(LPK_INFLATE_GZIP);
            TEST_REQUIRE(STEP_SAYS("the fixture but its trailer, marked", &t, b.data, end, true, room, 100,
                                   LPK_NEEDS_ROOM));
            size_t left = end - t.at;
            TEST_REQUIRE(left > 1);
            size_t n = kind < 2 ? left + 1 : kind == 2 ? left - 1 : 0;
            const uint8_t *in = kind == 4 ? NULL : own ? b.data + t.at : untouchable_in;
            uint8_t *out = own ? room + t.made : untouchable_out;
            if (!CHECK_MOVES_THE_END(moves[kind], &t, in, n, kind != 0, out, 100, own,
                                     own ? b.data + t.at : untouchable_in))
                break;
        }
    }

    /* Steps that keep to the end. */
    one_by_one t = begin(LPK_INFLATE_GZIP);
    TEST_REQUIRE(STEP_SAYS("the fixture but its trailer, marked", &t, b.data, end, true, room, 100,
                           LPK_NEEDS_ROOM));
    TEST_ASSERT(STEP_SAYS("no input, not marked", &t, b.data + t.at, 0, false, room + t.made, 100, ANY_STATUS));
    TEST_ASSERT(STEP_SAYS("no input, NULL, not marked", &t, NULL, 0, false, room + t.made, 100, ANY_STATUS));
    while (t.at < end) {
        size_t n = end - t.at < 1000 ? end - t.at : 1000;
        bool last = t.at + n == end;
        if (!STEP_SAYS("the rest in pieces of 1000 bytes, the last marked again", &t, b.data + t.at, n, last,
                       room + t.made, sizeof room - t.made, last ? -LC_ERR_BADMSG : LPK_NEEDS_INPUT))
            break;
    }
    TEST_ASSERT_EQ(t.at, end);
    TEST_ASSERT_EQ(state.error_offset, (uint64_t)end);

    /* The raw stream of 4 bytes, all consumed, its end marked by steps of
     * no input. */
    huffman literals, distances;
    fixed_codes(&literals, &distances);
    stream *w = new_stream();
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    put_literal(w, &literals, 0xf0);
    put_match(w, &literals, &distances, 258, 1);
    put_symbol(w, &literals, 256);
    TEST_REQUIRE_EQ(stream_size(w), (size_t)4);
    t = begin(LPK_INFLATE_RAW);
    TEST_REQUIRE(STEP_SAYS("4 bytes into a byte of room", &t, w->bytes, 4, false, room, 1, LPK_NEEDS_ROOM));
    TEST_REQUIRE_EQ(t.at, (size_t)4);
    TEST_ASSERT(STEP_SAYS("no input, NULL, marked", &t, NULL, 0, true, room + t.made, 10, LPK_NEEDS_ROOM));
    TEST_ASSERT(STEP_SAYS("no input, marked again", &t, w->bytes + 4, 0, true, room + t.made, 10, LPK_NEEDS_ROOM));
    TEST_ASSERT(STEP_SAYS("no input, NULL, not marked", &t, NULL, 0, false, room + t.made, 10, LPK_NEEDS_ROOM));
    TEST_ASSERT(STEP_SAYS("no input, NULL, marked again, into the room left", &t, NULL, 0, true, room + t.made,
                          sizeof room - t.made, LPK_DONE));
    TEST_ASSERT_EQ(t.made, w->out_size);
    TEST_ASSERT(t.made == 259 && lc_bytes_compare(room, w->out, t.made) == 0);
    for (int last = 0; last < 2; last++) {
        for (int own = 1; own >= 0; own--) {
            t = begin(LPK_INFLATE_RAW);
            TEST_REQUIRE(STEP_SAYS("4 bytes into a byte of room", &t, w->bytes, 4, false, room, 1, LPK_NEEDS_ROOM));
            TEST_REQUIRE(STEP_SAYS("no input, NULL, marked", &t, NULL, 0, true, room + t.made, 10, LPK_NEEDS_ROOM));
            if (!CHECK_MOVES_THE_END(last ? "a byte more, marked" : "a byte more, not marked", &t,
                                     own ? w->bytes + 4 : untouchable_in, 1, last,
                                     own ? room + t.made : untouchable_out, 10, own, NULL))
                break;
        }
    }

    /* A mark with no input puts the end where the input consumed is. */
    t = begin(LPK_INFLATE_GZIP);
    TEST_REQUIRE(STEP_SAYS("the fixture, not marked", &t, b.data, b.size, false, room, sizeof room,
                           LPK_NEEDS_INPUT));
    TEST_REQUIRE_EQ(t.at, b.size);
    TEST_ASSERT(STEP_SAYS("no input, NULL, not marked", &t, NULL, 0, false, room, sizeof room, LPK_NEEDS_INPUT));
    TEST_ASSERT(STEP_SAYS("no input, NULL, marked", &t, NULL, 0, true, room, sizeof room, LPK_DONE));
}

/* A format lpk_inflate_start does not know makes every step fail with
 * LC_ERR_INVAL, touching nothing. */
static void test_unknown_format(void) {
    uint8_t *nothing = no_access_page();
    TEST_REQUIRE(nothing != NULL);
    static const int formats[] = { 0, 3, -1, 1000 };
    for (size_t i = 0; i < sizeof formats / sizeof formats[0]; i++) {
        start(&state, (lpk_inflate_format)formats[i]);
        size_t consumed = 1, produced = 1;
        lc_result r = lpk_inflate_step(&state, nothing, 10, true, nothing, 10, &consumed, &produced);
        TEST_ASSERT_EQ(r.error, LC_ERR_INVAL);
        TEST_ASSERT_EQ(consumed, (size_t)0);
        TEST_ASSERT_EQ(produced, (size_t)0);
    }
}

/*
 * A step that can make no progress returns at once: after each byte of a
 * fixture fed one at a time into one byte of room, a step with no input
 * and no room uses up the bits it holds, as far as they go, and a second
 * then changes nothing in the state and says the same.
 */
static void test_step_with_nothing_to_do(void) {
    blob b = fixture("gzip-6.gz");
    TEST_REQUIRE(b.data != NULL);
    static lpk_inflate_state before;
    size_t at = 0, made = 0, fields = __builtin_offsetof(lpk_inflate_state, literal_first);
    start(&state, LPK_INFLATE_GZIP);
    size_t unchanged_failures = 0;
    for (size_t steps = 0; steps < 4 * b.size + 100000; steps++) {
        size_t n = at < b.size ? 1 : 0, consumed = 0, produced = 0;
        uint8_t byte;
        lc_result r = lpk_inflate_step(&state, b.data + at, n, at + n == b.size, &byte, 1, &consumed, &produced);
        TEST_REQUIRE_EQ(r.error, 0);
        at += consumed;
        made += produced;
        if (r.value == LPK_DONE) break;
        lc_result first = lpk_inflate_step(&state, NULL, 0, false, NULL, 0, &consumed, &produced);
        TEST_REQUIRE_EQ(first.error, 0);
        TEST_REQUIRE_EQ(consumed + produced, (size_t)0);
        /* The fields every step, the whole state every 997th. */
        size_t compare = steps % 997 == 0 ? sizeof state : fields;
        lc_bytes_copy(&before, &state, compare);
        lc_result second = lpk_inflate_step(&state, NULL, 0, false, NULL, 0, &consumed, &produced);
        TEST_REQUIRE_EQ(second.error, 0);
        TEST_ASSERT_EQ(second.value, first.value);
        TEST_REQUIRE_EQ(consumed + produced, (size_t)0);
        if (lc_bytes_compare(&before, &state, compare) != 0 && unchanged_failures++ == 0) {
            _test_fail_start(__FILE__, __LINE__, "a second step with nothing changed the state, at byte ");
            lc_print_unsigned(TEST_FD, at);
            _test_print_text("\n");
        }
    }
    TEST_ASSERT_EQ(at, b.size);
    TEST_ASSERT_EQ(made, (size_t)45056);
    TEST_ASSERT_EQ(unchanged_failures, (size_t)0);
}

/*
 * gzip's size is modulo 2^32: a member whose output crosses 2^32 bytes
 * has a size in its trailer of what is left past it. The state is set as
 * if 2^32 - 2 bytes had come before, with a CRC-32 that they would have,
 * after the header, and the last 5 bytes are a stored block.
 */
static void test_gzip_size_modulo_2_32(void) {
    static const uint32_t sizes[] = { 3, 5, 4 }; /* right, without the wrap, one off */
    for (size_t i = 0; i < 3; i++) {
        stream *w = new_stream();
        put_bytes(w, plain_header, 10);
        put_stored(w, true, "hello", 5);
        uint32_t crc = lpk_crc32_add(0x12345678, "hello", 5);
        uint8_t trailer[8] = {
            (uint8_t)crc, (uint8_t)(crc >> 8), (uint8_t)(crc >> 16), (uint8_t)(crc >> 24),
            (uint8_t)sizes[i], (uint8_t)(sizes[i] >> 8), (uint8_t)(sizes[i] >> 16), (uint8_t)(sizes[i] >> 24),
        };
        put_bytes(w, trailer, 8);
        size_t consumed = 0, produced = 0;
        start(&state, LPK_INFLATE_GZIP);
        lc_result r = lpk_inflate_step(&state, w->bytes, 10, false, room, sizeof room, &consumed, &produced);
        TEST_REQUIRE(r.error == 0 && r.value == LPK_NEEDS_INPUT && consumed == 10);
        uint64_t before = ((uint64_t)1 << 32) - 2;
        state.member_output = before;
        state.output_total = before;
        state.crc = 0x12345678;
        r = lpk_inflate_step(&state, w->bytes + 10, stream_size(w) - 10, true, room, sizeof room, &consumed,
                            &produced);
        TEST_ASSERT_EQ(produced, (size_t)5);
        TEST_ASSERT_EQ(state.output_total, before + 5);
        if (i == 0) {
            TEST_ASSERT(r.error == 0 && r.value == LPK_DONE);
        } else {
            TEST_ASSERT_EQ(r.error, LC_ERR_BADMSG);
            TEST_ASSERT_EQ(state.error_offset, (uint64_t)stream_size(w) - 1);
        }
    }
}

/* --- The options --- */

/*
 * The in_size bytes at in, as options say, of which want_size bytes come
 * and more would, fail with LC_ERR_FBIG at offset after max_output bytes,
 * those at want: in pieces of in_piece bytes into room of out_piece at a
 * time. The room goes on past the limit, and no byte of it there is
 * written.
 */
static bool check_stops_at_limit(const char *file, int line, const char *what, const lpk_inflate_options *options,
                                 const uint8_t *in, size_t in_size, size_t in_piece, size_t out_piece,
                                 const uint8_t *want, uint64_t offset) {
    size_t limit = (size_t)options->max_output, past = sizeof room - limit < 600 ? sizeof room - limit : 600;
    lc_bytes_fill(room + limit, 0xa5, past);
    decoding d = decode_with(&state, options, in, in_size, in_piece, room, sizeof room, out_piece, NULL);
    if (d.broken) return false;
    bool untouched = true;
    for (size_t i = 0; i < past; i++) untouched = untouched && room[limit + i] == 0xa5;
    if (d.result.error == LC_ERR_FBIG && d.produced == limit && state.error_offset == offset && untouched &&
        lc_bytes_compare(room, want, limit) == 0)
        return true;
    _test_fail_start(file, line, "stops at its limit: ");
    _test_print_text(what);
    _test_print_text(", limit ");
    lc_print_unsigned(TEST_FD, limit);
    _test_print_text(", pieces of ");
    lc_print_unsigned(TEST_FD, in_piece);
    _test_print_text(", room of ");
    lc_print_unsigned(TEST_FD, out_piece);
    _test_print_text(": ");
    _test_print_text(d.result.error ? lc_error_name(d.result.error) : d.full ? "out of room" : "done");
    _test_print_text(", produced ");
    lc_print_unsigned(TEST_FD, d.produced);
    _test_print_text(", at ");
    lc_print_unsigned(TEST_FD, state.error_offset);
    _test_print_text(", not ");
    lc_print_unsigned(TEST_FD, offset);
    _test_print_text(untouched ? "\n" : ", and wrote past the limit\n");
    return false;
}

/*
 * The stream w, with every limit from 0 to a byte more than it gives, in
 * pieces of every size, into all the room and into 1, 2 and 7 bytes at a
 * time: one that is too low stops it where w says the byte past it comes
 * from, and any other changes nothing.
 */
static void check_every_limit(const char *what, lpk_inflate_format format, const stream *w) {
    static const size_t rooms[] = { sizeof room, 1, 2, 7 };
    size_t size = stream_size(w);
    for (size_t limit = 0; limit <= w->out_size + 1; limit++) {
        lpk_inflate_options options = { .format = format, .max_output = limit };
        for (size_t piece = 1; piece <= size; piece++) {
            for (size_t i = 0; i < sizeof rooms / sizeof rooms[0]; i++) {
                if (limit < w->out_size) {
                    if (!check_stops_at_limit(__FILE__, __LINE__, what, &options, w->bytes, size, piece, rooms[i],
                                              w->out, w->ends[limit]))
                        return;
                    continue;
                }
                decoding d = decode_with(&state, &options, w->bytes, size, piece, room, sizeof room, rooms[i], NULL);
                if (d.broken) return;
                if (d.result.error != 0 || d.result.value != LPK_DONE || d.consumed != size ||
                    d.produced != w->out_size || lc_bytes_compare(room, w->out, w->out_size) != 0) {
                    _test_fail_start(__FILE__, __LINE__, "decodes within its limit: ");
                    _test_print_text(what);
                    _test_print_text(", limit ");
                    lc_print_unsigned(TEST_FD, limit);
                    _test_print_text("\n");
                    return;
                }
            }
        }
    }
}

/* Options left at zero: no format decodes nothing, and no limit allows no
 * byte, though a stream that gives none is whole. */
static void test_options_left_at_zero(void) {
    uint8_t *nothing = no_access_page();
    TEST_REQUIRE(nothing != NULL);
    lpk_inflate_options options = { 0 };
    size_t consumed = 1, produced = 1;
    dirty(&state);
    lpk_inflate_start(&state, &options);
    lc_result r = lpk_inflate_step(&state, nothing, 10, true, nothing, 10, &consumed, &produced);
    TEST_ASSERT_EQ(r.error, LC_ERR_INVAL);
    TEST_ASSERT_EQ(consumed + produced, (size_t)0);

    /* Only the format given: the room is not touched, as it all lies past
     * the limit. */
    stream *w = new_stream();
    put_stored(w, true, "abc", 3);
    options.format = LPK_INFLATE_RAW;
    dirty(&state);
    lpk_inflate_start(&state, &options);
    r = lpk_inflate_step(&state, w->bytes, stream_size(w), true, nothing, 10, &consumed, &produced);
    TEST_ASSERT_EQ(r.error, LC_ERR_FBIG);
    TEST_ASSERT_EQ(produced, (size_t)0);
    TEST_ASSERT_EQ(state.error_offset, (uint64_t)5);

    w = new_stream();
    put_stored(w, true, "", 0);
    check_decodes_with(__FILE__, __LINE__, "no output, with a limit of 0", &options, w->bytes, stream_size(w),
                       stream_size(w), w->out, 0, room, sizeof room);
}

/* A limit on stored bytes, literals and matches, in raw DEFLATE, and on
 * the members of gzip together. */
static void test_every_limit(void) {
    huffman literals, distances;
    fixed_codes(&literals, &distances);
    stream *w = new_stream();
    put_stored(w, false, "stored", 6);
    put_bits(w, 0, 1);
    put_bits(w, 1, 2);
    put_literal(w, &literals, 'a');
    put_literal(w, &literals, 0xf0); /* a code of 9 bits */
    put_match(w, &literals, &distances, 11, 7);
    put_symbol(w, &literals, 256);
    put_stored(w, true, "end", 3);
    check_every_limit("raw DEFLATE", LPK_INFLATE_RAW, w);

    w = new_stream();
    put_gzip_stored(w, "one ", 4);
    put_gzip_stored(w, "", 0);
    size_t from = w->out_size;
    put_bytes(w, plain_header, 10);
    put_bits(w, 1, 1);
    put_bits(w, 1, 2);
    put_literal(w, &literals, '2');
    put_match(w, &literals, &distances, 5, 1);
    put_symbol(w, &literals, 256);
    put_trailer(w, w->out + from, w->out_size - from);
    check_every_limit("three members of gzip", LPK_INFLATE_GZIP, w);
}

/*
 * A limit on a fixture, most of which the inner loop decodes: none, a
 * byte, about the room that loop needs, the middle, and one less than, as
 * much as and one more than it gives, the four ways. Where it stops, the
 * first way says, in the input, and the others must agree.
 */
static void check_fixture_limits(const char *name, lpk_inflate_format format) {
    blob b = fixture(name), original = fixture("original.bin");
    TEST_REQUIRE(b.data != NULL && original.data != NULL);
    const size_t limits[] = { 0, 1, 258, 259, 260, 22528, 32768, 32769, original.size - 1, original.size,
                              original.size + 1 };
    for (size_t i = 0; i < sizeof limits / sizeof limits[0]; i++) {
        lpk_inflate_options options = { .format = format, .max_output = limits[i] };
        if (limits[i] >= original.size) {
            check_decodes_with(__FILE__, __LINE__, name, &options, b.data, b.size, b.size, original.data,
                               original.size, room, sizeof room);
            continue;
        }
        decoding d = decode_with(&state, &options, b.data, b.size, b.size, room, sizeof room, sizeof room, NULL);
        if (d.broken) return;
        uint64_t offset = state.error_offset;
        TEST_ASSERT(offset < b.size);
        for (int way = 0; way < 4; way++)
            if (!check_stops_at_limit(__FILE__, __LINE__, name, &options, b.data, b.size, way & 1 ? 1 : b.size,
                                      way & 2 ? 1 : sizeof room, original.data, offset))
                return;
    }
}

static void test_gzip_6_limits(void) { check_fixture_limits("gzip-6.gz", LPK_INFLATE_GZIP); }
static void test_zlib_huffman_limits(void) { check_fixture_limits("zlib-huffman.deflate", LPK_INFLATE_RAW); }
static void test_zlib_stored_limits(void) { check_fixture_limits("zlib-stored.deflate", LPK_INFLATE_RAW); }

/* A corrupt stream that fails before its limit fails as it does with none;
 * one whose error is past its limit stops at the limit. */
static void test_limit_and_a_corrupt_stream(void) {
    stream *w = new_stream();
    put_stored(w, false, "abc", 3);
    put_bits(w, 1, 1);
    put_bits(w, 3, 2); /* wrong: BTYPE 11 */
    uint64_t at = field_end(w);
    lpk_inflate_options options = { .format = LPK_INFLATE_RAW, .max_output = 3 };
    decoding d = decode_with(&state, &options, w->bytes, stream_size(w), 1, room, sizeof room, 1, NULL);
    TEST_ASSERT(!d.broken);
    TEST_ASSERT_EQ(d.result.error, LC_ERR_BADMSG);
    TEST_ASSERT_EQ(state.error_offset, at);
    options.max_output = 2;
    check_stops_at_limit(__FILE__, __LINE__, "a corrupt stream", &options, w->bytes, stream_size(w), 1, 1, w->out, 7);

    /* Cut short at the limit, with a byte of its stored block to come: it
     * is cut short, as no byte past the limit was there to give. */
    options.max_output = 3;
    w = new_stream();
    put_stored(w, true, "abcd", 4);
    d = decode_with(&state, &options, w->bytes, stream_size(w) - 1, 1, room, sizeof room, 1, NULL);
    TEST_ASSERT(!d.broken);
    TEST_ASSERT_EQ(d.result.error, LC_ERR_BADMSG);
    TEST_ASSERT_EQ(state.error_offset, (uint64_t)stream_size(w) - 1);
}

/*
 * With one_member gzip ends at its first member's trailer, whatever comes
 * after it, and the input consumed ends there: a second member, which
 * another start then decodes, garbage, zeros or nothing.
 */
static void test_one_member(void) {
    lpk_inflate_options options = unlimited(LPK_INFLATE_GZIP);
    options.one_member = true;
    stream *w = new_stream();
    put_gzip_stored(w, "first", 5);
    size_t one = stream_size(w);
    put_gzip_stored(w, "second one", 10);
    size_t two = stream_size(w);
    check_decodes_with(__FILE__, __LINE__, "the first of two members", &options, w->bytes, two, one, w->out, 5,
                       room, sizeof room);
    check_decodes_with(__FILE__, __LINE__, "the second, from where the first ended", &options, w->bytes + one,
                       two - one, two - one, w->out + 5, 10, room, sizeof room);

    static const uint8_t after[][4] = { { 'x', 'y', 'z', 0 }, { 0, 0, 0, 0 }, { 31, 0, 0, 0 }, { 0, 0, 7, 0 } };
    for (size_t i = 0; i < sizeof after / sizeof after[0]; i++) {
        lc_bytes_copy(w->bytes + one, after[i], 4);
        check_decodes_with(__FILE__, __LINE__, "a member and what follows it", &options, w->bytes, one + 4, one,
                           w->out, 5, room, sizeof room);
    }

    /* It ends there with no mark too. */
    size_t consumed = 0, produced = 0;
    dirty(&state);
    lpk_inflate_start(&state, &options);
    lc_result r = lpk_inflate_step(&state, w->bytes, one, false, room, sizeof room, &consumed, &produced);
    TEST_ASSERT(r.error == 0 && r.value == LPK_DONE);
    TEST_ASSERT_EQ(consumed, one);

    /* Its trailer is checked, and its limit is kept. */
    w->bytes[one - 1] ^= 1;
    decoding d = decode_with(&state, &options, w->bytes, one, one, room, sizeof room, sizeof room, NULL);
    TEST_ASSERT(!d.broken);
    TEST_ASSERT_EQ(d.result.error, LC_ERR_BADMSG);
    TEST_ASSERT_EQ(state.error_offset, (uint64_t)one - 1);
    w->bytes[one - 1] ^= 1;
    options.max_output = 4;
    check_stops_at_limit(__FILE__, __LINE__, "one member", &options, w->bytes, one, one, sizeof room, w->out,
                         w->ends[4]);

    /* Cut short, it fails as any other. */
    options.max_output = 5;
    for (size_t cut = 0; cut < one; cut++) {
        d = decode_with(&state, &options, w->bytes, cut, 1, room, sizeof room, sizeof room, NULL);
        TEST_REQUIRE(!d.broken);
        TEST_REQUIRE_EQ(d.result.error, LC_ERR_BADMSG);
        TEST_REQUIRE_EQ(state.error_offset, (uint64_t)cut);
    }
}

/* --- The fixtures, four ways --- */

static void check_fixture(const char *name, lpk_inflate_format format) {
    blob b = fixture(name), original = fixture("original.bin");
    TEST_REQUIRE(b.data != NULL && original.data != NULL);
    TEST_REQUIRE_EQ(original.size, (size_t)45056);
    static uint8_t out[45056];
    check_decodes_into(__FILE__, __LINE__, name, format, b.data, b.size, b.size, original.data, original.size,
                       out, sizeof out);
}

static void test_gzip_1(void) { check_fixture("gzip-1.gz", LPK_INFLATE_GZIP); }
static void test_gzip_2(void) { check_fixture("gzip-2.gz", LPK_INFLATE_GZIP); }
static void test_gzip_3(void) { check_fixture("gzip-3.gz", LPK_INFLATE_GZIP); }
static void test_gzip_4(void) { check_fixture("gzip-4.gz", LPK_INFLATE_GZIP); }
static void test_gzip_5(void) { check_fixture("gzip-5.gz", LPK_INFLATE_GZIP); }
static void test_gzip_6(void) { check_fixture("gzip-6.gz", LPK_INFLATE_GZIP); }
static void test_gzip_7(void) { check_fixture("gzip-7.gz", LPK_INFLATE_GZIP); }
static void test_gzip_8(void) { check_fixture("gzip-8.gz", LPK_INFLATE_GZIP); }
static void test_gzip_9(void) { check_fixture("gzip-9.gz", LPK_INFLATE_GZIP); }
static void test_gzip_named(void) { check_fixture("gzip-named.gz", LPK_INFLATE_GZIP); }
static void test_gzip_fields(void) { check_fixture("gzip-fields.gz", LPK_INFLATE_GZIP); }
static void test_zlib_filtered(void) { check_fixture("zlib-filtered.deflate", LPK_INFLATE_RAW); }
static void test_zlib_huffman(void) { check_fixture("zlib-huffman.deflate", LPK_INFLATE_RAW); }
static void test_zlib_rle(void) { check_fixture("zlib-rle.deflate", LPK_INFLATE_RAW); }
static void test_zlib_fixed(void) { check_fixture("zlib-fixed.deflate", LPK_INFLATE_RAW); }
static void test_zlib_stored(void) { check_fixture("zlib-stored.deflate", LPK_INFLATE_RAW); }

/* --- Guard pages --- */

/*
 * The input, the output and the state each end right before a page no
 * byte may be touched in, then start right after one: a fixture of each
 * format decodes to its original fed in one piece and a byte at a time,
 * into all the room and a byte at a time, and no byte past either end is
 * read or written.
 */
static void test_guard_pages_around_everything(void) {
    static const struct {
        const char *name;
        lpk_inflate_format format;
    } streams[] = { { "gzip-6.gz", LPK_INFLATE_GZIP }, { "zlib-huffman.deflate", LPK_INFLATE_RAW },
                    { "zlib-stored.deflate", LPK_INFLATE_RAW } };
    blob original = fixture("original.bin");
    TEST_REQUIRE(original.data != NULL);
    for (size_t i = 0; i < sizeof streams / sizeof streams[0]; i++) {
        blob b = fixture(streams[i].name);
        TEST_REQUIRE(b.data != NULL);
        for (int at_end = 0; at_end < 2; at_end++) {
            uint8_t *in = guarded(b.size, at_end);
            uint8_t *out = guarded(original.size, at_end);
            lpk_inflate_state *s = (lpk_inflate_state *)guarded(sizeof *s, at_end);
            TEST_REQUIRE(in != NULL && out != NULL && s != NULL);
            lc_bytes_copy(in, b.data, b.size);
            for (int way = 0; way < 4; way++) {
                decoding d = decode(s, streams[i].format, in, b.size, way & 1 ? 1 : b.size,
                                    out, original.size, way & 2 ? 1 : original.size, NULL);
                bool ok = !d.broken && d.result.error == 0 && d.result.value == LPK_DONE &&
                          d.produced == original.size && lc_bytes_compare(out, original.data, original.size) == 0;
                if (!ok) {
                    _test_fail_start(__FILE__, __LINE__, "decodes between guard pages");
                    print_way(streams[i].name, way);
                    _test_print_text("\n");
                }
            }
        }
    }
}

/*
 * Streams corrupted at random decode to an error or to the end, never
 * reading or writing past their buffers, between guard pages, nor
 * running without progress: a fixture with bits flipped, bytes replaced,
 * cut short or run into itself, 40 times, fed in pieces of 1 to 64 bytes
 * into room of 1 to 300 at a time, as a fuzzer would, from a fixed seed.
 */
static void check_corrupt_at_random(const char *name, lpk_inflate_format format, uint64_t random) {
    lpk_inflate_state *s = (lpk_inflate_state *)guarded(sizeof *s, true);
    uint8_t *out = guarded(65536, true);
    blob b = fixture(name);
    TEST_REQUIRE(s != NULL && out != NULL && b.data != NULL);
    uint8_t *base = guarded(b.size, true);
    TEST_REQUIRE(base != NULL);
    size_t outcomes[2] = { 0, 0 };
    for (int round = 0; round < 40; round++) {
        uint8_t *in = base;
        lc_bytes_copy(in, b.data, b.size);
        size_t size = b.size;
        uint64_t how = next_random(&random) % 4;
        if (how == 0) {
            for (int k = 0; k < 1 + round % 3; k++) {
                uint64_t bit = next_random(&random) % (8 * size);
                in[bit / 8] ^= (uint8_t)(1u << (bit % 8));
            }
        } else if (how == 1) {
            size_t at = (size_t)(next_random(&random) % size);
            size_t n = 1 + (size_t)(next_random(&random) % 16);
            for (size_t k = at; k < at + n && k < size; k++) in[k] = (uint8_t)next_random(&random);
        } else if (how == 2) {
            /* The first cut bytes, moved to end at the guard page. */
            size_t cut = (size_t)(next_random(&random) % size);
            in = base + size - cut;
            lc_bytes_copy(in, b.data, cut);
            size = cut;
        } else {
            /* Its first half, then its bytes from a random one. */
            size_t from = (size_t)(next_random(&random) % size);
            lc_bytes_copy(in + size / 2, b.data + from, size - size / 2 < b.size - from
                          ? size - size / 2 : b.size - from);
        }
        decoding d = decode(s, format, in, size, 64, out, 65536, 300, &random);
        if (d.broken) break;
        outcomes[d.result.error ? 1 : 0]++;
    }
    /* Most corruptions fail; some, such as a bit of a stored byte, do not. */
    TEST_ASSERT(outcomes[1] > 0);
    TEST_ASSERT_EQ(outcomes[0] + outcomes[1], (size_t)40);
}

static void test_gzip_1_corrupt_at_random(void) { check_corrupt_at_random("gzip-1.gz", LPK_INFLATE_GZIP, 1); }
static void test_gzip_fields_corrupt_at_random(void) { check_corrupt_at_random("gzip-fields.gz", LPK_INFLATE_GZIP, 2); }
static void test_zlib_fixed_corrupt_at_random(void) { check_corrupt_at_random("zlib-fixed.deflate", LPK_INFLATE_RAW, 3); }
static void test_zlib_huffman_corrupt_at_random(void) { check_corrupt_at_random("zlib-huffman.deflate", LPK_INFLATE_RAW, 4); }
static void test_zlib_rle_corrupt_at_random(void) { check_corrupt_at_random("zlib-rle.deflate", LPK_INFLATE_RAW, 5); }

/* Noise is not DEFLATE: 200 streams of 4096 random bytes, as raw DEFLATE
 * and as gzip, fail or end, between guard pages, in pieces of random
 * sizes. */
static void test_noise_between_guard_pages(void) {
    uint64_t random = 6;
    lpk_inflate_state *s = (lpk_inflate_state *)guarded(sizeof *s, true);
    uint8_t *out = guarded(65536, true);
    uint8_t *noise = guarded(4096, true);
    TEST_REQUIRE(s != NULL && out != NULL && noise != NULL);
    for (int round = 0; round < 200; round++) {
        for (size_t k = 0; k < 4096; k++) noise[k] = (uint8_t)next_random(&random);
        decoding d = decode(s, round & 1 ? LPK_INFLATE_GZIP : LPK_INFLATE_RAW, noise, 4096, 64, out, 65536,
                            300, &random);
        if (d.broken) break;
    }
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    find_root(argv[0]);
    test_init(argc, argv);
    TEST_RUN(test_stored_blocks);
    TEST_RUN(test_fixed_block_every_length_and_distance);
    TEST_RUN(test_dynamic_blocks);
    TEST_RUN(test_code_of_one_symbol_of_one_bit);
    TEST_RUN(test_distance_code_of_no_symbol);
    TEST_RUN(test_corrupt_codes);
    TEST_RUN(test_corrupt_counts);
    TEST_RUN(test_corrupt_block_type);
    TEST_RUN(test_corrupt_repeats);
    TEST_RUN(test_corrupt_undefined_codes);
    TEST_RUN(test_corrupt_distance_too_far);
    TEST_RUN(test_corrupt_stored_lengths);
    TEST_RUN(test_gzip_header);
    TEST_RUN(test_gzip_trailer);
    TEST_RUN(test_input_ends_early);
    TEST_RUN(test_gzip_members_and_what_follows);
    TEST_RUN(test_raw_stream_ends_where_its_bits_do);
    TEST_RUN(test_zlib_fixed_ends_where_its_bits_do);
    TEST_RUN(test_zlib_huffman_ends_where_its_bits_do);
    TEST_RUN(test_zlib_filtered_ends_where_its_bits_do);
    TEST_RUN(test_after_the_end_and_an_error);
    TEST_RUN(test_last_input_marks_where_the_input_ends);
    TEST_RUN(test_unknown_format);
    TEST_RUN(test_step_with_nothing_to_do);
    TEST_RUN(test_gzip_size_modulo_2_32);
    TEST_RUN(test_options_left_at_zero);
    TEST_RUN(test_every_limit);
    TEST_RUN(test_gzip_6_limits);
    TEST_RUN(test_zlib_huffman_limits);
    TEST_RUN(test_zlib_stored_limits);
    TEST_RUN(test_limit_and_a_corrupt_stream);
    TEST_RUN(test_one_member);
    TEST_RUN(test_gzip_1);
    TEST_RUN(test_gzip_2);
    TEST_RUN(test_gzip_3);
    TEST_RUN(test_gzip_4);
    TEST_RUN(test_gzip_5);
    TEST_RUN(test_gzip_6);
    TEST_RUN(test_gzip_7);
    TEST_RUN(test_gzip_8);
    TEST_RUN(test_gzip_9);
    TEST_RUN(test_gzip_named);
    TEST_RUN(test_gzip_fields);
    TEST_RUN(test_zlib_filtered);
    TEST_RUN(test_zlib_huffman);
    TEST_RUN(test_zlib_rle);
    TEST_RUN(test_zlib_fixed);
    TEST_RUN(test_zlib_stored);
    TEST_RUN(test_guard_pages_around_everything);
    TEST_RUN(test_gzip_1_corrupt_at_random);
    TEST_RUN(test_gzip_fields_corrupt_at_random);
    TEST_RUN(test_zlib_fixed_corrupt_at_random);
    TEST_RUN(test_zlib_huffman_corrupt_at_random);
    TEST_RUN(test_zlib_rle_corrupt_at_random);
    TEST_RUN(test_noise_between_guard_pages);
    return test_main();
}
