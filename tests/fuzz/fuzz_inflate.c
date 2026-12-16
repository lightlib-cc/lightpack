/*
 * fuzz_inflate — lightpack's DEFLATE and gzip decoder, <lightpack/deflate.h>,
 * against zlib's inflate, and against itself.
 *
 * The input chooses a format, raw DEFLATE or gzip, the sizes of the
 * pieces of input and of output room, a limit on the output, whether gzip
 * ends with its first member, and the stream. The target decodes the
 * stream with no limit, and every member of gzip, three ways:
 *
 *   zlib     inflate, all the input at once, with windowBits -15 for raw
 *            DEFLATE and 31 for gzip, into room that grows as it fills.
 *            zlib stops after one gzip member, so when Z_STREAM_END leaves
 *            input the target calls inflateReset and decodes on: a member
 *            after another decodes as part of one stream, as gzip -dc and
 *            lightpack decode it (but see TRAILING-ZEROS and TRAILING-BYTES
 *            below). zlib reports no error for input cut short, only a
 *            Z_BUF_ERROR when it can go no further: the target counts a
 *            stream that never reached Z_STREAM_END as one zlib failed to
 *            decode (CUT-SHORT).
 *   pieces   lpk_inflate_step from lpk_inflate_start, in steps of a piece of
 *            input and a piece of room, each of 0 to N bytes drawn from
 *            the seed, N of the shape's class. Each piece of input is a
 *            copy in a malloc block of exactly its size, each room a block
 *            of exactly its size, and the state a block of its own, so
 *            ASan stops a read or a write past any of them. The step whose
 *            piece ends the input marks it last; with the shape's late
 *            mark, that step and each after it whose piece ends the input
 *            marks it or not at random, but a step after one that made no
 *            progress always marks it. So the pieces keep to the end the
 *            first mark put: each is of the input left, and only one that
 *            reaches the end is marked.
 *   whole    lpk_inflate_step once, from lpk_inflate_start, with all the
 *            input marked last and room for one byte more than the pieces
 *            gave.
 *
 * and then, with the limit and the one_member drawn, in pieces and whole
 * once more.
 *
 * Each step must keep the contract of <lightpack/stream.h>, which
 * tests/stream_contract.h checks. After LPK_DONE or an error, two more
 * steps, of input and room that ASan forbids any access to, must do
 * nothing and say the same. A step after one that consumed and produced
 * nothing is given at least a byte of what it needs, so the steps are
 * bounded: at most 2 (input + output) + 16 (STEP_BOUND), past which a step
 * made no progress it should have.
 *
 * Steps that would move the end are tried too. In pieces, after a step
 * once the end is marked and while the stream goes on, a quarter of the
 * time and at most four times in a decoding, by draws of their own from
 * its seed, a copy of the state is given a step that stream.h says fails
 * with LC_ERR_INVAL: a byte or more past the end, marked or not, or a mark
 * short of it, no input and NULL among them. Its input and room are
 * blocks that ASan forbids any access to. It must keep the contract, which
 * for it is to fail with nothing consumed or produced, the totals as they
 * were and error_offset 0, write nothing to its room, and leave the copy
 * failed: two more steps, as after any end, say the same and do nothing.
 * The decoding goes on from the state, which the copy shares nothing with.
 *
 * Then the first three must agree:
 *
 *   - pieces and whole give the same result, the same output, the same
 *     error_offset after LC_ERR_BADMSG, and in raw DEFLATE the same
 *     input_total at LPK_DONE: how a stream is cut changes nothing;
 *   - lightpack and zlib give the same output, or both fail: lightpack's
 *     LPK_DONE where zlib reached its last Z_STREAM_END, with the
 *     same bytes; LC_ERR_BADMSG where zlib failed, the output of the one
 *     that stopped first a prefix of the other's, as both write only what
 *     the stream gave before its error;
 *   - in raw DEFLATE, lightpack's input_total at LPK_DONE is zlib's
 *     total_in at Z_STREAM_END: both stop at the byte that holds the last
 *     block's last bit, and leave what follows to the caller.
 *
 * And the last two, with the options drawn, must give what follows from
 * the first three, which had none:
 *
 *   - with one_member, the output of the first member alone, and an
 *     input_total of zlib's total_in at its first Z_STREAM_END, whatever
 *     follows it; or, when zlib never reached one, the same failure;
 *   - where that output is no longer than the limit, the same result as
 *     with no limit, LPK_DONE or LC_ERR_BADMSG at the same error_offset;
 *   - where it is longer, LC_ERR_FBIG, after as many of its bytes as the
 *     limit, and at the same error_offset in pieces and whole.
 *
 * The deliberate differences from zlib it allows, each marked in the code
 * with its name, are those of deflate.h:
 *
 *   TRAILING-ZEROS  zeros after the last gzip member are skipped by
 *                   lightpack, as gzip -dc skips them; zlib would read them
 *                   as another member's header and fail. The target
 *                   counts the stream as decoded when only zeros follow a
 *                   member.
 *   TRAILING-BYTES  bytes after the last gzip member that are neither
 *                   another member nor zeros are LC_ERR_BADMSG for
 *                   lightpack, where zlib stops at the member's end and
 *                   leaves them to the caller, and gzip -dc warns of
 *                   trailing garbage and exits with status 2. The target
 *                   counts them as zlib's failure: a byte other than zero
 *                   reads as another member, whose header zlib then
 *                   rejects, and a byte other than zero after a zero
 *                   fails the stream.
 *
 * And the limits of the harness, also named in the code:
 *
 *   CUT-SHORT     as above: zlib's stream that never ends is a failure.
 *   SMALL-PIECES  the shape's classes cut the first 4 KiB of input and
 *                 of output; past them, pieces are of 0 to 65536 bytes
 *                 at the least, so that a stream that gives 45 KiB, as
 *                 the fixtures do, takes a few thousand steps, and one
 *                 that gives tens of MiB, as DEFLATE can from 45 KiB, not
 *                 tens of millions. Each step allocates and frees its
 *                 pieces, which ASan makes slow.
 *   OUTPUT-BOUND  each decoding stops past 64 MiB of output; when both
 *                 do, their first 64 MiB and one byte must agree, and
 *                 neither the end nor whole is checked. The limit drawn
 *                 is then one that stops the stream before.
 *
 * Defects it found and allows, by id: none.
 *
 * Input, read with tests/fuzz/fuzz.h: a byte of shape, 8 bytes of seed,
 * then the stream, to the end of the input. The shape's bit 0 chooses the
 * format, 0 raw DEFLATE and 1 gzip; bits 1 to 3 the class of the input
 * pieces and bits 4 to 6 that of the room, each of 0 to 1, 2, 8, 64, 259,
 * 4096 or 65536 bytes, or for class 7 all the input left in one piece or
 * 1 MiB of room; and bit 7 the late mark. The seed starts splitmix64,
 * which draws each piece. The limit and one_member come from the seed too,
 * by draw_options, so the form of the input is the one it had before there
 * were any. tests/fuzz/seeds.sh writes inputs of this form.
 */
#define _GNU_SOURCE
#define ZLIB_CONST
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#if defined(__has_include)
#if __has_include(<sanitizer/asan_interface.h>)
#include <sanitizer/asan_interface.h>
#endif
#endif
#ifndef ASAN_POISON_MEMORY_REGION
#define ASAN_POISON_MEMORY_REGION(p, n) ((void)(p), (void)(n))
#define ASAN_UNPOISON_MEMORY_REGION(p, n) ((void)(p), (void)(n))
#endif

#include <lightpack/deflate.h>

#include "fuzz.h"
#include "../stream_contract.h"

#define TARGET "fuzz_inflate"

/* OUTPUT-BOUND: the output each decoding may give, and one byte more, by
 * which it is past the bound. */
#define OUTPUT_BOUND ((size_t)64 << 20)

/* The largest piece of each class, from 0 bytes; class 7 is all the input
 * left, or ROOM_ALL of room. */
static const size_t piece_class[8] = { 1, 2, 8, 64, 259, 4096, 65536, 0 };
#define ROOM_ALL ((size_t)1 << 20)

/* SMALL-PIECES: past the first 4 KiB of input or of output, the pieces
 * of it are of class 6 at the least, 0 to 65536 bytes. */
#define SMALL_PIECES ((size_t)4096)

/* --- Bytes that grow --- */

typedef struct {
    uint8_t *data;
    size_t size;
    size_t cap;
} bytes;

/* Room for at least want more bytes, to OUTPUT_BOUND + 1 in all. */
static void bytes_reserve(bytes *b, size_t want) {
    if (b->cap - b->size >= want) return;
    size_t cap = b->cap ? b->cap : 4096;
    while (cap - b->size < want) cap *= 2;
    if (cap > OUTPUT_BOUND + 1) cap = OUTPUT_BOUND + 1;
    uint8_t *data = realloc(b->data, cap);
    if (data == NULL) abort();
    b->data = data;
    b->cap = cap;
}

static void bytes_add(bytes *b, const uint8_t *from, size_t n) {
    if (n == 0) return;
    bytes_reserve(b, n);
    memcpy(b->data + b->size, from, n);
    b->size += n;
}

/* Where a and b first differ, or the shorter's length. */
static size_t first_difference(const bytes *a, const bytes *b) {
    size_t n = a->size < b->size ? a->size : b->size;
    for (size_t i = 0; i < n; i++)
        if (a->data[i] != b->data[i]) return i;
    return n;
}

/* --- What a decoding gives --- */

enum outcome { DECODED, FAILED, LIMITED, PAST_BOUND };  /* PAST_BOUND: OUTPUT-BOUND */

static const char *const outcome_names[] = { "decoded", "failed", "stopped at the limit", "past the bound" };

typedef struct {
    enum outcome outcome;
    bytes out;
    uint64_t consumed;      /* zlib: total_in at the last Z_STREAM_END; lightpack: input_total */
    uint64_t error_offset;  /* lightpack, after an error */
    size_t steps;           /* lightpack's steps */
    lpk_inflate_options options;    /* lightpack's */
    const char *why;        /* zlib: how it failed */
    bool first_ended;       /* zlib: it reached a Z_STREAM_END, for the first time */
    uint64_t first_consumed;        /* with this total_in */
    size_t first_size;      /* and this much output */
} decoding;

/* The input, for reports. */
static struct {
    bool gzip;
    unsigned shape;
    uint64_t seed;
    const uint8_t *stream;
    size_t size;
} input;

static void print_input(void) {
    fprintf(stderr, "  %s, shape 0x%02x (input class %u, room class %u%s), seed 0x%016" PRIx64 "\n",
            input.gzip ? "gzip" : "raw DEFLATE", input.shape, (input.shape >> 1) & 7, (input.shape >> 4) & 7,
            input.shape & 0x80 ? ", late mark" : "", input.seed);
    fuzz_print_bytes("stream", input.stream, input.size < 512 ? input.size : 512);
    if (input.size > 512) fprintf(stderr, "  (the first 512 of its %zu bytes)\n", input.size);
}

static void print_decoding(const char *label, const decoding *d) {
    fprintf(stderr, "  %s: %s, %zu bytes of output, input %" PRIu64, label, outcome_names[d->outcome],
            d->out.size, d->consumed);
    if (d->why != NULL) fprintf(stderr, ", %s", d->why);
    if ((d->outcome == FAILED || d->outcome == LIMITED) && d->why == NULL)
        fprintf(stderr, ", error_offset %" PRIu64, d->error_offset);
    if (d->steps) fprintf(stderr, ", %zu steps", d->steps);
    if (d->options.max_output != LPK_UNLIMITED && d->why == NULL && d->options.format != 0)
        fprintf(stderr, ", max_output %" PRIu64, d->options.max_output);
    if (d->options.one_member) fputs(", one_member", stderr);
    fputc('\n', stderr);
}

/* --- zlib --- */

static decoding decode_zlib(void) {
    decoding d = { .outcome = FAILED };
    z_stream zs;
    memset(&zs, 0, sizeof zs);
    if (inflateInit2(&zs, input.gzip ? 31 : -15) != Z_OK) abort();
    zs.next_in = input.stream;
    zs.avail_in = (uInt)input.size;
    for (;;) {
        if (d.out.size > OUTPUT_BOUND) {
            d.outcome = PAST_BOUND;
            break;
        }
        bytes_reserve(&d.out, 4096 < OUTPUT_BOUND + 1 - d.out.size ? 4096 : OUTPUT_BOUND + 1 - d.out.size);
        size_t room = d.out.cap - d.out.size;
        zs.next_out = d.out.data + d.out.size;
        zs.avail_out = (uInt)room;
        int z = inflate(&zs, Z_NO_FLUSH);
        d.out.size += room - zs.avail_out;
        if (z == Z_STREAM_END) {
            size_t left = zs.avail_in;
            d.consumed = input.size - left;
            if (!d.first_ended) {
                d.first_ended = true;
                d.first_consumed = d.consumed;
                d.first_size = d.out.size;
            }
            if (!input.gzip || left == 0) {
                d.outcome = DECODED;
                break;
            }
            const uint8_t *rest = zs.next_in;
            if (rest[0] == 0) {
                /* TRAILING-ZEROS: zeros to the end are skipped. TRAILING-BYTES:
                 * a byte other than zero after them fails the stream. */
                size_t i = 0;
                while (i < left && rest[i] == 0) i++;
                d.outcome = i == left ? DECODED : FAILED;
                d.consumed = input.size;
                if (i < left) d.why = "a byte other than zero after a zero after a member (TRAILING-BYTES)";
                break;
            }
            /* TRAILING-BYTES: any other byte begins another member, which
             * fails at its header when it is not one. */
            if (inflateReset(&zs) != Z_OK) abort();
            continue;
        }
        if (z == Z_OK) continue;
        if (z == Z_BUF_ERROR && zs.avail_out == 0) continue;
        /* CUT-SHORT: a Z_BUF_ERROR with room left is input that ends before
         * the stream does. */
        d.why = z == Z_BUF_ERROR ? "the input ends before the stream (CUT-SHORT)"
                : zs.msg != NULL ? zs.msg : "an error";
        break;
    }
    inflateEnd(&zs);
    /* A stream that ends right past the bound is past it, as in pieces. */
    if (d.out.size > OUTPUT_BOUND) d.outcome = PAST_BOUND;
    return d;
}

/* --- lightpack --- */

/* splitmix64. */
static uint64_t next_random(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15u);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}

/* A piece of class c of the left bytes there are: 0 to its largest, or 1
 * to it when at_least_one, or for class 7 all of them, or all_class. */
static size_t draw(uint64_t *random, unsigned c, size_t left, size_t all_class, bool at_least_one) {
    size_t max = c == 7 ? (all_class ? all_class : left) : piece_class[c];
    if (max > left) max = left;
    if (c == 7) return max;
    if (at_least_one && max > 0) return 1 + (size_t)(next_random(random) % max);
    return (size_t)(next_random(random) % (max + 1));
}

/* A block of exactly n bytes, n of 0 too, or NULL for 0 when null_ok. */
static void *block(size_t n, bool null_ok) {
    if (n == 0 && null_ok) return NULL;
    uint8_t *p = malloc(n);
    if (p == NULL && n > 0) abort();
    return p;
}

/* Report a step that broke the contract of <lightpack/stream.h>, and stop. */
[[noreturn]]
static void broken(const char *way, size_t step, const char *what, const stream_step *did,
                   const lpk_inflate_options *options) {
    fuzz_report(TARGET, "%s, step %zu: %s", way, step, what);
    fprintf(stderr, "  the step: error %d, value %" PRId64 ", given %zu bytes%s and %zu of room, consumed %zu, "
            "produced %zu; input_total %" PRIu64 ", output_total %" PRIu64 ", error_offset %" PRIu64 "\n",
            (int)did->result.error, did->result.value, did->given, did->last ? ", the last," : "", did->room,
            did->consumed, did->produced, did->input_total, did->output_total, did->error_offset);
    fprintf(stderr, "  the options: max_output %" PRIu64 "%s\n", options->max_output,
            options->one_member ? ", one_member" : "");
    print_input();
    fuzz_abort();
}

/* Call lpk_inflate_step, and keep what it was given and what it did. */
static stream_step take_step(lpk_inflate_state *s, const uint8_t *in, size_t given, bool last, uint8_t *out,
                             size_t room) {
    stream_step did = { .given = given, .last = last, .room = room, .consumed = SIZE_MAX, .produced = SIZE_MAX };
    did.result = lpk_inflate_step(s, in, given, last, out, room, &did.consumed, &did.produced);
    did.input_total = s->input_total;
    did.output_total = s->output_total;
    did.error_offset = s->error_offset;
    return did;
}

/* What the checks need to know of the input decoded with options. */
static stream_contract contract_of(const lpk_inflate_options *options) {
    return (stream_contract){ .max_output = options->max_output,
                              .takes_all = input.gzip && !options->one_member };
}

/*
 * After LPK_DONE or an error, the end of contract: two more steps, of 16
 * bytes of input and of room that ASan forbids any access to, marked last
 * and not, return the same and do nothing.
 */
static void check_after_end(const char *way, size_t step, lpk_inflate_state *s, const stream_contract *contract,
                            const lpk_inflate_options *options) {
    uint8_t *in = block(16, false), *out = block(16, false);
    memset(in, 0x1f, 16);
    memset(out, 0xa5, 16);
    for (int mark = 0; mark < 2; mark++) {
        ASAN_POISON_MEMORY_REGION(in, 16);
        ASAN_POISON_MEMORY_REGION(out, 16);
        stream_step did = take_step(s, in, 16, mark, out, 16);
        ASAN_UNPOISON_MEMORY_REGION(in, 16);
        ASAN_UNPOISON_MEMORY_REGION(out, 16);
        const char *what = stream_contract_check_after_end(contract, &did);
        for (int i = 0; i < 16 && what == NULL; i++)
            if (out[i] != 0xa5) what = "after the end, a step wrote to its room";
        if (what != NULL) broken(way, step + 1 + (size_t)mark, what, &did, options);
    }
    free(in);
    free(out);
}

/*
 * After step, on a copy of the state s and of its contract, whose end of
 * the input is marked, a step that would move that end, drawn from random,
 * as the comment at the top says.
 */
static void check_moves_the_end(size_t step, const lpk_inflate_state *s, const stream_contract *contract,
                                const lpk_inflate_options *options, uint64_t *random) {
    static const char way[] = "in pieces, a step that would move the end, on a copy of the state";
    lpk_inflate_state *copy = block(sizeof *copy, false);
    memcpy(copy, s, sizeof *copy);
    stream_contract c = *contract;
    size_t left = (size_t)(c.end - c.input_total);
    /* Past the end, not marked or marked; or, with input left, a mark
     * short of it. */
    uint64_t kind = next_random(random) % (left > 0 ? 3 : 2);
    size_t n = kind < 2 ? left + 1 + (next_random(random) & 1 ? 0 : (size_t)(next_random(random) % 4096))
                        : (size_t)(next_random(random) % left);
    bool last = kind > 0;
    size_t room = (size_t)(next_random(random) % 65);
    uint8_t *in = block(n, next_random(random) & 1), *out = block(room, false);
    if (n > 0) {
        size_t from_stream = n < left ? n : left;
        memcpy(in, input.stream + c.input_total, from_stream);
        memset(in + from_stream, 0, n - from_stream);
    }
    if (room > 0) memset(out, 0xa5, room);
    ASAN_POISON_MEMORY_REGION(in, n);
    ASAN_POISON_MEMORY_REGION(out, room);
    stream_step did = take_step(copy, in, n, last, out, room);
    ASAN_UNPOISON_MEMORY_REGION(in, n);
    ASAN_UNPOISON_MEMORY_REGION(out, room);
    const char *what = stream_contract_check(&c, &did);
    if (what == NULL && did.result.error != LC_ERR_INVAL) what = "a step that would move the end did not fail";
    for (size_t i = 0; i < room && what == NULL; i++)
        if (out[i] != 0xa5) what = "a step that would move the end wrote to its room";
    if (what != NULL) broken(way, step + 1, what, &did, options);
    check_after_end(way, step + 1, copy, &c, options);
    free(in);
    free(out);
    free(copy);
}

/* What the last step of a decoding came to. */
static enum outcome outcome_of(lc_result r) {
    return r.error == 0 ? DECODED : r.error == LC_ERR_FBIG ? LIMITED : FAILED;
}

/* The stream in pieces, as the comment at the top says. */
static decoding decode_pieces(uint64_t seed, const lpk_inflate_options *options) {
    static const char way[] = "in pieces";
    decoding d = { .outcome = FAILED, .options = *options };
    stream_contract contract = contract_of(options);
    lpk_inflate_state *s = block(sizeof *s, false);
    lpk_inflate_start(s, options);
    unsigned in_class = (input.shape >> 1) & 7, room_class = (input.shape >> 4) & 7;
    bool late_mark = input.shape & 0x80;
    uint64_t random = seed;
    /* The draws of the steps that would move the end, apart from the
     * pieces'. */
    uint64_t moving = seed ^ 0x6d6f7665732d656eu;
    unsigned moves = 0;
    size_t at = 0;
    bool marked = false, stalled = false;
    lc_result r;
    for (;;) {
        /* SMALL-PIECES: smaller pieces only for the first 4 KiB. */
        unsigned in_c = at >= SMALL_PIECES && in_class < 6 ? 6 : in_class;
        unsigned room_c = d.out.size >= SMALL_PIECES && room_class < 6 ? 6 : room_class;
        size_t n = draw(&random, in_c, input.size - at, 0, stalled);
        size_t room = draw(&random, room_c, OUTPUT_BOUND + 1 - d.out.size, ROOM_ALL, stalled);
        /* The end is marked only by a step whose piece reaches it. */
        bool last = false;
        if (at + n == input.size) last = !late_mark || (next_random(&random) & 1) || (stalled && !marked);
        uint8_t *piece = block(n, d.steps & 1);
        uint8_t *out = block(room, d.steps & 2);
        if (n > 0) memcpy(piece, input.stream + at, n);
        stream_step did = take_step(s, piece, n, last, out, room);
        r = did.result;
        d.steps++;
        marked = marked || last;
        const char *what = stream_contract_check(&contract, &did);
        if (what != NULL) broken(way, d.steps, what, &did, options);
        at += did.consumed;
        bytes_add(&d.out, out, did.produced);
        free(piece);
        free(out);
        if (r.error != 0 || r.value == LPK_DONE) break;
        if (d.out.size > OUTPUT_BOUND) break;
        if (contract.marked && moves < 4 && next_random(&moving) % 4 == 0) {
            check_moves_the_end(d.steps, s, &contract, options, &moving);
            moves++;
        }
        /* STEP_BOUND: after a step with no progress, the next is given at
         * least a byte of input and of room, or the mark, so each pair of
         * steps consumes or produces a byte or ends. */
        if (d.steps > 2 * (at + d.out.size) + 16)
            broken(way, d.steps, "a step made no progress it could have (STEP_BOUND)", &did, options);
        stalled = did.consumed == 0 && did.produced == 0;
    }
    d.consumed = s->input_total;
    if (d.out.size > OUTPUT_BOUND) {
        d.outcome = PAST_BOUND;
    } else {
        d.outcome = outcome_of(r);
        d.error_offset = s->error_offset;
        check_after_end(way, d.steps, s, &contract, options);
    }
    free(s);
    return d;
}

/* The stream in one step, into room bytes of room. */
static decoding decode_whole(size_t room, const lpk_inflate_options *options) {
    static const char way[] = "in one piece";
    decoding d = { .outcome = FAILED, .steps = 1, .options = *options };
    stream_contract contract = contract_of(options);
    lpk_inflate_state *s = block(sizeof *s, false);
    lpk_inflate_start(s, options);
    uint8_t *piece = block(input.size, false), *out = block(room, false);
    if (input.size > 0) memcpy(piece, input.stream, input.size);
    stream_step did = take_step(s, piece, input.size, true, out, room);
    const char *what = stream_contract_check(&contract, &did);
    if (what == NULL && did.result.error == 0 && did.result.value != LPK_DONE)
        what = "all the input, marked, and room to spare did not end the stream";
    if (what != NULL) broken(way, 1, what, &did, options);
    bytes_add(&d.out, out, did.produced);
    d.consumed = s->input_total;
    d.outcome = outcome_of(did.result);
    d.error_offset = s->error_offset;
    check_after_end(way, 1, s, &contract, options);
    free(piece);
    free(out);
    free(s);
    return d;
}

/* --- Comparing them --- */

[[noreturn]]
static void differ(const char *what, const char *a_label, const decoding *a, const char *b_label,
                   const decoding *b) {
    fuzz_report(TARGET, "%s", what);
    print_decoding(a_label, a);
    print_decoding(b_label, b);
    fprintf(stderr, "  the outputs first differ at byte %zu\n", first_difference(&a->out, &b->out));
    print_input();
    fuzz_abort();
}

/* Whether a and b give the same result and the same output, and consumed
 * as much input when they decoded the stream. */
static bool same_decoding(const decoding *a, const decoding *b) {
    if (a->outcome != b->outcome || a->out.size != b->out.size) return false;
    if (first_difference(&a->out, &b->out) != a->out.size) return false;
    if (a->outcome == DECODED) return a->consumed == b->consumed;
    return a->error_offset == b->error_offset;
}

/*
 * The limit and one_member of the last two decodings, from random, for an
 * output that has size bytes: half the time the size itself or a byte
 * less, where a check that is off by one shows, and else any up to a byte
 * more, or a small one. When the output is past_bound its end is not
 * known, so the limit is less than what is.
 */
static uint64_t draw_limit(uint64_t *random, size_t size, bool past_bound) {
    uint64_t kind = next_random(random) % 4, any = next_random(random), limit;
    if (kind == 0) limit = size;
    else if (kind == 1) limit = size > 0 ? size - 1 : 0;
    else if (kind == 2) limit = any % ((uint64_t)size + 2);
    else limit = any % 600;
    if (past_bound && limit >= size) limit = size - 1;
    return limit;
}

/*
 * The stream again with one_member and a limit drawn from the seed, in
 * pieces and in one, held to what zlib and pieces, with neither, say it
 * must give.
 */
static void check_options(const decoding *zlib, const decoding *pieces) {
    /* Not the draws of the first pieces, which start from the seed. */
    uint64_t random = input.seed ^ 0x6c696d697465640au;
    lpk_inflate_options options = pieces->options;
    options.one_member = next_random(&random) & 1;

    /* What it gives with one_member and no limit. The first member's end is
     * zlib's, so that lightpack must decode a member that a corrupt one
     * follows, which the comparison of whole streams does not see. */
    decoding want = *pieces;
    if (input.gzip && options.one_member && zlib->first_ended) {
        want.outcome = zlib->first_size > OUTPUT_BOUND ? PAST_BOUND : DECODED;
        want.out = zlib->out;
        want.out.size = zlib->first_size;
        want.consumed = zlib->first_consumed;
    }
    options.max_output = draw_limit(&random, want.out.size, want.outcome == PAST_BOUND);
    want.options = options;
    want.steps = 0;
    if (options.max_output < want.out.size) {
        want.outcome = LIMITED;
        want.out.size = (size_t)options.max_output;
    }

    decoding limited = decode_pieces(next_random(&random), &options);
    /* Where it stops at a limit only lightpack says, the same both ways. */
    if (want.outcome == LIMITED) want.error_offset = limited.error_offset;
    if (!same_decoding(&limited, &want))
        differ("with a limit or one_member, in pieces, is not what it is without", "with", &limited, "wanted",
               &want);
    decoding whole = decode_whole(want.out.size + 1, &options);
    if (!same_decoding(&whole, &limited))
        differ("with a limit or one_member, in one piece and in pieces differ", "whole", &whole, "pieces",
               &limited);
    free(limited.out.data);
    free(whole.out.data);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzz_input in = fuzz_input_of(data, size);
    input.shape = fuzz_take_u8(&in);
    input.gzip = input.shape & 1;
    input.seed = fuzz_take_u64(&in);
    input.stream = in.data;
    input.size = in.size;

    const lpk_inflate_options unlimited = { .format = input.gzip ? LPK_INFLATE_GZIP : LPK_INFLATE_RAW,
                                            .max_output = LPK_UNLIMITED };
    decoding zlib = decode_zlib();
    decoding pieces = decode_pieces(input.seed, &unlimited);

    /* How the stream is cut changes nothing. OUTPUT-BOUND: past the bound
     * there is no room to give the whole. */
    if (pieces.outcome != PAST_BOUND) {
        decoding whole = decode_whole(pieces.out.size + 1, &unlimited);
        if (!same_decoding(&whole, &pieces)) differ("in one piece and in pieces differ", "whole", &whole, "pieces", &pieces);
        free(whole.out.data);
    }

    /* lightpack against zlib: the same outcome, and the same output, or one a
     * prefix of the other after both failed. */
    if (pieces.outcome != zlib.outcome)
        differ(pieces.outcome == DECODED   ? "lightpack decodes what zlib does not"
               : zlib.outcome == DECODED   ? "zlib decodes what lightpack does not"
               : "one decoding went past the bound and the other did not",
               "lightpack", &pieces, "zlib", &zlib);
    size_t common = first_difference(&pieces.out, &zlib.out);
    if (pieces.outcome == FAILED) {
        if (common < pieces.out.size && common < zlib.out.size)
            differ("lightpack's and zlib's output before their errors differ", "lightpack", &pieces, "zlib", &zlib);
    } else if (common != pieces.out.size || common != zlib.out.size) {
        differ("lightpack's and zlib's output differ", "lightpack", &pieces, "zlib", &zlib);
    }
    if (!input.gzip && pieces.outcome == DECODED && pieces.consumed != zlib.consumed)
        differ("raw DEFLATE: lightpack's input_total at its end is not zlib's total_in", "lightpack", &pieces, "zlib",
               &zlib);

    check_options(&zlib, &pieces);

    free(pieces.out.data);
    free(zlib.out.data);
    return 0;
}
