#ifndef LIGHTPACK_DEFLATE_H
#define LIGHTPACK_DEFLATE_H

#include <lightpack/stream.h>
#include <lightpack/version.h>

/*
 * Decoding DEFLATE (RFC 1951) and gzip (RFC 1952), as a stream.
 *
 * DEFLATE is the compression of gzip, zip and PNG: blocks of bytes stored
 * as they are, or coded with Huffman codes, fixed or the block's own, as
 * literal bytes and matches that repeat bytes up to 32 KiB back. gzip
 * wraps it in members: a header, the DEFLATE data and a trailer with the
 * CRC-32 and the size of what it unpacks to. A container runtime unpacks
 * an image's gzip layers with it, in a process whose seccomp filter allows
 * little more than read and write.
 *
 * The caller owns all the decoder's state, an lpk_inflate_state of about 39
 * KiB, its 32 KiB window included, and passes input and output buffers of
 * any size, 0 too, to lpk_inflate_step, which decodes what it can and says
 * how far it got. <lightpack/stream.h> holds what it promises of each
 * step, with every other codec. Here a file is decoded to at most 1 GiB:
 *
 *   lpk_inflate_state *state = ...;   // static, on a thread's stack or allocated
 *   lpk_inflate_options options = { .format = LPK_INFLATE_GZIP, .max_output = 1 << 30 };
 *   lpk_inflate_start(state, &options);
 *   uint8_t in[65536], out[65536];
 *   size_t have = 0, at = 0;
 *   bool last = false;
 *   for (;;) {
 *       if (at == have && !last) {
 *           lc_sysret n = lc_kernel_read_retry(fd, in, sizeof in);
 *           if (n < 0) return lc_err((int32_t)-n);
 *           have = (size_t)n, at = 0, last = n == 0;
 *       }
 *       size_t consumed, produced;
 *       lc_result r = lpk_inflate_step(state, in + at, have - at, last,
 *                                     out, sizeof out, &consumed, &produced);
 *       at += consumed;
 *       ... write the produced bytes at out ...
 *       if (r.error) return r;   // state->error_offset says where
 *       if (r.value == LPK_DONE) break;
 *   }
 *
 * It is table-driven: each block's codes are made into tables in the
 * state, a lookup of 10 bits for a literal or length and of 8 for a
 * distance, and a code longer than that walks the canonical code from
 * there. zlib's framing (RFC 1950, with Adler-32) is not read: a zlib
 * stream is two bytes of header, raw DEFLATE and four of Adler-32.
 */

/* What lpk_inflate_start decodes. */
typedef enum {
    LPK_INFLATE_RAW = 1,     /* raw DEFLATE, RFC 1951: blocks and nothing around them */
    LPK_INFLATE_GZIP = 2     /* gzip, RFC 1952: one member or more, then only zeros */
} lpk_inflate_format;

/*
 * How lpk_inflate_start is to decode a stream, and how much of it. Fields
 * left at zero are the strictest, so one that is forgotten refuses streams
 * and never lets one through:
 *
 *   format       what the input is. 0, as any value but the two above,
 *                makes every step fail with LC_ERR_INVAL.
 *   one_member   for gzip, where the stream ends. false: at the end of the
 *                input, every byte of which must be a member's, or a zero
 *                after the last. true: at the end of the first member's
 *                trailer, where the input consumed stops, marked or not;
 *                what follows is not looked at, and is the caller's to
 *                judge. Raw DEFLATE always ends so, at its last block, and
 *                takes no notice of it.
 *   max_output   the most bytes of output, those of every member together.
 *                0 allows only a stream that gives none, and LPK_UNLIMITED
 *                is no limit.
 */
typedef struct {
    lpk_inflate_format format;
    bool     one_member;
    uint64_t max_output;
} lpk_inflate_options;

/*
 * A decoding in progress: lpk_inflate_start begins one, lpk_inflate_step
 * feeds it.
 *
 * It is a plain struct, 39,800 bytes on both arches, with nothing to free:
 * static, in an allocation or on a stack big enough. Its fields are
 * lightpack's, but for the first three, which a program may read:
 *
 *   input_total    the bytes lpk_inflate_step has consumed since the start
 *   output_total   the bytes it has produced since the start
 *   error_offset   after LC_ERR_BADMSG, where the stream is wrong: the
 *                  offset from the first byte of input, counted as
 *                  input_total counts, of the byte that holds the last bit
 *                  the decoder read when it found the error. The decoder
 *                  reads each field of the stream whole before it judges
 *                  it, so that is the byte where the wrong field ends: the
 *                  second bit of a block type of 3, the last bit of a
 *                  distance that reaches too far back, the fourth byte of
 *                  a CRC-32 that does not match. When the input ends
 *                  before the stream does, it is the length of the input,
 *                  the offset of the first byte missing. After LC_ERR_FBIG
 *                  it is, counted the same way, where the literal, the
 *                  match or the stored byte ends that gives the first byte
 *                  past max_output.
 *
 * The rest is the bit buffer, the mode and the field in progress, the
 * Huffman tables of the block being decoded, the code lengths they are
 * made from, and the window of the last 32 KiB of output, which a match
 * can reach back into across steps. The state is trusted and the input is
 * not: no input makes a step reach outside its buffers and the state, but
 * a state that lpk_inflate_start did not begin, or whose fields but the
 * three above a program changed, may.
 */
typedef struct {
    uint64_t input_total;
    uint64_t output_total;
    uint64_t error_offset;

    uint64_t bits;              /* bits read and not yet used, the next lowest */
    uint64_t member_output;     /* bytes of output of the member in progress */
    uint64_t input_end;         /* where the first mark put the input's end, or UINT64_MAX */
    uint64_t max_output;        /* the most output_total may be */
    uint32_t bit_count;         /* how many bits bits holds */
    uint32_t mode;              /* what the decoder reads next */
    int32_t  error;             /* the error a failed step returns again */
    uint32_t format;            /* LPK_INFLATE_RAW or LPK_INFLATE_GZIP */
    uint32_t final_block;       /* 1 when the block in progress is the last */
    uint32_t tables;            /* what the tables hold: no code, the fixed, a block's */
    uint32_t crc;               /* of the gzip header so far, then of the member's output */
    uint32_t window_next;       /* where the next byte of output goes in window */
    uint32_t length;            /* left of a match, a stored block or a header field */
    uint32_t distance;          /* of the match in progress */
    uint32_t extra;             /* extra bits of the length or distance in progress */
    uint32_t value;             /* a field of bytes read so far */
    uint32_t have;              /* how many parts of the field in progress are in */
    uint32_t gzip_flags;        /* FLG of the member's header */
    uint16_t literal_codes;     /* HLIT + 257 */
    uint16_t distance_codes;    /* HDIST + 1 */
    uint16_t length_codes;      /* HCLEN + 4 */
    uint16_t one_member;        /* 1 when gzip ends with its first member */
    uint16_t literal_first[16]; /* by length, the first code past the table's 10 bits */
    uint16_t literal_count[16];
    uint16_t literal_index[16];
    uint16_t distance_first[16];
    uint16_t distance_count[16];
    uint16_t distance_index[16];
    uint32_t literal_table[1024];
    uint32_t distance_table[256];
    uint32_t literal_long[288];
    uint32_t distance_long[32];
    uint8_t  lengths[320];
    uint8_t  window[32768];
} lpk_inflate_state;

/*
 * Begin decoding a stream in state, from its first byte, as *options says.
 *
 * LPK_INFLATE_RAW reads raw DEFLATE: blocks, the last of which ends the
 * stream. LPK_INFLATE_GZIP reads gzip: a member, and after it more members,
 * which decode as one stream, or zeros, which are skipped, as gzip -dc
 * does, to the end of the input; or with one_member the first member alone.
 * Whatever state held before is dropped. Options that make no sense are
 * reported by the first step, and by each one after it.
 *
 * It keeps a copy of the options, and sets only the fields that say where
 * decoding stands, not the tables or the window, which a step fills before
 * it reads them, so it is cheap enough to call for each stream.
 */
[[gnu::nonnull(1, 2)]]
void lpk_inflate_start(lpk_inflate_state *state, const lpk_inflate_options *options);

/*
 * Decode what it can of the input_size bytes at input into the
 * output_size bytes of room at output, and say whether the stream needs
 * input, needs room or has ended.
 *
 * It is a step as <lightpack/stream.h> describes it: there are the sizes,
 * the mark of the last input, the errors and what follows the end. Bytes
 * it consumed but could not use yet, such as half of a Huffman code, it
 * keeps in the state.
 *
 * On success .value is:
 *
 *   LPK_NEEDS_INPUT  it consumed all input_size bytes and the stream goes
 *                    on: give it the next input.
 *   LPK_NEEDS_ROOM   it wrote all output_size bytes and has more: give it
 *                    room, and the input it did not consume.
 *   LPK_DONE         the stream has ended. Raw DEFLATE ends with its last
 *                    block, and *consumed then stops at the byte that
 *                    holds the block's last bit, so what follows the
 *                    stream, as in a zip file, is left to the caller. gzip
 *                    ends only at the end of the input, once the caller has
 *                    marked it: every member's header and trailer checked,
 *                    then nothing or only zero bytes. With one_member it
 *                    ends with the first member's trailer, checked too, and
 *                    *consumed stops there.
 *
 * LC_ERR_BADMSG says the stream is corrupt, and state->error_offset where:
 *
 *   - a code that is over-subscribed, or incomplete, but for the two that
 *     RFC 1951 allows: a literal/length or distance code of a single
 *     symbol of length 1, whose other code of one bit is an error, and a
 *     distance code of no symbol, after which any match is an error;
 *   - a block type of 3; a dynamic block with more than 286 literal/length
 *     codes or 30 distance codes; a code-length repeat of the length
 *     before with none before it, or a repeat past the last length; a
 *     literal/length code with no end-of-block;
 *   - a literal/length code of 286 or 287, or a distance code of 30 or 31,
 *     which DEFLATE does not define; a distance that reaches before the
 *     start of the output of its stream or gzip member;
 *   - a stored block whose length and its complement disagree;
 *   - in gzip, a header without 31, 139 and method 8, with a reserved flag
 *     set or a header CRC that does not match; a trailer whose CRC-32 or
 *     size, modulo 2^32, is not the member's; and, without one_member, a
 *     byte after a member that is neither a zero nor the first of another
 *     member, or a byte other than zero after a zero, which gzip -dc warns
 *     of, or fails on, and exits with status 2 or 1;
 *   - input that ends before the stream does, once marked.
 *
 * LC_ERR_FBIG says the stream gives more than max_output bytes, and
 * state->error_offset where it does. The steps have then produced its first
 * max_output bytes, of a match too the part that fits.
 *
 * LC_ERR_INVAL says state was begun with no format lpk_inflate_start knows,
 * or the step was given input past the end of the input that a step
 * before it marked, or marked another end. It then reads and writes no
 * byte, and error_offset stays 0.
 *
 * Its work grows with the bytes it consumes and produces and with the
 * block headers among them, for each of which it builds tables of a fixed
 * size; a step that can consume and produce nothing, as with no input and
 * no room, returns at once.
 *
 * input may be NULL when input_size is 0, and output when output_size is
 * 0. Neither may overlap the other or state.
 */
[[nodiscard, gnu::nonnull(1, 7, 8)]]
lc_result lpk_inflate_step(lpk_inflate_state *state, const void *input, size_t input_size,
                          bool last_input, void *output, size_t output_size,
                          size_t *consumed, size_t *produced);

#endif /* LIGHTPACK_DEFLATE_H */
