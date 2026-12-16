/*
 * inflate-speed: how fast lpk_inflate_step of <lightpack/deflate.h> decodes.
 * ninja inflate-speed builds it, for the arch and mode configure chose, as
 * build/inflate-speed; neither ninja nor ninja test does.
 *
 *   build/inflate-speed [-r] FILE...
 *       Reads each file whole, gzip or with -r raw DEFLATE, and decodes it
 *       five times two ways: in one step, from all its bytes into room for
 *       all its output, and in steps of 64 KiB of input into the same 64
 *       KiB of room, as a program that writes what it decodes to a pipe
 *       would. Both must give the same bytes. For each way it prints the
 *       best of the five in MB/s of output (10^6 bytes a second), and then
 *       the output's size.
 *
 *   build/inflate-speed [-r] -e EXPECTED FILE
 *       The same for one file, whose output must also be the bytes of the
 *       file EXPECTED, such as gzip -dc's output:
 *
 *         gzip -dc < big.tar.gz > big.tar
 *         build/inflate-speed -e big.tar big.tar.gz
 *
 *   build/inflate-speed -c [-r] < FILE.gz > FILE
 *       Decodes standard input to standard output in steps of 64 KiB, as
 *       gzip -dc does, for timing the whole program against it:
 *
 *         time build/inflate-speed -c < big.tar.gz > /dev/null
 *         time gzip -dc < big.tar.gz > /dev/null
 *
 * It exits 1 when a stream is corrupt, saying where, or when an output is
 * not the bytes it must be, saying which byte differs first, and 2 when a
 * file cannot be read or memory allocated.
 */

#include <lightpack/deflate.h>
#include <lightc/format.h>
#include <lightc/heap.h>
#include <lightc/io.h>
#include <lightc/string.h>
#include <lightc/syscall.h>
#include <lightc/time.h>

#define PIECE ((size_t)65536)

static lpk_inflate_state state;
static uint8_t in_piece[PIECE], out_piece[PIECE];

static bool is(const char *arg, const char *flag) {
    return lc_string_equal(arg, lc_string_length(arg), flag, lc_string_length(flag));
}

/* Begin format in state with no limit on its output: the files are the
 * user's own, to be decoded to their end, as gzip -dc does. */
static void start(lpk_inflate_format format) {
    lpk_inflate_options options = { .format = format, .max_output = LPK_UNLIMITED };
    lpk_inflate_start(&state, &options);
}

static void say_corrupt(const char *name, lc_result r) {
    if (r.error == LC_ERR_BADMSG)
        LC_PRINT_LINE(STDERR, "inflate-speed: ", name, ": corrupt at byte ", state.error_offset);
    else
        LC_PRINT_LINE(STDERR, "inflate-speed: ", name, ": ", lc_error_name(r.error));
}

/* -c: standard input to standard output, a piece at a time. */
static int stream(lpk_inflate_format format) {
    start(format);
    size_t have = 0, at = 0;
    bool last = false;
    for (;;) {
        if (at == have && !last) {
            lc_sysret n = lc_kernel_read_retry(STDIN, in_piece, PIECE);
            if (n < 0) {
                LC_PRINT_LINE(STDERR, "inflate-speed: cannot read: ", lc_error_name((int32_t)-n));
                return 2;
            }
            have = (size_t)n;
            at = 0;
            last = n == 0;
        }
        size_t consumed, produced;
        lc_result r = lpk_inflate_step(&state, in_piece + at, have - at, last, out_piece, PIECE, &consumed,
                                      &produced);
        at += consumed;
        if (produced > 0 && lc_kernel_write_all(STDOUT, out_piece, produced) < 0) {
            LC_PRINT_LINE(STDERR, "inflate-speed: cannot write");
            return 2;
        }
        if (r.error) {
            say_corrupt("standard input", r);
            return 1;
        }
        if (r.value == LPK_DONE) return 0;
    }
}

/* The offset of the first of the size bytes at a and b that differs, or
 * size when none does. */
static size_t first_difference(const uint8_t *a, const uint8_t *b, size_t size) {
    if (size == 0 || lc_bytes_compare(a, b, size) == 0) return size;
    size_t i = 0;
    while (i < size && a[i] == b[i]) i++;
    return i;
}

/*
 * Decode the size bytes at data in steps of PIECE into out_piece. Returns
 * the output's size, or the error.
 */
static lc_result by_pieces(lpk_inflate_format format, const uint8_t *data, size_t size) {
    start(format);
    size_t at = 0;
    for (;;) {
        size_t n = size - at < PIECE ? size - at : PIECE, consumed, produced;
        lc_result r = lpk_inflate_step(&state, data + at, n, at + n == size, out_piece, PIECE, &consumed,
                                      &produced);
        at += consumed;
        if (r.error) return r;
        if (r.value == LPK_DONE) return lc_ok((int64_t)state.output_total);
    }
}

/*
 * Decode as by_pieces does, and say whether the output is the want_size
 * bytes at want, no more and no fewer. When it is not, *at is the offset of
 * the first byte that differs, or that only one of the two has, or where an
 * error stopped the decoder.
 */
static bool pieces_give(lpk_inflate_format format, const uint8_t *data, size_t size,
                        const uint8_t *want, size_t want_size, size_t *at) {
    start(format);
    size_t in_at = 0;
    *at = 0;
    for (;;) {
        size_t n = size - in_at < PIECE ? size - in_at : PIECE, consumed, produced;
        lc_result r = lpk_inflate_step(&state, data + in_at, n, in_at + n == size, out_piece, PIECE, &consumed,
                                      &produced);
        in_at += consumed;
        size_t left = want_size - *at, common = produced < left ? produced : left;
        size_t same = first_difference(out_piece, want + *at, common);
        *at += same;
        if (same < produced || r.error) return false;
        if (r.value == LPK_DONE) return *at == want_size;
    }
}

/* Decode the size bytes at data in one step into the room at out. */
static lc_result whole(lpk_inflate_format format, const uint8_t *data, size_t size, uint8_t *out, size_t room) {
    start(format);
    size_t consumed, produced;
    lc_result r = lpk_inflate_step(&state, data, size, true, out, room, &consumed, &produced);
    if (r.error) return r;
    if (r.value != LPK_DONE) return lc_err(LC_ERR_INVAL);
    return lc_ok((int64_t)produced);
}

/* MB/s of output from the best of five nanosecond counts. */
static uint64_t megabytes_a_second(uint64_t bytes, int64_t best) {
    return best > 0 ? bytes * 1000 / (uint64_t)best : 0;
}

/* Read the file name whole into *data and *size, or say why it cannot. */
static bool read_file(const char *name, uint8_t **data, size_t *size) {
    lc_result r = lc_file_read_all(name, data, size);
    if (r.error)
        LC_PRINT_LINE(STDERR, "inflate-speed: cannot read ", name, ": ", lc_error_name(r.error));
    return r.error == 0;
}

/* Time the file name, and hold its output to the bytes of the file expected
 * when that is not NULL. Returns the exit status. On a failure it leaves
 * what it allocated to the program's end. */
static int time_file(const char *name, const char *expected, lpk_inflate_format format) {
    uint8_t *data = NULL, *want = NULL;
    size_t size = 0, want_size = 0;
    if (!read_file(name, &data, &size)) return 2;
    if (expected != NULL && !read_file(expected, &want, &want_size)) return 2;
    lc_result r = by_pieces(format, data, size);
    if (r.error) {
        say_corrupt(name, r);
        return 1;
    }
    size_t out_size = (size_t)r.value;
    if (expected != NULL && out_size != want_size) {
        LC_PRINT_LINE(STDERR, "inflate-speed: ", name, ": decodes to ", (uint64_t)out_size, " bytes, where ",
                      expected, " has ", (uint64_t)want_size);
        return 1;
    }

    lc_result_ptr room = lc_heap_allocate(out_size + 1);
    if (room.error) {
        LC_PRINT_LINE(STDERR, "inflate-speed: cannot allocate ", (uint64_t)out_size + 1, " bytes");
        return 2;
    }
    int64_t best_whole = INT64_MAX, best_pieces = INT64_MAX;
    for (int run = 0; run < 5; run++) {
        int64_t start = lc_time_now_ns(LC_CLOCK_MONOTONIC);
        r = whole(format, data, size, room.value, out_size + 1);
        int64_t ns = lc_time_now_ns(LC_CLOCK_MONOTONIC) - start;
        if (r.error || (size_t)r.value != out_size) {
            LC_PRINT_LINE(STDERR, "inflate-speed: ", name, ": one step did not give what steps of 64 KiB did");
            return 1;
        }
        if (ns < best_whole) best_whole = ns;
        start = lc_time_now_ns(LC_CLOCK_MONOTONIC);
        r = by_pieces(format, data, size);
        ns = lc_time_now_ns(LC_CLOCK_MONOTONIC) - start;
        if (r.error) return 1;
        if (ns < best_pieces) best_pieces = ns;
    }
    /* One step's output against the expected bytes, then 64 KiB steps'
     * against one step's, so all three are the same. */
    if (expected != NULL) {
        size_t same = first_difference(room.value, want, out_size);
        if (same < out_size) {
            LC_PRINT_LINE(STDERR, "inflate-speed: ", name, ": one step's output differs from ", expected,
                          " at byte ", (uint64_t)same);
            return 1;
        }
    }
    size_t at;
    if (!pieces_give(format, data, size, room.value, out_size, &at)) {
        LC_PRINT_LINE(STDERR, "inflate-speed: ", name, ": the output of steps of 64 KiB differs from one step's at byte ",
                      (uint64_t)at);
        return 1;
    }
    LC_PRINT_LINE(STDOUT, name, ": in one step ", megabytes_a_second(out_size, best_whole),
                  " MB/s, in steps of 64 KiB ", megabytes_a_second(out_size, best_pieces), " MB/s");
    LC_PRINT_LINE(STDOUT, name, ": ", (uint64_t)out_size, " bytes", expected != NULL ? ", the same as " : "",
                  expected != NULL ? expected : "");
    lc_heap_free(room.value);
    lc_heap_free(want);
    lc_heap_free(data);
    return 0;
}

int main(int argc, char **argv, char **envp) {
    (void)envp;
    bool to_stdout = false;
    const char *expected = NULL;
    lpk_inflate_format format = LPK_INFLATE_GZIP;
    int i = 1;
    for (; i < argc && argv[i][0] == '-'; i++) {
        if (is(argv[i], "-c")) to_stdout = true;
        else if (is(argv[i], "-r")) format = LPK_INFLATE_RAW;
        else if (is(argv[i], "-e") && i + 1 < argc) expected = argv[++i];
        else break;
    }
    if (to_stdout && i == argc && expected == NULL) return stream(format);
    if (to_stdout || i == argc || argv[i][0] == '-' || (expected != NULL && argc - i != 1)) {
        LC_PRINT_LINE(STDERR, "usage: inflate-speed [-r] FILE... | [-r] -e EXPECTED FILE | -c [-r] < FILE > OUTPUT");
        return 2;
    }
    int status = 0;
    for (; i < argc; i++) {
        int s = time_file(argv[i], expected, format);
        if (s > status) status = s;
    }
    return status;
}
