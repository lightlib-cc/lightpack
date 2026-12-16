/*
 * stream_contract.h: what <lightpack/stream.h> promises of every step of a
 * codec, as checks. Each codec's suite and its fuzz target call them after
 * each step, so all the codecs are held to one contract, in one place.
 *
 * It includes no libc header and prints nothing, as the suites run on
 * lightc alone and the targets on glibc: a check returns NULL, or the words
 * for what was broken, which its caller reports in its own way.
 *
 * A driver fills a stream_contract with what it knows of the stream, zeros
 * in the rest, and after each step calls stream_contract_check with what
 * the step was given and what it did. The first step marked last says
 * where the input ends, and the checks hold each step after it to that
 * end. One whose input stops short of it, unmarked, or reaches it, marked
 * or not, is held to the rest of the contract. One given input past the
 * end, or marked short of it, must fail with LC_ERR_INVAL, consuming and
 * producing nothing, with the totals as they were and error_offset 0: it
 * fails the stream. That it reads and writes no byte is for the driver to
 * see. Once a step has failed or ended the stream, the driver calls one or
 * more steps more and gives each of them to
 * stream_contract_check_after_end.
 */
#ifndef LIGHTPACK_STREAM_CONTRACT_H
#define LIGHTPACK_STREAM_CONTRACT_H

#include <lightpack/stream.h>

/* One step: what it was given, what it returned, and the three fields that
 * a program may read of the state, as they were after it. */
typedef struct {
    size_t    given;            /* input_size */
    bool      last;             /* last_input */
    size_t    room;             /* output_size */
    lc_result result;
    size_t    consumed;
    size_t    produced;
    uint64_t  input_total;
    uint64_t  output_total;
    uint64_t  error_offset;
} stream_step;

typedef struct {
    /* The driver's. */
    uint64_t max_output;        /* of the options */
    bool     takes_all;         /* LPK_DONE comes only with every byte of the input
                                 * consumed and its end marked, as gzip's does */

    /* The checks', from zero. */
    uint64_t input_total;       /* consumed so far, as the steps said */
    uint64_t output_total;      /* and produced */
    bool     marked;            /* a step was marked last */
    uint64_t end;               /* then where the first mark put the input's end */
    stream_step ended;          /* the step that failed or ended the stream */
} stream_contract;

/* Check one step, which came after the ones checked before. */
static inline const char *stream_contract_check(stream_contract *c, const stream_step *step) {
    /* A step that would move the end of the input, later or earlier, is
     * found in what it was given, before it reads or writes a byte. */
    if (c->marked) {
        uint64_t left = c->end - c->input_total;
        if (step->given > left || (step->last && step->given != left)) {
            c->ended = *step;
            if (step->result.error != LC_ERR_INVAL)
                return step->given > left ? "input past the marked end, and not LC_ERR_INVAL"
                                          : "a mark short of the marked end, and not LC_ERR_INVAL";
            if (step->consumed != 0 || step->produced != 0) return "LC_ERR_INVAL, and the step consumed or produced";
            if (step->input_total != c->input_total || step->output_total != c->output_total)
                return "LC_ERR_INVAL, and a total changed";
            if (step->error_offset != 0) return "LC_ERR_INVAL, and error_offset was set";
            return NULL;
        }
    } else if (step->last) {
        c->marked = true;
        c->end = c->input_total + step->given;
    }

    if (step->consumed > step->given) return "consumed more than its input";
    if (step->produced > step->room) return "produced more than its room";
    c->input_total += step->consumed;
    c->output_total += step->produced;
    if (step->input_total != c->input_total) return "input_total is not the bytes consumed";
    if (step->output_total != c->output_total) return "output_total is not the bytes produced";
    if (c->output_total > c->max_output) return "produced more than max_output";
    bool at_end = c->marked && c->input_total == c->end;

    if (step->result.error != 0) {
        c->ended = *step;
        if (step->result.error != LC_ERR_BADMSG && step->result.error != LC_ERR_FBIG)
            return "an error other than LC_ERR_BADMSG and LC_ERR_FBIG";
        if (step->error_offset > c->input_total) return "error_offset is past the input consumed";
        if (step->result.error == LC_ERR_FBIG) {
            if (c->output_total != c->max_output) return "LC_ERR_FBIG before max_output bytes";
            if (step->error_offset == c->input_total) return "LC_ERR_FBIG at a byte not consumed";
        }
        return NULL;
    }
    /* A step that says it needs input or room has used up what it was
     * given of it. So one given a byte of each makes progress, and steps
     * that are given some always come to an end. */
    switch (step->result.value) {
    case LPK_NEEDS_INPUT:
        if (step->consumed != step->given) return "LPK_NEEDS_INPUT with input left";
        if (at_end) return "LPK_NEEDS_INPUT past the marked end of the input";
        return NULL;
    case LPK_NEEDS_ROOM:
        if (step->produced != step->room) return "LPK_NEEDS_ROOM with room left";
        if (c->output_total == c->max_output) return "LPK_NEEDS_ROOM for more than max_output bytes";
        return NULL;
    case LPK_DONE:
        c->ended = *step;
        if (c->takes_all && !at_end) return "LPK_DONE before the marked end of the input";
        return NULL;
    default:
        return "a value other than LPK_NEEDS_INPUT, LPK_NEEDS_ROOM and LPK_DONE";
    }
}

/* Check a step after the one that failed or ended the stream: it says the
 * same and does nothing. That it touches no byte of its buffers is for the
 * driver to see, which gives it ones that may not be touched. */
static inline const char *stream_contract_check_after_end(const stream_contract *c, const stream_step *step) {
    const stream_step *ended = &c->ended;
    if (step->result.error != ended->result.error) return "after the end, another error";
    if (ended->result.error == 0 && step->result.value != ended->result.value)
        return "after the end, another value";
    if (step->consumed != 0 || step->produced != 0) return "after the end, a step consumed or produced";
    if (step->input_total != ended->input_total || step->output_total != ended->output_total)
        return "after the end, a total changed";
    if (step->error_offset != ended->error_offset) return "after the end, error_offset changed";
    return NULL;
}

#endif /* LIGHTPACK_STREAM_CONTRACT_H */
