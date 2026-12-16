#ifndef LIGHTPACK_STREAM_H
#define LIGHTPACK_STREAM_H

#include <lightc/types.h>
#include <lightpack/version.h>

/*
 * The streaming contract, which every codec of lightpack keeps.
 *
 * A codec turns a stream of input into a stream of output, a step at a
 * time, in a state that the caller owns:
 *
 *   void      lpk_CODEC_start(state, &options);
 *   lc_result lpk_CODEC_step(state, input, input_size, last_input,
 *                            output, output_size, &consumed, &produced);
 *
 * Its header says what it reads and writes, what its options are, and all
 * that makes a stream corrupt. The rest is the same for each, and is here.
 *
 * A step. It takes what it can of the input_size bytes at input, writes
 * what it can into the output_size bytes of room at output, and says in
 * .value why it stopped: an lpk_status. Any size will do, 0 too, but for
 * input past the end that a step marked (below). *consumed is the count
 * of input bytes it took, the first of the ones given, and *produced the
 * count of bytes it wrote, at the start of the room. The next step is
 * given the input after the consumed bytes, and the room may be the same
 * buffer again, as what the codec must remember it keeps in the state.
 * Where a stream is cut into steps changes nothing: the output, the end
 * and an error's place are the same in one piece and a byte at a time. A
 * step given a byte of input and a byte of room makes progress, ends the
 * stream or fails, and one that can do nothing returns at once.
 *
 * The end of the input. last_input says that the stream's input ends with
 * the input_size bytes at input: no more will follow them. The state keeps
 * where that is, and from then on a stream that needs input past it is
 * corrupt. A step that stops before it, for want of room, leaves the rest
 * to the steps after. Their input is the rest of the input up to the end,
 * in pieces of any size, 0 too, and nothing past it. A piece that reaches
 * the end may be marked again, which marks the same end; one that stops
 * short of it is not marked. A step given a byte past the end, or marked
 * short of it, would move the end, later or earlier: its caller has lost
 * track of where its input ends, and the step fails with LC_ERR_INVAL.
 * Until the first mark, the end of the input is only the end of a step's.
 * A stream cut short is found only with the mark, so a caller that has no
 * more input says so.
 *
 * Errors. A step fails with:
 *
 *   LC_ERR_BADMSG  the stream is corrupt, or ends before it is whole.
 *   LC_ERR_FBIG    it gives more output than its options allow.
 *   LC_ERR_INVAL   its options are not ones lpk_CODEC_start knows, or the
 *                  state was never begun; or its input goes past the end
 *                  that a step before it marked, or it marks another end.
 *
 * After the first two the state's error_offset says where, as an offset
 * from the first byte of input. *consumed and *produced say how far the
 * step got, and the output it wrote is what the stream gave up to there.
 * That output came before the error, and no check of the stream's end has
 * passed over it: a caller that must not act on a part of a stream keeps
 * it aside until LPK_DONE.
 *
 * LC_ERR_INVAL is a fault of the call, not of the stream. The step finds
 * it in its arguments and the state, before it reads or writes a byte:
 * *consumed and *produced are 0, and error_offset is not set, so after
 * lpk_CODEC_start it is still 0. It ends the stream as the others do.
 *
 * After the end. Once a step has failed or said LPK_DONE, every further
 * one returns the same, consumes and produces nothing, and reads and
 * writes no byte of input or output. Only another start ends that.
 *
 * Limits. A small input can give a large output: over 1,000 bytes for each
 * one in DEFLATE. So each decoder's options hold max_output, the most
 * bytes it may give from its start to its end. It writes up to that many
 * and no further, whatever the room, and fails with LC_ERR_FBIG when the
 * stream goes on to another; a stream of exactly max_output bytes ends as
 * it should. Options left at zero are the strictest: a limit that is
 * forgotten is 0, and allows no output. LPK_UNLIMITED is for a caller that
 * wants none, or that keeps one of its own.
 *
 * What a codec never does. It makes no system call, allocates nothing and
 * keeps no state but the caller's: a signal handler or the child of a raw
 * clone may call it, and threads may run codecs at once, each with a state
 * of its own. It reads no byte outside the input it is given, and writes
 * none outside the room and the state, whatever the input holds.
 */

/* What a step says, in its .value, when it succeeds. */
typedef enum {
    LPK_NEEDS_INPUT = 1,    /* it consumed all its input, and the stream goes on */
    LPK_NEEDS_ROOM = 2,     /* it filled all its room, and has more to write */
    LPK_DONE = 3            /* the stream has ended, and was whole and right */
} lpk_status;

/* A max_output of no limit. */
#define LPK_UNLIMITED UINT64_MAX

#endif /* LIGHTPACK_STREAM_H */
