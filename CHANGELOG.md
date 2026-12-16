# Changelog

## 0.0.1

lightpack's first release: the DEFLATE and gzip decoder and the CRC-32 of lightc 0.2.1, in a library of their own under the prefix `lpk_`, with a limit on the output a stream may give. Its version is 0.0.1, and its ABI tag `lpk_abi_0_0`. It builds on lightc 0.2.1 or newer, which its submodule pins, for Linux on x86_64 and aarch64.

It is a first release, in two ways. Its API may still change: before 1.0 a minor release may change it, and 0.1.0's notes will say how. And its fuzzing has not reached the 24 CPU-hours that lightpack's codec gate asks of a codec, which 0.1.0 waits for: `fuzz_inflate`, which holds the decoder to zlib, had run for under two CPU-hours on GitHub's runners by 16 December 2026, on both arches, and found nothing.

### Moving from lightc's decoder: rename, set a limit on output, mark the end of the input once, and link liblightpack.a before liblightc.a

- Include `<lightpack/deflate.h>` where a program included `<lightc/deflate.h>`, and `<lightpack/crc32.h>` for `lc_crc32_add` of `<lightc/digest.h>`, and rename: `lc_inflate_state`, `lc_inflate_start` and `lc_inflate_step` are `lpk_inflate_state`, `lpk_inflate_start` and `lpk_inflate_step`; `LC_INFLATE_RAW` and `LC_INFLATE_GZIP` are `LPK_INFLATE_RAW` and `LPK_INFLATE_GZIP`; `LC_INFLATE_NEEDS_INPUT`, `LC_INFLATE_NEEDS_ROOM` and `LC_INFLATE_DONE` are `LPK_NEEDS_INPUT`, `LPK_NEEDS_ROOM` and `LPK_DONE`, of `lpk_status` in `<lightpack/stream.h>`; and `lc_crc32_add` is `lpk_crc32_add`. A step takes the arguments it took.

- `lpk_inflate_start` takes an `lpk_inflate_options` where `lc_inflate_start` took a format: `.format`, `.one_member` and `.max_output`. Options left at zero are the strictest. A `max_output` of 0 allows only a stream that gives no output, so set the most a stream may give, or `LPK_UNLIMITED` for no limit, as lightc's decoder had; a stream that goes past it fails with `LC_ERR_FBIG`, and `error_offset` says where. A `one_member` of false decodes gzip as lightc's decoder did, every member to the end of the input.

- Mark the end of the input once. After a step marked with `last_input`, the steps that follow take the rest of the input up to that end, in pieces of any size, and one that reaches it may mark it again. A step given input past it, or marked short of it, fails with `LC_ERR_INVAL` before it reads or writes a byte, and the stream has failed. With lightc's decoder, a later mark moved the end.

- Link `liblightpack.a` before `liblightc.a`, with lightc's flags. Each object compiled with lightpack's headers refers to `lpk_abi_0_0`, which `liblightpack.a` defines, so headers and a library of two minor versions fail to link, naming the tag, instead of running with a state laid out two ways.

### Added

- `<lightpack/stream.h>`: the contract each codec's steps keep. A step takes input and room of any size, 0 too, and says why it stopped: `LPK_NEEDS_INPUT`, `LPK_NEEDS_ROOM` or `LPK_DONE`. Where a stream is cut into steps changes nothing. A corrupt or cut-short stream fails with `LC_ERR_BADMSG`, and one that gives more than its limit with `LC_ERR_FBIG`, each with the offset where it does; after a failure or `LPK_DONE` every step returns the same and touches no byte. A codec makes no system call, allocates nothing, keeps no state but the caller's, and reads and writes no byte outside the input, the room and the state.
- `<lightpack/deflate.h>`: `lpk_inflate_start` and `lpk_inflate_step`, raw DEFLATE (RFC 1951) or gzip (RFC 1952) decoded as a stream, in the caller's `lpk_inflate_state` of 39,800 bytes. gzip's header CRC, CRC-32 and size are checked, and members one after another decode as one stream, with only zero bytes after the last, as `gzip -dc` does; with `one_member`, the first member alone, what follows it left to the caller.
- `<lightpack/crc32.h>`: `lpk_crc32_add(crc, data, length)`, gzip's CRC-32, started at 0 and chained as zlib's `crc32()`.
- `<lightpack/version.h>`: `LPK_VERSION_MAJOR`, `LPK_VERSION_MINOR` and `LPK_VERSION_PATCH`, `LPK_VERSION_STRING` and `lpk_version()`, and the ABI tag. Every header includes it.

### Build and CI

- `./configure` builds release (the default), debug, tiny or ubsan against lightc, which it finds as `LIGHTC=`, the submodule or `../lightc`, and prints the version it read. `ninja test` runs the suites; `ci/crc32-check.sh` holds the CRC-32 to gzip's trailers; `ci/inflate-check.sh` decodes gzip files to `gzip -dc`'s bytes, or each gzip layer of an OCI image to its `diff_id`; `ci/headers.sh` compiles each header alone, as C23 and as C17.
- The hosted lane, `./configure hosted`, builds `fuzz_inflate` with clang against glibc, under ASan and UBSan: it decodes each input with lightpack and with zlib, whole and in pieces, with the stream contract's checks at every step. `ninja hosted-test` runs it over its corpus.
- CI, on x86_64 and aarch64: gcc 14 in each mode, the hosted lane over the corpus, the headers, and real gzip layers decoded against `gzip -dc`.
- The nightly fuzzing runs `fuzz_inflate` for ten minutes on each arch, from the last night's corpus. A failure's details stay private until its fix is released: they go only into an artifact encrypted to the maintainer's key, and the run's public log and summary say only that the target failed.
