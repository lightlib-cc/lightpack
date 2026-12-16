# lightpack

Compression for programs built on lightc: DEFLATE (RFC 1951) and gzip (RFC 1952) decoding as a stream, and CRC-32, under the prefix `lpk_`.

| Header                  | What it gives                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `<lightpack/stream.h>`  | The contract that every codec's steps keep: `lpk_status`, which says whether a stream needs input, needs room or is done, the errors, and the limit on output. `LPK_UNLIMITED` is no limit                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `<lightpack/deflate.h>` | `lpk_inflate_start` and `lpk_inflate_step`: raw DEFLATE or gzip decoded as a stream, input and room of any size, with no system call, allocation or state but the caller's `lpk_inflate_state` of 39,800 bytes. `lpk_inflate_options` gives the format, the most output a stream may give (`max_output`, 0 until it is set), and whether gzip ends with its first member. A corrupt or cut-short stream gives `LC_ERR_BADMSG`, one that gives more than its limit `LC_ERR_FBIG`, each with the offset where it does, and never a read or write outside the buffers. gzip's header CRC, CRC-32 and size are checked, and members one after another decode as one stream, as `gzip -dc` does |
| `<lightpack/crc32.h>`   | `lpk_crc32_add(crc, data, length)`: gzip's CRC-32, started at 0 and chained as zlib's `crc32()`, eight bytes at a time                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `<lightpack/version.h>` | `LPK_VERSION_MAJOR`, `LPK_VERSION_MINOR` and `LPK_VERSION_PATCH`, `LPK_VERSION_STRING` and `lpk_version()`: the version, which `configure` reads from here. Every header includes it, and each object compiled with them refers to the ABI tag, `lpk_abi_MAJOR_MINOR`, which `liblightpack.a` defines: a program built with the headers of one minor version does not link with the library of another, whose state structs may be laid out otherwise                                                                                                                                                                                                                                      |

## Building

lightpack builds on lightc 0.2.1 or newer. `configure` finds it as `LIGHTC=/path`, then the submodule `lightc/`, which pins v0.2.1, then a sibling checkout `../lightc/`. It configures and builds only the submodule, in lightpack's mode; another tree must already have its `build/liblightc.a`.

```sh
git submodule update --init
./configure debug          # or release (the default), tiny, ubsan; ./configure clean removes build/
ninja                      # build/liblightpack.a and the suites
ninja test                 # the suites, and the regress programs of fixed defects once there are any
ninja crc32-check && sh ci/crc32-check.sh             # the CRC-32 against gzip's trailer
ninja inflate-speed && sh ci/inflate-check.sh FILE.gz # decode gzip files with build/inflate-speed -c and gzip -dc, which must agree
./configure hosted && ninja hosted-test   # fuzz_inflate against zlib, with clang against glibc, over its corpus
sh ci/headers.sh gcc clang # each public header alone, as C23 and as C17
```

`ci/inflate-check.sh --oci DIR` decodes each gzip layer of an OCI image layout and holds it to the layer's diff_id, and `--speed` times the decoder against `gzip -dc`. `tools/deflate-fixtures.py` made the fixtures of `tests/fixtures/deflate/`, which `test_inflate` decodes.

A program links `liblightpack.a` before `liblightc.a`, with lightc's flags. The suites use lightc's `tests/test.h` and its runner, `tests/run.sh`, and the fuzz target its `tests/fuzz/fuzz.h`, from the lightc tree that `configure` finds. `ci/fuzz.sh` says how to fuzz a target and how to add one.

## License

MIT, as lightc's: see `LICENSE`.
