# Typed local snapshot reads

This proposal models only the values read from one already-valid, stable 12-byte CPU-local record. Offsets are zero-based from the start of that record.

| Python reference | Hosted C export | Bytes used | Result |
| --- | --- | --- | --- |
| `read_byte` | `w29_read_byte` | 8 only | Unsigned octet, zero-extended (`0` to `255`) |
| `read_word` | `w29_read_word` | 8, 9, 10, 11 | Unsigned 32-bit word, with offset 8 least significant in the modeled layout |

For example, `e1 23 45 67` at offsets 8–11 yields `0x000000e1` from the byte reader and `0x674523e1` from the word reader. Bytes 0–7 do not contribute to either result. Neither reader writes to the record, its neighbors, or an output buffer. The C implementation uses a `const` byte input and assembles the word explicitly, independent of host byte order and without a word-pointer cast.

## Evidence and modeling choices

- **s1:3,5–12** gives the 12-byte local snapshot context and limits the C operations to typed reads at offset 8, with no writes or target selection/calls.
- **s3:13** shows `lbu a0,0x8(a0)` for the byte case, including zero extension. **s2:17,23–25** shows the saved snapshot pointer and `c.lw a0,0x8(s0)` for the word case after a diagnostic call. These are the loaded values, not the wrappers' eventual return value of `1` (s3:6–9, s2:7–9).
- The word is modeled as a little-endian 32-bit bit pattern. The native load mnemonic alone does not establish byte order. The lane fixtures make the chosen byte order explicit; disagreement with the canonical library is a test failure, not an instruction to swap bytes. The hosted C ABI below is a comparison contract, not an ABI recovered from the snippets.

The Python functions accept `bytes`, `bytearray`, or a one-dimensional, contiguous byte `memoryview` of exactly 12 bytes. Their shape check is only a host API check. The C caller provides the readable record; there is no transport or admission logic. Fixtures are fixed synthetic local memory, not serialized requests. Nothing here builds or sends mailbox commands, invokes native wrappers, overrides branches, or binds hardware.

## Build and test locally

Use Python 3.10+ (standard library only). Without a library, run the reference tests:

```sh
python3 -m unittest -v test_kernels
```

On a hosted ELF system (for example Linux), build the independent proposal and check it against the fixed values:

```sh
mkdir -p build
cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -fPIC -shared \
  proposal.c -o build/libproposal.so
python3 test_kernels.py --proposal build/libproposal.so
```

For parity, additionally pass a **separately supplied, trusted hosted library** for the same host and calling convention. It is not built or substituted by this proposal:

```sh
python3 test_kernels.py --proposal build/libproposal.so \
  --canonical /path/to/canonical-hosted.so
```

Both libraries must export `w29_read_byte` and `w29_read_word`, each taking one pointer to the first byte of a `const uint8_t` record. The proposal returns `uint32_t` for both, as does the default comparison ABI. If the canonical library's documented byte return type is `uint8_t`, add `--canonical-byte-abi u8`; that mode checks its unsigned typed value, not any bits beyond that return type. The word return is always `uint32_t`. Use the documented ABI: the runner does not guess it or mask full-width results. Loading a shared library runs local native code, so pass only trusted hosted libraries.

Each callable is checked on ten full records with literal expected results. Cases isolate each upper lane, cover zero, `0x7f`/`0x80`, `0xff`, a word with bit 31 set, and identical payloads with different opaque prefixes. For each guarded call the test checks the entire record and both adjacent eight-byte canaries. Parity compares the two independently loaded functions on fresh, identical buffers and checks their result against the Python reference and literal expectation. Omission of `--canonical` skips parity; a requested but unloadable library, missing export, mismatch, or changed byte fails. Aliases of the same library file are rejected; independent provenance is supplied by the caller, not established by a path check.

The canaries check visible memory after each call, not transient writes or writes outside the arena. Neither these checks nor hosted parity establish native instruction behavior or any device result. Build and runtime checks have not been executed here; the source catalogue supplies no canonical hosted artifact.
