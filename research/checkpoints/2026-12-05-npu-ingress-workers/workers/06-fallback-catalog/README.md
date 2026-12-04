# Ordinary dynamic fallback, 4ff8

`fallback_4ff8_model` returns a 32-bit emulated address, not a host pointer. This is an isolated source model, **not** a target for the selected `5200` dispatch. The stock `5200` calls the dynamic fallback with group 1 for ordinary types through `0x80` and group 0 for `0x81..0xff`; its conversion of `0x3e878000` to zero is outside this model (s3:48–61,84–85). The selected dispatch remains untouched (s1:3, s4:23–31).

## Source and effects

The RV32 instructions in s2 are authoritative for widths and ordering. Cache entries are 8 bytes: a key halfword at `+0` and an address word at `+4`. Definitions are 8 bytes: a key halfword at `+0`, a tag byte at `+2`, and a size word at `+4`. The directory uses only the pointer word at `0x8401b1f0 + 8*group`. The cache scan stops at a hit or the acquired count; the definition scan stops at a hit or `0xffff`. Neither scan touches padding. A miss in the cache reads the attempts word, directory pointer and first definition key, in that order, then increments attempts before processing the first key (s2:103–165).

- Cache hit: log the type and cached word (including cached zero) while held, release, return that word. No allocation-state writes.
- Definition match: use `0x3e800000` at cursor zero and skip the tag read. Otherwise align the start to 16 for tag 1, 32 for tag 0, or leave it unrounded for other tags. Compare the **start**, not the extent, to the inclusive unsigned maximum `0x3e877ffe`. On success the new cursor is the chosen start offset plus size, as RV32 word arithmetic (s2:192–224,238–247).
- Definition sentinel without a match: append a cached zero address, reset the cursor to zero, and increment the cache count. This is a native committing miss, not a read-only refusal.
- Quota refusal (`cursor >= 0x78000` **and** `count >= 100`): release, log type/cursor/count, return `0x3e878000`. No allocation-state writes. Start-address refusal: log type/cursor/count/computed start, release, return `0x3e878000`. That exit leaves cache, cursor and count unchanged, **but the earlier attempt increment remains**. Making it fully write-free would change the observed routine.

The calls to `0x840064b4` and `0x8400651c` carry the lock address `0x3e901bcc`; there is no extra explicit fence in 4ff8. Logger `0x840048f4` receives format addresses `0x8401b2f8` (hit), `0x8401b32c` (start), or `0x8401b2ac` (quota), resolved from s2:179–182,208–212,233–235. `w19.h` is an unchanged local copy of s6. The start diagnostic needs five register words including the format, so it uses a local `w19_4ff8_call5` extension instead of losing `a4` with the four-word W19 hook.

## Checks to run in this private directory

```sh
cc -std=c11 -O2 -DW19_HOSTED -Wall -Wextra -Werror \
  fallback_4ff8.c test_fallback_4ff8.c -o test_fallback_4ff8
./test_fallback_4ff8

# Compile only; do not link or run against firmware or hardware.
clang --target=riscv32 -march=rv32imac_zicsr -mabi=ilp32 \
  -std=c11 -O2 -Wall -Wextra -Werror -ffreestanding \
  -c fallback_4ff8.c -o fallback_4ff8.rv32.o
```

The hosted test uses hand-scripted access traces and literal expected results, not the checked allocator oracle in s5. It checks exact access addresses, widths, order, call arguments, and the full metadata image at release and return. Its synthetic arrays stop at the definition terminators. Cases cover natural cold and aligned allocations, both directory slots, head/last/null hits, absent definitions, an unpublished slot at the count bound, each quota operand in isolation, the combined quota, and rounded-start refusal with attempt wrap. Refusal checks are byte-for-byte except for the observed attempt word on the start-refusal path. All supplied definition tags are 0 or 1; the other-tag branch is reconstructed from the source, not exercised with a noncanonical fixture.

**Limits:** No build or test was run here. The helper calls are symbolic in the hosted model; there is no native differential execution or proof of hardware lock, cache, DMA, or memory ownership behavior. Use a valid dynamic type/group, properly backed metadata for the active prefix and any append, and a readable, sentinel-terminated definition table. The count and sentinel are the observed bounds, not validation of malformed inputs. The tests do not exercise unbacked entries, use the returned addresses as buffers, or contact any device.
