# NetSurf libnsbmp heap out-of-bounds write

## Summary

libnsbmp is the BMP decoder bundled with NetSurf. It computes the row stride with 32-bit unsigned arithmetic. A crafted BMP whose width is close to `INT32_MAX` makes that multiplication wrap, and the decode loop writes pixels past the allocated buffer. The out-of-bounds dwords land on heap objects, and on the tested Debian i386 packages the write is turned into code execution inside the browser process.

| Defect | Location | Effect |
| --- | --- | --- |
| Wrapped row stride | `libnsbmp/src/libnsbmp.c:533` | `swidth = sizeof(uint32_t) * width` wraps for width `>= 0x40000000`; rows advance by a small stride while the loop writes `width` dwords |
| Bounds check uses the wrapped value | `libnsbmp/src/libnsbmp.c:552` | `data + 4 * width > end` wraps too, so the image is not rejected |
| Arbitrary dword write | `libnsbmp/src/libnsbmp.c:559-570` | with identity BITFIELDS masks, `scanline[x] |= word & mask` is a controlled 32-bit write onto zeroed heap |

The width from the file header is used directly in the stride computation:

```c
swidth = sizeof(uint32_t) * bmp->width;              /* uint32_t, wraps for width >= 0x40000000 */
bottom = top + (uint64_t)swidth * (bmp->height - 1);
```

The two statements are at `libnsbmp/src/libnsbmp.c:533` and `:537`; the per-row check is at `:552`, the row address at `:554-557` and the BITFIELDS write loop at `:559-570`. Line numbers follow Debian 13 trixie netsurf 3.11-2 (<https://sources.debian.org/src/netsurf/3.11-2/libnsbmp/src/libnsbmp.c/>). bookworm 3.10-1+b3 has the same line numbers, but its `:533` reads `swidth = bmp->bitmap_callbacks.bitmap_get_bpp(bmp->bitmap) * bmp->width`; the framebuffer frontend's `bitmap_get_bpp` always returns 4, so the semantics are identical and the wrap condition is the same.

With `swidth` wrapped, the row address and the number of dwords written by the inner loop disagree: the loop writes `bmp->width` dwords per row while each row only advances by the wrapped stride. The per-row check `data + 4 * bmp->width > end` wraps the same way, so the decoder does not reject the image early.

The same pattern appears in seven decoders:

| Function | Line | Function | Line |
| --- | --- | --- | --- |
| `bmp_decode_rgb32` | `:533` | `bmp_decode_rgb24` | `:615` |
| `bmp_decode_rgb16` | `:686` | `bmp_decode_rgb` | `:780` |
| `bmp_decode_mask` | `:845` | `bmp_decode_rle8` | `:900` |
| `bmp_decode_rle4` | `:1054` | | |

The header parser is `bmp_info_header_parse` (`src/libnsbmp.c:84`). A negative height sets `bmp->reversed` at `:198` and is negated or clamped to `INT32_MAX` at `:200-204`, so `bmp->height` can reach `2^31-1` and rows are written upward from the buffer. The `mask[3] == 0` check that sets opaque is at `:302`. With BITFIELDS masks `0xff`, `0xff00`, `0xff0000`, `0xff000000`, every pixel dword is ORed into the destination, which on zeroed heap memory is an arbitrary 32-bit write. The plain RGB paths restrict the writable byte pattern but still corrupt heap structures.

The browser hands the image to the BMP content handler: `nsbmp_redraw` (`content/handlers/image/bmp.c:186`) calls `bmp_decode` (`src/libnsbmp.c:1263`) on the first paint; the latter parses the header through `bmp_analyse` (`:1226`) and `bmp_info_header_parse` (`:84`), and the out-of-bounds write happens inside the decode loop. Page content rendering and history-thumbnail rendering both reach it. Visiting a page that contains the image is enough; no further interaction is needed.

## Affected versions

| Distribution | Package | Status |
| --- | --- | --- |
| Debian 13 trixie | `netsurf-fb 3.11-2` | affected, verified end to end |
| Debian 12 bookworm | `netsurf-fb 3.10-1+b3` | affected, verified end to end |
| Debian sid/forky | `netsurf 3.11-4` | same unfixed code, not verified end to end |

`netsurf-gtk` in both releases links the same libnsbmp code and is affected as well.

Upstream libnsbmp 0.1.7 (commit `3e54099`) and current master still contain the code; no fix is available.

## Exploit analysis

- **Primitive**: a sparse heap write with a controlled offset and a controlled 32-bit value, one dword per row. The offset comes from the height field and the row index, the value from the pixel data under BITFIELDS masks.
- **Hijack point**: graphics surface objects sitting after the decoded buffer hold function-table pointers. The primitive redirects such a pointer into a known-zero heap area, where a replacement table turns the next drawing call into a stack pivot and starts a ROP chain. The hijacked indirect call is `nsfb_plot_copy` (libnsfb `src/plot/api.c:162`), entered from `framebuffer_plot_bitmap` (`frontends/framebuffer/framebuffer.c:336`).
- **Mitigations**: the target is a PIE with full RELRO and BIND_NOW, and the binary contains no `int 0x80` or `syscall` instruction. Shellcode and direct system calls are not available; the chain reads an already-resolved libc function pointer from the GOT, derives `system` for that libc build, and calls it with a command string.
- **No heap address required**: the payload needs the PIE base and the relative heap layout only; the latter is reproducible for a given build and load path.
- **ASLR**: the i386 PIE base has 8 bits of entropy, 256 page-aligned candidates. Payloads are generated per candidate and tried in turn; the correct guess executes the command, a wrong guess crashes the process, and repeated visits accumulate the probability.
- **Verified**: on the Debian official `netsurf-fb` packages (trixie and bookworm, i386, ASLR enabled) the PoC runs an arbitrary command in the browser process, with the privileges of the user running it. The PoC uses the remote HTTP path: the browser visits a page that answers with a 302 redirect to the malicious BMP.
- **Limitations**: a wrong guess is a browser crash, i.e. remote denial of service. The payload depends on the build and the rendering path and must be generated per target. Execution stays within the browser process; `netsurf-fb` itself has no sandbox.

## Suggested fix

Compute the stride and the bounds check in 64-bit arithmetic, in all seven decoders:

```c
uint64_t swidth = (uint64_t)4 * bmp->width;
if ((uint64_t)(end - data) < (uint64_t)4 * bmp->width)
        return BMP_INSUFFICIENT_DATA;
scanline = (void *)(top + (uint64_t)y * swidth);
```

Alternatively, reject any image whose `4 * width` does not fit in 32 bits while parsing the header, together with a width limit that matches the height and the allocation size. Widening the `bottom` multiply alone is not a fix: `swidth` stays 32-bit and the row address still advances by the wrapped value.
