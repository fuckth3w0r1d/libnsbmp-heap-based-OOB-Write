# NetSurf libnsbmp heap out-of-bounds write

## Overview

libnsbmp is the BMP decoder used by NetSurf. It computes the row stride in 32-bit unsigned arithmetic, so an image whose width is close to `INT32_MAX` makes the multiplication wrap and the decode loop writes pixels past the allocated buffer. The out-of-bounds dwords land on graphics surface objects on the heap, and on the Debian i386 packages this becomes arbitrary command execution inside the browser process.

## Affected Versions

| Distribution | Package | Status |
| --- | --- | --- |
| Debian 13 trixie | `netsurf-fb 3.11-2` | affected, verified end to end |
| Debian 12 bookworm | `netsurf-fb 3.10-1+b3` | affected, same unfixed code; the out-of-bounds write still crashes the process on the current image, the code-execution payload needs re-measuring for it |
| Debian sid/forky | `netsurf 3.11-4` | same unfixed code, not verified end to end |

`netsurf-gtk` in both releases links the same libnsbmp code and is affected as well. Upstream libnsbmp 0.1.7 (commit `3e54099`) and current master still contain the code, with no fix available. `poc/` builds the trixie package.

## Root Cause

The width from the file header is used directly in the stride computation (`libnsbmp/src/libnsbmp.c:533`, `:537`):

```c
swidth = sizeof(uint32_t) * bmp->width;              /* uint32_t, wraps for width >= 0x40000000 */
bottom = top + (uint64_t)swidth * (bmp->height - 1);
```

`swidth` is a `uint32_t`, so `4 * width` wraps to a small value once it exceeds 32 bits. Row addresses advance by the wrapped `swidth` (`:554-557`), while the inner loop still writes `bmp->width` dwords per row (`:559-570`), walking past the end of the buffer. The per-row data check (`:552`) uses the same 32-bit product:

```c
if (data + 4 * bmp->width > end)                    /* wraps as well, so the image is not rejected */
```

The same pattern appears in seven decoders:

| Function | Line | Function | Line |
| --- | --- | --- | --- |
| `bmp_decode_rgb32` | `:533` | `bmp_decode_rgb24` | `:615` |
| `bmp_decode_rgb16` | `:686` | `bmp_decode_rgb` | `:780` |
| `bmp_decode_mask` | `:845` | `bmp_decode_rle8` | `:900` |
| `bmp_decode_rle4` | `:1054` | | |

The header is parsed by `bmp_info_header_parse` (`:84`). A negative height sets `bmp->reversed` at `:198` and is negated or clamped to `INT32_MAX` at `:200-204`, so `bmp->height` can reach `2^31-1` and rows are written upward from the buffer. The `mask[3] == 0` check that sets opaque is at `:302`. With BITFIELDS masks `0xff`, `0xff00`, `0xff0000` and `0xff000000`, every pixel dword is ORed into the destination, which on zeroed heap memory amounts to a controlled 32-bit write.

The defect is that the stride, the bounds check and the loop count all share one 32-bit width, and the wrapped value no longer agrees with the other two. Line numbers follow the trixie netsurf 3.11-2 source (<https://sources.debian.org/src/netsurf/3.11-2/libnsbmp/src/libnsbmp.c/>); bookworm 3.10-1+b3 has the same lines, but its `:533` reads `bmp->bitmap_callbacks.bitmap_get_bpp(bmp->bitmap) * bmp->width`, and the framebuffer frontend's `bitmap_get_bpp` always returns 4, so the wrap condition is identical.

The browser hands the image to the BMP content handler: `nsbmp_redraw` (`content/handlers/image/bmp.c:186`) calls `bmp_decode` (`:1263`) on the first paint, which parses the header through `bmp_analyse` (`:1226`) and enters the decode loop where the out-of-bounds write happens. Page content rendering and history-thumbnail rendering both reach it, so visiting a page that contains the image is enough.

## Exploitation Analysis

1. Input path: the browser loads an attacker page that answers with a 302 redirect to the malicious BMP; the content handler decodes it on the first paint and enters the out-of-bounds write.
2. Write primitive: the image declares width 1 and height `-0x40000001`, so `bmp->reversed` is set and the loop sweeps dword by dword upward from the buffer; identity BITFIELDS masks make every swept dword take the payload value. The per-row data check wraps and does not reject the image.
3. Target object: the graphics surface objects allocated after the decoded buffer hold plotter table pointers. The payload ORs such a pointer with `0x180` so it points at a known-zero heap area, and lays a replacement table there: every slot copies the original entry except slot 10 (bitmap drawing), which becomes a stack pivot, because the redirect path uses the same table before it reaches the bitmap call.
4. Hijack point: the hijacked indirect call is `nsfb_plot_copy` (libnsfb `src/plot/api.c:162`), entered from `framebuffer_plot_bitmap` (`frontends/framebuffer/framebuffer.c:336`); the stack then pivots into the ROP chain placed by the payload.
5. Bypassing mitigations: the target is a PIE with full RELRO and BIND_NOW, and the binary contains no `int 0x80` or `syscall` instruction, so shellcode and direct system calls are unavailable. The chain first writes the command string into `.bss` four bytes at a time, then reads the resolved `fopen` pointer from the GOT, adds the `system - fopen` delta of the same libc build to obtain `system`, and calls it with the command string.
6. No heap address required: the payload needs the PIE base and the given relative heap layout only; the latter is reproducible for a fixed build and load path.
7. ASLR: the i386 PIE base has 8 bits of entropy, 256 page-aligned candidates. `poc/exp/exp.py` generates a payload per candidate and starts one `netsurf-fb` per attempt; a correct guess executes the command, a wrong one crashes the process, so a miss is a remote denial of service and repeated visits accumulate the probability.
8. Verified: on the Debian `netsurf-fb` 3.11-2 package (i386, ASLR enabled) `exp.py` makes the browser process run `id`, with root privileges inside the container; this run succeeded on attempt 335 with base `0x565a3000`.

![trixie](poc-trixie.png)

## Remediation

Compute the stride and the bounds check in 64-bit arithmetic, in all seven decoders:

```c
uint64_t swidth = (uint64_t)4 * bmp->width;
if ((uint64_t)(end - data) < (uint64_t)4 * bmp->width)
        return BMP_INSUFFICIENT_DATA;
scanline = (void *)(top + (uint64_t)y * swidth);
```

Alternatively, reject any image whose `4 * width` does not fit in 32 bits while parsing the header, together with a width limit that matches the height and the allocation size. Widening the `bottom` multiply alone is not a fix: `swidth` stays 32-bit and row addresses still advance by the wrapped value.
