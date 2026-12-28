# NetSurf libnsbmp heap out-of-bounds write

## Overview

libnsbmp is the BMP decoder used by NetSurf. It computes the row stride in 32-bit unsigned arithmetic, so an image whose width is close to `INT32_MAX` wraps the multiplication and the decode loop writes pixels past the allocated buffer. The overwrite corrupts graphics surface objects on the heap and, in the 32-bit `netsurf-fb` packages, leads to command execution inside the browser process.

## Affected Versions

| Component | Version | Status |
| --- | --- | --- |
| libnsbmp | 0.1.7 and earlier (`release/0.1.7`, commit `77ce1da`) | affected |
| libnsbmp | 0.1.8 (`release/0.1.8`, commit `9216e8b`) | fixed |
| NetSurf | 3.11 | affected |
| NetSurf | 3.10 | affected |

Tested builds: `netsurf-fb 3.11-2` and `3.10-1+b3` on i386.

## Root Cause

In `libnsbmp/src/libnsbmp.c`, `bmp_decode_rgb32` computes the row stride in 32-bit unsigned arithmetic (`:533`):

```c
swidth = sizeof(uint32_t) * bmp->width;
```

`swidth` is a `uint32_t`; for width `0x40000000` or larger, `4 * width` wraps to a small value. Row addresses advance by the wrapped value while the inner loop still writes `bmp->width` dwords per row (`:559-570`). The per-row data check (`:552`) uses the same 32-bit product and wraps as well:

```c
if (data + 4 * bmp->width > end)
        return BMP_INSUFFICIENT_DATA;
```

The same expression appears in `bmp_decode_rgb32`, `bmp_decode_rgb24`, `bmp_decode_rgb16`, `bmp_decode_rgb`, `bmp_decode_mask`, `bmp_decode_rle8` and `bmp_decode_rle4`.

`bmp_info_header_parse` accepts a negative height: it sets `bmp->reversed` and negates the height or clamps it to `INT32_MAX`, so the loop can write upward from the buffer. With BITFIELDS masks `0xff`, `0xff00`, `0xff0000` and `0xff000000`, each pixel dword is ORed into the destination, which on zeroed heap memory amounts to writing an arbitrary 32-bit value. The bitmap buffer is allocated by the caller from width and height; on 32-bit builds `width * height * 4` wraps to a tiny size as well, and the decode loop then writes past it.

The defect is that the stride, the bounds check and the write count share one 32-bit width, and the wrapped value no longer agrees with the other two.

The browser decodes the image on its first paint through the BMP content handler: `bmp_decode` parses the header via `bmp_analyse` and enters the loop above, so visiting a page containing the image is enough to trigger it.

## Exploitation Analysis

1. Input: the browser loads an attacker page that answers with a 302 redirect to the malicious BMP; the content handler decodes it on the first paint and enters the out-of-bounds write.
2. Write primitive: width 1 and height `-0x40000001` set `bmp->reversed`, so the loop sweeps upward from the buffer one dword at a time; identity BITFIELDS masks make every swept dword take the payload value. The wrapped check does not reject the image.
3. Target object: the graphics surface objects after the decoded buffer hold a plotter table pointer. The payload ORs the pointer with `0x180` so it points at a known-zero heap area, and places a replacement table there: slot 10 (bitmap drawing) becomes a stack pivot, while the other slots copy the original entries used by the redirect path before the bitmap call.
4. Hijack: `framebuffer_plot_bitmap` reaches that slot through `nsfb_plot_copy` in libnsfb; the stack pivots into the ROP chain laid out by the payload.
5. Bypassing mitigations: the target is a PIE with full RELRO and BIND_NOW and has no `int 0x80` or `syscall` instruction, so shellcode and direct system calls are unavailable. The chain writes the command string into `.bss` four bytes at a time, reads the resolved `fopen` pointer from the GOT, adds the `system - fopen` delta of the same libc build to obtain `system`, and calls it with the command string.
6. ASLR: the i386 PIE base has 8 bits of entropy, 256 page-aligned candidates. The script generates a payload per candidate base and starts one `netsurf-fb` each; a correct guess executes the command, a wrong one crashes the process, and repeated visits accumulate the probability. The payload needs only the PIE base and a fixed relative heap layout, not a heap address.
7. Verified: on `netsurf-fb 3.11-2` (i386, ASLR enabled) the command `id` runs with root privileges inside the container.

![trixie](poc-trixie.png)

## Remediation

Upgrade to libnsbmp 0.1.8 (official fix commit `9ca0372`). The fix adds dimension limits in `bmp_info_header_parse` and at the entry of `bmp_decode`; images beyond the limits are rejected with `BMP_DATA_ERROR`:

```c
#define BMP_MAX_DIMENSION 4096
#define BMP_MAX_PIXELS (3840*2160)

if (bmp->width > BMP_MAX_DIMENSION || bmp->height > BMP_MAX_DIMENSION ||
        bmp->width * bmp->height > BMP_MAX_PIXELS) {
        return BMP_DATA_ERROR;
}
```
