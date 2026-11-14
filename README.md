# NetSurf libnsbmp heap out-of-bounds write

libnsbmp is the BMP decoder bundled with NetSurf. The row stride is computed in 32-bit unsigned
arithmetic, so a BMP whose width is close to `INT32_MAX` makes the multiply wrap. The decoder then
writes pixel rows past the allocated buffer, and on the tested packages those dwords land on heap
objects and are turned into code execution inside the browser process.

| Defect | Location | Effect |
| --- | --- | --- |
| Wrapped row stride | `libnsbmp/src/libnsbmp.c:533` | `swidth = sizeof(uint32_t) * width` wraps for width `>= 0x40000000`, so rows advance by a small stride while the loop writes `width` dwords |
| Bounds check uses the wrapped value | `libnsbmp/src/libnsbmp.c:552` | `data + 4 * width > end` wraps too, so the image is never rejected |
| Arbitrary dword write | `libnsbmp/src/libnsbmp.c:559-570` | with identity BITFIELDS masks, `scanline[x] |= word & mask` is a controlled 32-bit write onto zeroed heap |

## Affected versions

| Distribution | Package | Status |
| --- | --- | --- |
| Debian 13 trixie | `netsurf-fb 3.11-2` | affected, verified end to end |
| Debian 12 bookworm | `netsurf-fb 3.10-1+b3` | affected, verified end to end |
| Debian sid/forky | `netsurf 3.11-4` | same unfixed code, not verified end to end |

`netsurf-gtk` in both releases links the same libnsbmp code and is affected as well. Upstream
libnsbmp 0.1.7 (commit `3e54099`) and current master still contain the code.

Bookworm writes `:533` as `bmp->bitmap_callbacks.bitmap_get_bpp(bmp->bitmap) * bmp->width` instead
of `sizeof(uint32_t)`; the framebuffer frontend's `bitmap_get_bpp` always returns 4, so the wrap
condition is the same.

## Reproduce

Docker and Docker Compose, no 32-bit toolchain on the host.

```sh
sh poc-trixie/run.sh                              # Debian 13
sh poc-bookworm/run.sh                            # Debian 12
CMD='id > /tmp/win.txt' sh poc-trixie/run.sh      # arbitrary command
```

Each script builds the image from the distribution archive, serves the payload over HTTP inside the
container, and points `netsurf-fb` at a page that answers with a 302 redirect to the BMP. The
browser process runs the command and the script prints the result:

```
SUCCESS attempt=101 base=0x565ba000
uid=0(root) gid=0(root) groups=0(root)
```

The PIE base is guessed from 256 page-aligned candidates. A wrong guess crashes the browser process;
a correct one runs the command.

trixie:

![poc-trixie](img/poc-trixie.png)

bookworm:

![poc-bookworm](img/poc-bookworm.png)

## Contents

| Path | Description |
| --- | --- |
| `docs/report.md` | Root cause, affected versions, exploit analysis, suggested fix |
| `docs/report-en.md` | English version |
| `poc-trixie/` | Debian 13 image, HTTP server and payload generator |
| `poc-bookworm/` | Debian 12 image, HTTP server and payload generator |
| `img/` | Screenshots of successful runs |
