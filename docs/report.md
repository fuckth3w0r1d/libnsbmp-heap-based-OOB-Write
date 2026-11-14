# NetSurf libnsbmp 越界写漏洞

## 概述

libnsbmp 是 NetSurf 内置的 BMP 解码库。它用 32 位无符号整数计算行宽，宽度接近 `INT32_MAX` 的 BMP 会让乘法回绕，解码循环把像素写到缓冲区之外。越界写落在堆对象上，在 Debian 官方 i386 包上被转化为浏览器进程内的代码执行。

| 缺陷 | 位置 | 效果 |
| --- | --- | --- |
| 行宽计算回绕 | `libnsbmp/src/libnsbmp.c:533` | `swidth = sizeof(uint32_t) * width`，宽度 `>= 0x40000000` 时回绕，行按小步长前进而循环仍写 `width` 个 dword |
| 边界检查使用同一回绕值 | `libnsbmp/src/libnsbmp.c:552` | `data + 4 * width > end` 同样回绕，图像不会被拒绝 |
| 任意 dword 写 | `libnsbmp/src/libnsbmp.c:559-570` | BITFIELDS 掩码取恒等值时，`scanline[x] |= word & mask` 对原本为零的堆区等价于任意 32 位写 |

文件头中的宽度被直接用于行宽计算：

```c
swidth = sizeof(uint32_t) * bmp->width;              /* uint32_t，宽度 >= 0x40000000 时回绕 */
bottom = top + (uint64_t)swidth * (bmp->height - 1);
```

两行位于 `libnsbmp/src/libnsbmp.c:533` 与 `:537`；逐行数据量检查在 `:552`，行地址计算在 `:554-557`，BITFIELDS 写入循环在 `:559-570`。行号按 Debian 13 trixie 的 netsurf 3.11-2 源码（<https://sources.debian.org/src/netsurf/3.11-2/libnsbmp/src/libnsbmp.c/>）。bookworm 3.10-1+b3 行号相同，但 `:533` 写作 `swidth = bmp->bitmap_callbacks.bitmap_get_bpp(bmp->bitmap) * bmp->width`；framebuffer 前端的 `bitmap_get_bpp` 固定返回 4，两者语义一致，回绕条件同为 `width >= 0x40000000`。

`swidth` 回绕后，行地址与内层循环的写入次数不再一致：循环按 `bmp->width` 个 dword 写一行，而每行只按回绕后的 `swidth` 前进。逐行检查 `data + 4 * bmp->width > end` 也以 32 位计算回绕，解码器因此不会提前退出。

同一写法出现在 7 个解码函数中：

| 函数 | 行 | 函数 | 行 |
| --- | --- | --- | --- |
| `bmp_decode_rgb32` | `:533` | `bmp_decode_rgb24` | `:615` |
| `bmp_decode_rgb16` | `:686` | `bmp_decode_rgb` | `:780` |
| `bmp_decode_mask` | `:845` | `bmp_decode_rle8` | `:900` |
| `bmp_decode_rle4` | `:1054` | | |

头部解析由 `bmp_info_header_parse`（`src/libnsbmp.c:84`）完成。负高度在 `:198` 置 `bmp->reversed`，并在 `:200-204` 取反或钳到 `INT32_MAX`，`bmp->height` 因此可达 `2^31-1`，写入方向从缓冲区向上；`mask[3] == 0` 时置 opaque 的判断在 `:302`。BITFIELDS 掩码取 `0xff`、`0xff00`、`0xff0000`、`0xff000000` 时，每个像素 dword 与目标内存做 32 位按位或，在原本为零的堆区上就是一次任意值写入。普通 RGB 路径只能写出固定高位字节，但同样能破坏堆结构。

浏览器把图片交给 BMP 内容处理器：`nsbmp_redraw`（`content/handlers/image/bmp.c:186`）在首次绘制时调用 `bmp_decode`（`src/libnsbmp.c:1263`），后者经 `bmp_analyse`（`:1226`）和 `bmp_info_header_parse`（`:84`）解析头部后进入解码循环，越界写发生在循环内部。页面内容绘制和历史缩略图绘制都会到达这里，访问含图片的页面即可触发，不需要额外交互。

## 危害影响版本

| 发行版 | 包 | 状态 |
| --- | --- | --- |
| Debian 13 trixie | `netsurf-fb 3.11-2` | 受影响，已端到端验证 |
| Debian 12 bookworm | `netsurf-fb 3.10-1+b3` | 受影响，已端到端验证 |
| Debian sid/forky | `netsurf 3.11-4` | 同一份未修复代码，未做端到端验证 |

两个发行版中的 `netsurf-gtk` 链接同一份 libnsbmp 代码，同样受影响。

上游 libnsbmp 0.1.7（commit `3e54099`）与当前 master 仍包含该代码，尚无修复。

## 利用分析

- **原语**：堆上可控偏移、可控 32 位值的稀疏写，每行一个 dword。偏移由文件头的高度与行号决定，值由 BITFIELDS 掩码下的像素数据决定。
- **劫持点**：解码缓冲区之后紧邻图形表面对象，其中有函数表指针。把表指针改写为堆上一块已知为零的区域，并在该区域布置替代表项，下一次绘制调用就会跳到栈迁移指令，随后进入 ROP。被劫持的间接调用是 `nsfb_plot_copy`（libnsfb `src/plot/api.c:162`），由 `framebuffer_plot_bitmap`（`frontends/framebuffer/framebuffer.c:336`）进入。
- **防护**：目标为 PIE，启用 full RELRO 与 BIND_NOW；二进制内没有 `int 0x80` 或 `syscall` 指令。因此不能用 shellcode，也不能直接发起系统调用；链从 GOT 读出已解析的 libc 函数地址，推算出同版本 libc 的 `system`，再以命令字符串为参数调用。
- **不依赖堆地址**：载荷只需要 PIE 基址和相对堆布局，后者对给定的构建与加载路径可复现。
- **ASLR**：i386 PIE 基址只有 8 位熵，即 256 个页对齐候选。载荷按候选基址生成并逐个尝试；猜中时执行命令，猜错时进程崩溃，重复访问累积成功概率。
- **验证**：在 Debian 官方源的 `netsurf-fb`（trixie 与 bookworm，i386，ASLR 开启）上，PoC 使浏览器进程执行指定命令，权限为运行浏览器的用户。PoC 走远程 HTTP 路径：浏览器访问一个返回 302 跳转的页面，被导向恶意 BMP。
- **限制**：未命中表现为浏览器崩溃，即远程拒绝服务。载荷与构建版本、渲染路径相关，需要针对目标生成。执行停留在浏览器进程内，`netsurf-fb` 本身没有沙箱。

## 修复建议

行宽与边界检查都改用 64 位运算，7 个解码函数需要同步修改：

```c
uint64_t swidth = (uint64_t)4 * bmp->width;
if ((uint64_t)(end - data) < (uint64_t)4 * bmp->width)
        return BMP_INSUFFICIENT_DATA;
scanline = (void *)(top + (uint64_t)y * swidth);
```

或者在解析头部时直接拒绝 `4 * width` 超出 32 位的图像，并给出与高度、分配大小相称的宽度上限。仅加宽 `bottom` 的乘法不足以修复：`swidth` 本身仍是 32 位，行地址依旧按回绕后的值前进。
