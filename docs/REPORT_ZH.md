# NetSurf libnsbmp 堆越界写漏洞

## 概述

libnsbmp 是 NetSurf 使用的 BMP 解码库。它用 32 位无符号算术计算行跨距，宽度接近 `INT32_MAX` 的图像使乘法回绕，解码循环把像素写到分配的缓冲区之外。越界写落在堆上的图形表面对象，在 Debian 官方 i386 包上被转化为浏览器进程内的任意命令执行。

## 影响版本

| 发行版 | 包 | 状态 |
| --- | --- | --- |
| Debian 13 trixie | `netsurf-fb 3.11-2` | 受影响，已端到端验证 |
| Debian 12 bookworm | `netsurf-fb 3.10-1+b3` | 受影响，同一份未修复代码；当前镜像上越界写仍使进程崩溃，代码执行载荷需按镜像重新测量 |
| Debian sid/forky | `netsurf 3.11-4` | 同一份未修复代码，未做端到端验证 |

两个发行版中的 `netsurf-gtk` 链接同一份 libnsbmp 代码，同样受影响。上游 libnsbmp 0.1.7（commit `3e54099`）与当前 master 仍包含该代码，尚无修复。`poc/` 构建 trixie 版本。

## 漏洞根因

文件头中的宽度被直接用于行跨距计算（`libnsbmp/src/libnsbmp.c:533`、`:537`）：

```c
swidth = sizeof(uint32_t) * bmp->width;              /* uint32_t，宽度 >= 0x40000000 时回绕 */
bottom = top + (uint64_t)swidth * (bmp->height - 1);
```

`swidth` 是 `uint32_t`，`4 * width` 超出 32 位时回绕成一个小值。行地址按回绕后的 `swidth` 前进（`:554-557`），内层循环却按 `bmp->width` 个 dword 写满一行（`:559-570`），写入越过缓冲区。逐行数据量检查（`:552`）使用同一个 32 位乘积：

```c
if (data + 4 * bmp->width > end)                    /* 同样回绕，图像不会被拒绝 */
```

同一写法出现在 7 个解码函数中：

| 函数 | 行 | 函数 | 行 |
| --- | --- | --- | --- |
| `bmp_decode_rgb32` | `:533` | `bmp_decode_rgb24` | `:615` |
| `bmp_decode_rgb16` | `:686` | `bmp_decode_rgb` | `:780` |
| `bmp_decode_mask` | `:845` | `bmp_decode_rle8` | `:900` |
| `bmp_decode_rle4` | `:1054` | | |

头部由 `bmp_info_header_parse`（`:84`）解析。负高度在 `:198` 置 `bmp->reversed`，在 `:200-204` 取反或钳到 `INT32_MAX`，`bmp->height` 因此可达 `2^31-1`，写入方向从缓冲区向上。`mask[3] == 0` 时置 opaque 的判断在 `:302`。BITFIELDS 掩码取 `0xff`、`0xff00`、`0xff0000`、`0xff000000` 时，每个像素 dword 与目标内存做按位或，在原本为零的堆区上等价于一次可控的 32 位写。

缺陷本质是行跨距、边界检查与循环次数共用同一份 32 位宽度，回绕后三者不再一致。行号按 trixie 的 netsurf 3.11-2 源码（<https://sources.debian.org/src/netsurf/3.11-2/libnsbmp/src/libnsbmp.c/>）；bookworm 3.10-1+b3 行号相同，但 `:533` 写作 `bmp->bitmap_callbacks.bitmap_get_bpp(bmp->bitmap) * bmp->width`，framebuffer 前端的 `bitmap_get_bpp` 固定返回 4，回绕条件一致。

浏览器把图片交给 BMP 内容处理器：`nsbmp_redraw`（`content/handlers/image/bmp.c:186`）在首次绘制时调用 `bmp_decode`（`:1263`），经 `bmp_analyse`（`:1226`）进入解码循环，越界写发生在循环内部。页面内容绘制和历史缩略图绘制都会到达这里，访问含图片的页面即可触发，不需要额外交互。

## 利用分析

1. 输入路径：浏览器访问攻击者页面，页面返回 302 跳转到恶意 BMP，内容处理器在首次绘制时解码并进入越界写。
2. 写原语：图像宽度取 1、高度取 `-0x40000001`，`bmp->reversed` 生效后循环从缓冲区向上逐 dword 扫描；BITFIELDS 掩码取恒等值，扫描经过的每个 dword 都按载荷值写入。逐行数据量检查因回绕不会拒绝该图像。
3. 目标对象：解码缓冲区之后紧邻图形表面对象，对象内有 plotter 函数表指针。载荷把该指针或上 `0x180`，使其指向堆上一块已知为零的区域，并在该区域布置替代表：除第 10 槽（bitmap 绘制）换成栈迁移 gadget 外，其余槽复制原表项，因为重定向路径在到达 bitmap 调用前还会用到同一张表。
4. 劫持点：被劫持的间接调用是 `nsfb_plot_copy`（libnsfb `src/plot/api.c:162`），由 `framebuffer_plot_bitmap`（`frontends/framebuffer/framebuffer.c:336`）进入，栈随即迁移到载荷布置的 ROP 链。
5. 防护绕过：目标是 PIE，启用 full RELRO 与 BIND_NOW，二进制内没有 `int 0x80` 或 `syscall` 指令，因此不使用 shellcode，也不直接发起系统调用。链先逐 4 字节把命令串写进 `.bss`，再从 GOT 读出已解析的 `fopen` 地址，加上同版本 libc 中 `system - fopen` 的差值得到 `system`，以命令串为参数调用。
6. 不依赖堆地址：载荷只需要 PIE 基址与给定的堆相对布局，后者对固定的构建与加载路径可复现。
7. ASLR：i386 PIE 基址只有 8 位熵，即 256 个页对齐候选。`poc/exp/exp.py` 按候选基址逐个生成载荷并各启动一次 `netsurf-fb`；猜中时执行命令，猜错时进程崩溃，未命中表现为远程拒绝服务，重复访问累积成功概率。
8. 实测：在 Debian 官方源的 `netsurf-fb` 3.11-2（i386，ASLR 开启）上，`exp.py` 使浏览器进程执行 `id`，容器内权限为 root；本次实测在第 335 次尝试命中，基址 `0x565a3000`。

![trixie](poc-trixie.png)

## 修复建议

行跨距与边界检查改用 64 位运算，7 个解码函数需同步修改：

```c
uint64_t swidth = (uint64_t)4 * bmp->width;
if ((uint64_t)(end - data) < (uint64_t)4 * bmp->width)
        return BMP_INSUFFICIENT_DATA;
scanline = (void *)(top + (uint64_t)y * swidth);
```

或者在解析头部时直接拒绝 `4 * width` 超出 32 位的图像，并给出与高度、分配大小相称的宽度上限。仅加宽 `bottom` 的乘法不足以修复：`swidth` 本身仍是 32 位，行地址依旧按回绕后的值前进。
