# NetSurf libnsbmp 堆越界写漏洞

## 概述

libnsbmp 是 NetSurf 使用的 BMP 解码库。它用 32 位无符号算术计算行跨距，宽度接近 `INT32_MAX` 的图像使乘法回绕，解码循环把像素写到分配的缓冲区之外；越界写覆盖堆上的图形表面对象，在 32 位的 `netsurf-fb` 包中进一步转化为浏览器进程内的命令执行。

## 影响版本

| 组件 | 版本 | 状态 |
| --- | --- | --- |
| libnsbmp | 0.1.7 及更早版本（`release/0.1.7`，commit `77ce1da`） | 受影响 |
| libnsbmp | 0.1.8（`release/0.1.8`，commit `9216e8b`） | 已修复 |
| NetSurf | 3.11 | 受影响 |
| NetSurf | 3.10 | 受影响 |

实测版本：i386 的 `netsurf-fb 3.11-2` 与 `3.10-1+b3`。

## 漏洞根因

`libnsbmp/src/libnsbmp.c` 中，`bmp_decode_rgb32` 按 32 位无符号算术计算行跨距（`:533`）：

```c
swidth = sizeof(uint32_t) * bmp->width;
```

`swidth` 是 `uint32_t`，宽度不小于 `0x40000000` 时 `4 * width` 回绕成小值。行地址按回绕后的值前进，内层循环仍按 `bmp->width` 个 dword 写一行（`:559-570`）。逐行数据量检查（`:552`）用同一个 32 位乘积，同样回绕：

```c
if (data + 4 * bmp->width > end)
        return BMP_INSUFFICIENT_DATA;
```

同一写法出现在 `bmp_decode_rgb32`、`bmp_decode_rgb24`、`bmp_decode_rgb16`、`bmp_decode_rgb`、`bmp_decode_mask`、`bmp_decode_rle8`、`bmp_decode_rle4` 七个解码函数中。

`bmp_info_header_parse` 接受负高度：它置 `bmp->reversed` 并将高度取反或钳到 `INT32_MAX`，循环因此可以缓冲区向上写入。BITFIELDS 掩码取 `0xff`、`0xff00`、`0xff0000`、`0xff000000` 时，每个像素 dword 与目标内存按位或，对原本为零的堆区等价于写入任意 32 位值。位图缓冲区由调用方按宽高分配，32 位构建上 `width * height * 4` 同样回绕成很小的值，解码循环随后写出缓冲区。

缺陷本质是行跨距、边界检查与写入次数共用同一份 32 位宽度，回绕后三者不再一致。

浏览器首次绘制图片时由 BMP 内容处理器进入解码：`bmp_decode` 经 `bmp_analyse` 解析头部后执行上述循环，访问含该图片的页面即可触发。

## 利用分析

1. 输入：浏览器访问攻击者页面，页面以 302 跳转到恶意 BMP，内容处理器在首次绘制时解码并越界写。
2. 写原语：宽度取 1、高度取 `-0x40000001`，`bmp->reversed` 使循环从缓冲区向上逐个 dword 扫描；BITFIELDS 掩码取恒等值，被扫过的每个 dword 取载荷值。回绕后的检查不会拒绝该图像。
3. 目标对象：解码缓冲区之后的图形表面对象含 plotter 函数表指针。载荷把该指针或上 `0x180`，使其指向堆上一块已知为零的区域，并在那里放置替代表：第 10 槽（bitmap 绘制）换成栈迁移 gadget，其余槽复制原表项，供到达 bitmap 调用前的重定向路径使用。
4. 劫持：`framebuffer_plot_bitmap` 经 libnsfb 的 `nsfb_plot_copy` 间接调用该表项，栈迁移到载荷布置的 ROP 链。
5. 绕过防护：目标为 PIE，启用 full RELRO 与 BIND_NOW，且没有 `int 0x80` 或 `syscall` 指令，不能使用 shellcode 或直接发起系统调用。链把命令串逐 4 字节写入 `.bss`，从 GOT 读出已解析的 `fopen` 地址，加上同版本 libc 的 `system - fopen` 差值得到 `system`，以命令串为参数调用。
6. ASLR：i386 PIE 基址只有 8 位熵，即 256 个页对齐候选。脚本按候选基址逐个生成载荷并各启动一次 `netsurf-fb`；猜中时执行命令，猜错时进程崩溃，重复访问累积成功概率。载荷只需 PIE 基址与固定的堆相对布局，不需要堆地址。
7. 实测：在 `netsurf-fb 3.11-2`（i386，ASLR 开启）上执行 `id`，容器内权限为 root。

![trixie](poc-trixie.png)

## 修复建议

升级到 libnsbmp 0.1.8（官方修复 commit `9ca0372`）。修复在 `bmp_info_header_parse` 与 `bmp_decode` 入口加入尺寸限制，超限的图像返回 `BMP_DATA_ERROR`：

```c
#define BMP_MAX_DIMENSION 4096
#define BMP_MAX_PIXELS (3840*2160)

if (bmp->width > BMP_MAX_DIMENSION || bmp->height > BMP_MAX_DIMENSION ||
        bmp->width * bmp->height > BMP_MAX_PIXELS) {
        return BMP_DATA_ERROR;
}
```
