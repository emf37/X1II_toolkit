# 飞傲 X1 II（FiiO X1II）固件分析报告

> 分析对象：`E:\Projects\X1II\X1II.fw`（39,741,998 字节）
> 分析日期：2026-12-21 ~ 2026-12-22
> 所有解包产物、脚本、符号表与中间结果均保存在当前目录 `E:\Projects\X1II\` 下。

---

## 0. 一页速览

| 项目 | 结果 |
|---|---|
| 固件外层 | gzip（`1f 8b 08`）→ 96,378,880 字节的 GNU tar |
| tar 成员 | 2 个 uImage 内核（`fifo_uimage`、`fifo_uimageesmt`）+ 1 个 YAFFS2 根文件系统 + 3 个 `.md5` |
| 主内核 | Linux **2.6.31.3-svn888**，MIPS32 R1 小端，gcc 4.1.2，2017-11-21 构建，作者 `eagle@skytc7` |
| 备用内核 | Linux **2.6.31.3-svn850**，2017-05-26 构建，作者 `gd@skytc7`（文件名带 `esmt`，对应 ESMT NAND 机型） |
| SoC / 板级 | Ingenic **JZ4760B**，板名 **Lepus** |
| 根文件系统 | **YAFFS2**（2048+64 字节/chunk，共 43,538 chunks），提取出 2,584 个对象：232 目录 / 1,971 文件 / 378 符号链接 / 3 设备节点，总文件数据约 82 MB |
| 主应用 | `/usr/pv-project/fifo-audio-app`，MIPS32 LE C++ 程序，2,652,914 字节，**未 strip**（1,912 个符号函数，含完整 C++ 函数名） |
| 播放引擎 | `/usr/pv-project/mplayer`，MPlayer **SVN-r32106-snapshot-4.1.2**，12,864,752 字节，含 JZ4740/JZ4760 IPU 硬件加速定制代码，**未 strip**（8,886 个符号函数） |
| 固件版本 | 应用内硬编码 `FW1.7.2`；启动打印 `X1Fiio 20171117-1517`；硬件类型 `X1II-`；厂商标志 `FIFO` |
| 安全协处理器 | ALPU-C 加密认证芯片（I2C 0x3D，`/dev/alpuc`），不在位则显示 "Not Entrypt Chip" 并关机循环 |
| 副 MCU | **TI MSP430FR2633**（FRAM 系列、CapTIvate 电容触摸，§13.4），I2C 0x48，`/dev/msp430`，通过 ROM BSL 升级；固件以文本 hex 形式放在 `/usr/pv-project/mcusoft.txt`（0xC400 起 9,370 字节）与 `mcuother.txt`（0xFFD8 起 40 字节中断向量） |
| PMIC | X-Powers **AXP173**（I2C 0x34，`/dev/axp173`） |
| 蓝牙 | **CSR8311 A08**（CSR8811/8311 GEM 5HCI ROM build 8241），UART `/dev/ttyS2` BCSP 3 Mbps，BlueZ + D-Bus，补丁 `csrinit.psr`（23 个 PSKEY） |
| 显示/UI | 320×240，DirectFB 1.4 + FreeType 2，微软雅黑 `Msyh.ttf`，6 套主题，11 种语言资源 |
| 持久化分区 | `/dev/mtdblock5`（NAND CONF，8 MiB）挂载到 `/mnt/mtdblock7`，保存 `Config.ini`、`database.db`、`sncode.ini`、`blemac.ini`、蓝牙配置等 |
| 文件哈希 | `X1II.fw` MD5 `8dffffcc0c648557f2d1c81a02426013`；SHA256 `6c3c3a7ee3a0f4277e5f7fa9caaa1075376fd49d04962dc946f7032e2754c87f` |
| **第二阶段（§13）** | MCU = **MSP430FR2633**（I2C 协议/状态位/命令位/触摸手势/BSL 全部解析）；升级入口 = FiiO 自研 **X-Boot SPL** 的 Recovery 分支（一代 SPL 已反编译，X1II 版在 mtd0 不在包内）；`packtools.exe` = 一代 IHFS 封包器；**重打包器 `tools/x1ii_fwtool.py`**（tar 逐字节复现，YAFFS2 修改三层校验，未真机验证） |
| **第三阶段（§14）** | **`.cue` 文件名 → root 命令注入**（`LoadCue` 把未过滤的路径拼进 `iconv "...%s..."` 交给 `system()`）；据此做出**不拆机 dump 方案 `tools/x1ii_trojan_card.py`**：特制 TF 卡让设备自己把 mtd0/1/2/4/5 写回卡上（**已真机验证**，§16）；USB 串口协议与蓝牙未发现注入 |
| **第四阶段（§16）** | 真机实测：注入成功；`/dev/mtdblockN` 是 Ingenic FTL 驱动（读回全 0xFF）→ 用 `/dev/mtdN` 字符设备；真机为 **JZ4760B/64 MB/ESMT FM16AD1G12A/运行 svn850 内核**。`--backup` 卡真机跑通（7 分钟）：得到 `mtd0..5.data.img`（纯数据）+ `rootfs.tar`/`conf.tar`/`etc_live.tar`/`tmp.tar` + 散文件；**nanddump 因 Ingenic MTD ABI 不匹配失败**（内核 `MEMGETINFO`=0x40284d01/40 字节结构 vs Debian 0x40204d01/32 字节）故无 OOB。随后自制静态 MIPS32 `oobread`（`tools/step76_build_oobread.py`，模拟器验证）+ `--oob` 卡 + `tools/x1ii_oob_merge.py`（data+oob→full.oob）补全归档（真机待跑） |
| **第六阶段（§17）** | mtd0 SPL 解密（256 字节周期 XOR）+ 8 KiB SPL 代码分析（NAND/BCH/MDMA/DDR 训练、加载 X-Boot 到 0x80100000）；X-Boot = U-Boot 1.1.6（53 条命令、双默认环境）——**RECOVERY(Key)=GPIO P3.27 低／RECOVERY(MISC)=bootloader_message；recovery 环境从 mtd2 读 svn503 内核并 root=/dev/mtdblock4**；**mtd4 ROOTFS BACK = 恢复/升级根文件系统**，其中 24,438 B 的 `fifo-audio-app` 就是官方 `X1II.fw` 升级器（tar 解包 + md5 + `flash_eraseall` + `nandwrite_mlc` 写 mtd1/mtd3）；mtd4 389 个 YAFFS2 对象与 mtd3 逐项对比（382 相同、4 个被替换、2 个独有） |
| **第七阶段（§18）** | 触摸转盘灵敏度：`Config.ini [OTHERS] SENSITIVITY=1/2/3` → app `send_mcucommand(16-newSenTurn)`（cmd 13/14/15）→ MCU 写 `0x2058` 阈值 + `0x207C/0x2094/0x20AC/0x20C4` 四个元素字节（预设块在 mcusoft.bin `0xC67C/0xC65C/0xC63C`；原厂低 `0x10E/5`、中 `0xC8/3`、高 `0x82/1`）；`--mcu-sens` 卡（背原厂 mcusoft 备份→装改好的 `mcusoft.txt`→置 `MCUUPDATE=1`→app 的 BSL 升级流程刷 MCU）本地仿真 + 真机验证（extreme 滚轮死=通道有效）；调参阶梯与 n1/n2 留档（§18.5） |
| **第八阶段（§19）** | **Rockbox 可行性**：无现成 X1 II 移植（Rockbox 里 FiiO 只有 M3K；一代 X1 仅 wiki 0%）；推荐 **hosted（Linux 用户态）新 target**：复用 `lcd-linuxfb.c`(/dev/fb0 32bpp)、`button-devinput.c`、`kernel-unix.c` 等，需新写 OSS `/dev/dsp` PCM 后端、MSP430 转盘客户端（协议见 §4.4/§13.4/§18）、AXP173 电源/背光；用 `.cue` root 注入先不刷机试跑，正式安装用 `x1ii_fwtool.py` 改 rootfs + 官方恢复升级；收益 = 主题/字体/布局完全可换 + 参数 EQ/crossfeed/compressor + 插件生态 + 开源可改，代价 = 无蓝牙、原厂歌词/CUE/精致中文字体需补、功耗待调；裸机路线（复用 JZ4760 xDuoo X3 代码）工作量数月，不推荐 |
| **第九阶段（§20）** | 辅助按键：滑动=input1 corona-keys→键 1/2/64/65，辅助按键=MCU 低位 cmd→`DealMcuCommand` 的 `dotpresskey` 门控；`step87_dotpresskey_noslide.py` 在死函数 CheckUpdate 放跳板，`DOTPRESSKEY=1` 时让 `get_key_onboard1` 返回 0（滑动失效，辅助按键不受影响）；卡 `X1II_dotpress_noslide_payload.zip`。隐藏功能：工厂测试（`dword_5CCB1C==1`+`x1ii.bin` MD5，默认锁死）、旧 `x1.fw`/`update-script`（死代码）、USB 串口 SN/MAC 烧录协议、ttyS1 root shell、sysdaemon FIFO、MCU 预留命令位等 |

---

## 1. 固件容器结构与解包

### 1.1 容器格式

- 文件 `X1II.fw` 本身是 gzip 流：
  - 头 `1f 8b 08 00 9a 66 74 5a 00 03`，`mtime=0x5a74669a=1517577882`（2018-02-02 13:24:42 UTC / 21:24:42 CST），OS=3（Unix）。
  - 解压后大小 **96,378,880** 字节，内容是一个 GNU tar（第一成员名 `fifo_uimage`，uid/gid=1012，uname/gname=`zhangy`）。

### 1.2 tar 成员（`work/extracted/`）

| 成员 | tar 内偏移 | 大小 | mtime (UTC) | MD5（与 .md5 文件一致） |
|---|---:|---:|---|---|
| `fifo_uimage` | 0x0 | 2,205,358 (0x21a6ae) | 2017-12-22 07:53:19 | `e6825b70d052a2f192c63871a26cb555` |
| `fifo_uimage.md5` | 0x21aa00 | 32 | 2018-02-02 13:24:42 | 内容 `e6825b70d052a2f192c63871a26cb555` |
| `fifo_uimageesmt` | 0x21ae00 | 2,205,323 (0x21a68b) | 2017-12-22 07:53:19 | `b79fd8b593be4e93dc58ae39b4a37481` |
| `fifo_uimageesmt.md5` | 0x435800 | 32 | 2018-02-02 13:24:42 | 内容 `b79fd8b593be4e93dc58ae39b4a37481` |
| `fifo_rootfs.yaffs2` | 0x435c00 | 91,952,256 (0x57b1480) | 2018-02-02 13:24:41 | `a27b13c4976f765e2984c30390a1402f` |
| `fifo_rootfs.yaffs2.md5` | 0x5be7400 | 32 | 2018-02-02 13:24:42 | 内容 `a27b13c4976f765e2984c30390a1402f` |

### 1.3 uImage 头（`work/kernels/`）

两者都是标准 U-Boot uImage（magic `0x27051956`），但架构字段为 5 = MIPS，类型 2 = kernel，压缩 1 = gzip，OS 5 = Linux：

| 字段 | `fifo_uimage` | `fifo_uimageesmt` |
|---|---|---|
| 内部名 | `Linux-2.6.31.3-svn888` | `Linux-2.6.31.3-svn850` |
| 时间戳 | 1511248177 = 2017-11-21 07:09:37 UTC | 1495761396 = 2017-05-26 01:16:36 UTC |
| load / entry | 0x80010000 / 0x80015a20 | 0x80010000 / 0x80015a20 |
| payload 大小 | 0x21a66e (2,205,294) | 0x21a64b (2,205,259) |
| payload CRC32 | 0x655cb9d6 | 0x31812bb3 |
| header CRC32 | 0x297aa9e7 | 0x50427e66 |
| 解压后内核 | 5,196,212 字节 | 5,196,196 字节 |

内核 payload 是 gzip 压缩的裸 MIPS 内核镜像（解压后前 0x400 字节为 0，代码自 0x400 开始，正好对应 `load=0x80010000`、`entry=0x80015a20`）。

### 1.4 内核符号重建（vmlinux-to-elf）

内核虽无 ELF 头，但保留了完整 kallsyms。用 `vmlinux-to-elf` 从两个内核镜像分别恢复出 **12,902 个内核符号**，生成可被 IDA 直接打开、带符号的 ELF：

- `work/kernels/vmlinux_svn888.elf`（含 `.kernel` 段 @0x80010000，`.bss` @0x805049b4）
- `work/kernels/vmlinux_svn850.elf`

符号明细：`work/analysis/kernel_svn888_syms.txt`、`kernel_svn850_syms.txt`；对比结果 `kernel_syms_out.txt`。

---

## 2. 内核分析

### 2.1 基本信息

- `Linux version 2.6.31.3-svn888 (eagle@skytc7) (gcc version 4.1.2) #1 PREEMPT Tue Nov 21 15:09:34 CST 2017`
- 架构字符串：`2.6.31.3-svn888 preempt mod_unload modversions MIPS32_R1 32BIT`（MIPS32 R1 小端）
- 板级：`JZ4760B Lepus board setup`，SoC 标识 `JZ4760B` / `Ingenic JZRISC`
- 预置驱动/子系统（从内核符号与字符串确认）：
  - **Ingenic 平台**：JZ4760B 中断/GPIO/DMA/BDMA/MDMA、CPM、TCSM（`/dev/tcsm`，char 238:73）、RTC、Watchdog、I2C、SPI、UART 8250×4（ttyS0~ttyS3）、PWM、LCD/FB（`jz4760_lcd.c` / `jz4760fb_*`）、I2S/OSS 音频（`sound/oss/jz4760_i2s.c`）、MMC/SD（`lepus_sd_*`、`lepus_tf_*`、`lepus_msc2_*`）、NAND（JZ NAND + YAFFS2）、USB MUSBC（`musb_hdrc`）
  - **专用外设驱动**：`msp430`（misc + input）、`alpu-c`（misc）、`axp173`（misc）
  - **无线/USB**：Bluetooth HCI UART（hci_uart）、USB gadget/storage、USB serial
  - **文件系统/网络**：YAFFS2、NFS/CIFS、IPv4/IPv6、crypto（含 anubis 等）
- 内核启动命令行（`root=` 等）不包含在内核镜像里，应由 U-Boot 通过 bootargs 传入；根文件系统分区对应 mtd3（见下）。

### 2.2 NAND 分区表（从 `jznand_init` 引用的内核数据区 0x8048c540 解析）

结构步长 0x38 字节，字段为 name 指针、u64 size（+0x08）、u64 offset（+0x20）：

| MTD 设备 | 名称 | 偏移 | 大小 | 说明 |
|---|---|---:|---:|---|
| mtd0 | `NAND BOOT partition` | 0x0 | 2 MiB (0x200000) | uboot/boot；其后 [2MiB,4MiB) 存在空档 |
| mtd1 | `NAND KERNEL partition` | 0x400000 (4 MiB) | 4 MiB | 主内核 |
| mtd2 | `NAND KERNEL BAK partition` | 0x800000 (8 MiB) | 4 MiB | 备份内核 |
| mtd3 | `NAND ROOTFS partition` | 0xC00000 (12 MiB) | 90 MiB (0x5A00000) | YAFFS2 根文件系统（91,952,256 字节 ≈ 87.7 MiB） |
| mtd4 | `NAND ROOTFS BACK partition` | 0x6600000 (102 MiB) | 18 MiB | 根文件系统备份 |
| mtd5 | `NAND CONF partition` | 0x7800000 (120 MiB) | 8 MiB | 持久化配置区，应用挂载为 `/mnt/mtdblock7` |

合计 128 MiB NAND。

### 2.3 两个内核版本的差异

- 符号名集合完全相同（各 12,902 个），说明同源同配置，仅小改。
- 294 个符号地址整体偏移 `+0xc`，偏移起点位于 **`jznand_init`**（NAND 驱动初始化，0x804dad2c）：`svn888` 中该函数比 `svn850` 长 12 字节。
- 反汇编 diff（`work/analysis/jznand_diff.txt`）显示差异集中在 NAND 控制器的 ECC/NFC 配置：
  - 新增 `lw v1,0x4c($fp); ori v1,v1,2; sw v1,0x4c($fp)`（置某个配置标志位）
  - `ori a3,a3,0xff` → `ori a3,a3,0xffff`
  - `ori v1,v1,0x4400` → `ori v1,v1,0x4440`
  - 其余为指令调度变化及地址重定位差异
- 结论：`fifo_uimageesmt`（svn850，2017-05）是旧版/ESMT NAND 专用分支，`fifo_uimage`（svn888，2017-11）是后续统一调整版；**新版内核主要就是 NAND 初始化参数有改动**。

### 2.4 关键外设驱动细节（IDA + capstone 复核）

- **I2C 总线设备注册**（`board_i2c_init` @0x804ccdf4 → `i2c_register_board_info`）：
  - I2C bus 0：`axp173` @ **0x34**、`alpu-c` @ **0x3D**（`0x804ed260` 处 `i2c_board_info` 数组）
  - I2C bus 1：`msp430` @ **0x48**（`0x804ed2a8`）
- **`/dev/msp430` 驱动**（符号 `msp430_*` @0x80220f80-0x80221724）：
  - misc 设备 + input 设备（`msp430/input0`，注册了 EV_KEY 键码 0x60~0x66），GPIO 中断 0xD2
  - `ioctl` 跳转表 @0x803f25a0，共 7 项：
    - `0`：打印 error
    - `1`：读取并清零全局 IRQ 标志（应用先查此位再读状态）
    - `2`：`i2c_master_recv` 8 字节，解析为两个大端 u32：`msp430_status`、`msp430_cmd`，写回 status 给用户
    - `3`：读取 command（并清零、`enable_irq(0xD2)`）
    - `4`：把用户传入 u32 以大端 4 字节 `i2c_master_send` 给 MSP430（命令位图）
    - `5`：内联 GPIO 时序（写 0xB0010414/0xB0010418，0x4000/1 等，带 50µs 延时）——BSL 进入时序
    - `6`：`msp430_reset()`（复位 GPIO 脉冲）
  - `read()/write()` 直接走 `i2c_master_recv/send`
- **`/dev/alpuc` 驱动**：misc 设备；`write()` = `i2c_master_send`；`read()` = 首字节寄存器地址 + `i2c_smbus_read_i2c_block_data`。
- **`/dev/axp173` 驱动**：ioctl 1..0x11，含关机、充电电流（450/1080 mA）、充电使能、DAC 供电、电量 ADC、GPIO 读取等；`mcl_set_axp173` 将其封装。
- **`/dev/tcsm`**：JZ4760B TCSM 虚拟驱动（rcS 用 `mknod -m 666 /dev/tcsm c 238 73` 创建），供 MPlayer 硬件解码/内存使用。

---

## 3. 根文件系统（YAFFS2）

### 3.1 镜像与解析

- `fifo_rootfs.yaffs2`：91,952,256 字节 = 43,538 × 2112（2048 数据 + 64 OOB），全部 chunk 连续，无 erased/坏块。
- OOB 布局：字节 0-1 = `ff ff`（坏块标记），字节 2-17 = 16 字节 packed tags（little-endian）：`seqNumber=0x1000`（全镜像一致）、`objId`、`chunkId`、`byteCount`。
- 对象头（chunkId=0）：`type` u32、`parentObjId` u32、`sum` u16、`name[256]`（0x0a 起）、4 字节对齐填充、`mode` u32 @0x10c、`uid` @0x110、`gid` @0x114、`atime/mtime/ctime` @0x118/0x11c/0x120、`fileSize` @0x124、`equivalentObjectId` @0x128、`alias/rdev[160]` @0x12c。
- 提取结果 `work/rootfs/`：
  - 2,584 个对象全部可从根到达：232 目录、1,971 文件、378 符号链接、3 字符设备（`dev/null`、`dev/zero`、`dev/console`，mode 020777）
  - 所有对象 uid/gid = 1012；文件 mtime 范围 2016-07-04 ~ 2018-02-02
  - 逻辑文件总大小 82,092,977 字节（约 78.3 MiB）
  - 清单：`work/rootfs_manifest.json`

### 3.2 目录结构概览

```
/
├─ .ash_history          7,503 字节：开发人员 shell 历史（见 §8）
├─ .mplayer/config       默认配置
├─ bin/                  busybox、dbus-daemon、dbus-send、hcitool、hidd、rfcomm、sdptool、
│                        agent、iconv、ntfs-3g 等
├─ sbin/                 bluetoothd、hciconfig、hciattach、bccmd
├─ lib/                  glibc 2.6.1(?) 系列、libstdc++ 6.0.8、libasound、libtag、libjpeg、
│                        libpng、libglib、libdbus、libiconv、libfreetype?、libalpu-c-000.so、
│                        libsacd.so、liboss.so、libbluetooth.so 等
├─ usr/
│  ├─ pv-project/        主应用与资源（见下）
│  ├─ Font/Msyh.ttf      微软雅黑字体 9,794,280 字节
│  ├─ alsa/share/alsa.conf
│  ├─ jz_mips/bin/       udevd、udevstart、ls、ldd
│  └─ local/             DirectFB 1.4、FreeType 2.3.20、BlueZ（含 libasound_module_pcm_bluetooth.so）
├─ etc/                  inittab、rcS、passwd、fstab、udev 规则、inetd.conf 等
├─ dev/  mnt/  proc/  sys/  tmp/  var/  home/  root/  opt/  system/  lost+found/
└─ csrinit.psr           CSR8311 蓝牙补丁（4,282 字节文本 PSR）
```

`/usr/pv-project/` 内容：

| 文件 | 大小 | 说明 |
|---|---:|---|
| `fifo-audio-app` | 2,652,914 | 主应用（MIPS32 LE ELF，未 strip，含 C++ 符号） |
| `mplayer` | 12,864,752 | 播放引擎（未 strip） |
| `mplayer` 目录中的 `mcusoft.txt` | 29,287 | MSP430 MCU 主程序 hex 文本（@0xC400，9,370 字节） |
| `mcuother.txt` | 131 | MSP430 中断向量 hex 文本（@0xFFD8，40 字节 = 20 个向量，复位向量 0xE74A） |
| `system-daemon` | 10,011 | 系统命令守护进程（AF_UNIX FIFO） |
| `g_file_storage.ko` | 62,232 | USB 大容量存储 gadget（vermagic `2.6.31.3-svn620 ...`） |
| `g_serial.ko` | 63,663 | USB 串口 gadget（vermagic `2.6.31.3-svn509 ...`） |
| `320x240-Resource/` | — | 6 套主题、启动动画、快速指南、工厂测试图、语言/图片索引配置 |

> 注：两个 `.ko` 的 vermagic 是更老的 svn509/svn620，但因内核启用 `CONFIG_MODVERSIONS`，`same_magic()` 在模块加载时只比对空格后的 `preempt mod_unload modversions MIPS32_R1 32BIT`，因此仍可加载。

### 3.3 `/etc` 与启动流程

- `/etc/inittab`：
  ```
  ::sysinit:/etc/init.d/rcS
  ::respawn:-/bin/sh
  ::ctrlaltdel:/bin/umount -a -r
  ```
  （直接 root shell，无登录）
- `/etc/init.d/rcS`（825 字节）核心步骤：
  1. `mount -t proc /proc /proc`；`mount -o remount,rw relatime=1 /`
  2. `sysfs→/sys`，tmpfs→`/dev`、`/var`、`/tmp`、`/etc`（先把 `/etc` 拷到 `/tmp` 再拷回 tmpfs）
  3. `mknod /dev/null c 1 3`；`devpts`→`/dev/pts`；`mknod -m 666 /dev/tcsm c 238 73`
  4. 环境：`PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/jz_mips/bin/`，`LD_LIBRARY_PATH=/lib:/usr/local/directfb-prefix/lib:/usr/local/freetype-prefix/lib`，`ALSA_CONFIG_PATH=/usr/alsa/share/alsa.conf`，`ulimit -n 819200`
  5. `mkdir -p /var/run`；`insmod /usr/pv-project/g_file_storage.ko`
  6. `cd /usr/pv-project && ./fifo-audio-app &`
  7. `/usr/jz_mips/bin/udevd --daemon`；`/usr/jz_mips/bin/udevstart`
- `/etc/passwd`：`root::0:0:root:/:/bin/sh`、`123:x:1000:1000:Linux User,,,:/home/123:/bin/sh`（root 空密码）
- `/etc/inetd.conf` 有 `telnet stream tcp nowait root /sbin/telnetd`，但 rcS 未启动 inetd，默认不开放。
- `/etc/udev/rules.d/10-mmc.rules` + `scripts/mmc.sh`：mmcblk 分区 add/remove 自动挂载 `/mnt/mmc`（vfat→默认→ntfs-3g），并写 `/tmp/mmc_add`。

---

## 4. 主应用 `fifo-audio-app` 分析

### 4.1 二进制属性

- ELF32，MIPS 小端，`ET_EXEC`，入口 `0x412190`，`.text` 0x412190–0x54e8d0（约 1.29 MB 代码）。
- 未 strip：`.symtab` 2,688 个命名符号、约 2,141 个函数（IDA 识别 2,357 个函数），函数名完整，可读性极高。
- 源文件线索（`.symtab` 的 STT_FILE）：
  `fifo-audio-main.cpp`、`fifo-audio-player.cpp`、`fifo-audio-playset.cpp`、`fifo-audio-sysset.cpp`、`fifo-audio-filelist.cpp`、`fifo-audio-classlist.cpp`、`fifo-audio-encrypt.cpp`、`fifo-audio-trans-pinyin.cpp`、`gui-module.cpp`、`input-module.cpp`、`mcl-module.cpp`、`mcu-module.cpp`、`profile-module.cpp`、`tools-module.cpp`、`sqlite3.c`、`md5_dgst.c`、`des_enc.c`/`ecb_enc.c`/`cbc_cksm.c`/`set_key.c`/`str2key.c`、`alpu-c-12f.c`。
- 依赖库（`NEEDED`）：`libjpeg.so.62`、`libcharset.so.1`、`libiconv.so.2`、`libdirectfb-1.4.so.0`、`libfusion-1.4.so.0`、`libdirect-1.4.so.0`、`libdl`、`libpthread`、`libtag.so.1`（TagLib）、`libstdc++.so.6`、`libm`、`libgcc_s`、`libc`。
- DWARF 调试信息极少：仅内嵌 SQLite 3.6.22 带 DWARF（原始编译路径 `/home/chenyou/sqlite3/sqlite-3.6.22`），其余为 ELF 符号表。

### 4.2 `main()` 启动流程（`0x427c20`）

1. `init_system_d()`：清理/创建 FIFO `/tmp/sysdaemon_a`、`/tmp/sysdaemon_d`，执行 `./system-daemon &` 并以读写方式打开两条管道。
2. `mcl_module::init(61)`：创建 AF_UNIX socket `/tmp/sock_play` 并 `listen(1)`，启动 `./mplayer -vo NULL -colorkey 0x020202 -dynamicbuf 0 &`。
3. `ConfigInit()`：挂载 `/dev/mtdblock5`（yaffs2）到 `/mnt/mtdblock7`，读取/初始化配置文件（详见 §4.3）。
4. `puts("X1Fiio 20171117-1517")`（构建时间 2017-11-17 15:17）。
5. `FileSysInit()`、`gui_module::init(320×240, DirectFB)`、`SetBackLight2`、加载主题背景。
6. `tools_module::init(3, "/tmp")`、`mcu_module::init(61)`（打开 `/dev/msp430`）、`input_module::init_module(3,61,false)`（打开 `/dev/input/event0..2` 并启动 3 个读键线程）。
7. 若 `mcu_updateflag==0 && bluetooth_flag!=0`：给蓝牙上电（AXP173 命令 5 + GPIO 163/170 脉冲），启动 `Init_bluetooth` 线程。
8. 启动 `check_ppcpu` 线程（USB/充电/蓝牙连接状态巡检，1 秒周期）。
9. `InitFavBase()`、`FontInit()`。
10. `CheckEnctryptChip()`：不在位 → 绘制 "Not Entrypt Chip"，30 秒/60 秒循环后写 `SLEEPWAY=0`、断蓝牙、AXP173 关机；**正常必须通过 ALPU-C 认证**。
11. 工厂测试后门：`dword_5CCB1C == 1` 且 `/mnt/mmc/x1ii.bin` 存在且 MD5 为 `29738475434e12f867276168d30d6f62` → 进入 `factoryTesting()` → step5。
12. **MCU 首次升级检查**：`mcu_updateflag == 1 || access("/usr/pv-project/.alreadymcu") != 0` → `IntoMcuUpdate(); system("reboot")`。由于 rootfs 内没有 `.alreadymcu` 且默认 `MCUUPDATE=1`，**刷完固件首次开机必走 MCU 升级并重启**。
13. 主循环（`MainScheduling`）：按键分发、菜单、音量/背光、TF 卡插拔检测、USB/耳机/底座/车载模式、电量显示等。

### 4.3 配置系统：`/mnt/mtdblock7/Config.ini`

- 首次启动：若 `/mnt/mtdblock7/Config.ini` 不存在或处于工厂测试，则 `cp 320x240-Resource/Config/Config.ini /mnt/mtdblock7`。
- 应用每次写配置后 `sync`；读取使用大小写不敏感的 INI 解析（`profile_module::ReadConfig`），写入用重写临时文件再复制的方式。
- 默认 `320x240-Resource/Config/Config.ini` 关键值：

| 节 | 键 | 默认值 | 含义 |
|---|---|---|---|
| PLAYER | PLAYMODE | 2 | 播放模式（1..5，2 顺序？由 `PlayMode` 使用） |
| PLAYER | VOLUME | 33 | 上次音量 |
| PLAYSET | MEMPLAY | 0 | 断点记忆播放（0..2） |
| PLAYSET | GAPLESS | 2 | 无缝播放 |
| PLAYSET | MAXVOL | 100 | 最大音量 30..100 |
| PLAYSET | VOLMODE | 0 | 音量模式（1 = 开机音量自定义） |
| PLAYSET | BOOTVOL | 33 | 开机音量 |
| PLAYSET | EQTYPE | 0 | 均衡器预设 0..8 |
| PLAYSET | CIRCUITWAY | 1 | 线路输出/固定电平相关 |
| PLAYSET | CBALANCE | 0 | 声道平衡 -10..10 |
| PLAYSET | JUMPDIR | 1 | 文件夹跳转 |
| PLAYSET | REPLAYGAIN / SENSITIVITY / FIXEDLEVEL | （运行时读） | 回放增益、转盘灵敏度 1/2/3、固定电平 0..2 |
| OTHERS | AUTOLOAD | 0 | 自动加载媒体库 |
| OTHERS | LOADCOUNT | （运行时读） | 媒体库加载次数（缺失则重置数据库） |
| OTHERS | BLUETOOTH / AUTOLINKBLUE | 0 / 1 | 蓝牙开关 / 自动回连 |
| OTHERS | LOCKKEY | 0 | 按键锁模式 0..2 |
| OTHERS | BACKLIGHT / BACKLEVEL | 60 / 4 | 背光时间 30..120 s / 亮度 0..9 |
| OTHERS | SAVEPOWER / SAVETIME | 1 / 5 | 省电待机开关 / 1..8 分钟 |
| OTHERS | SLEEPWAY / SLEEPTIME | 0 / 10 | 睡眠关机 / 10..120 分钟 |
| OTHERS | OUTPUTWAY | 0 | 输出方式（PO/LO） |
| OTHERS | CARMODE / CARCHARGE | 0 / 1 | 车载模式 / 车载充电 |
| OTHERS | THEMEWAY | 0 | 主题 0..5 |
| OTHERS | LINECONTROL / MNAMEWAY / COVERDISPLAYMODE / LYRICDISPLAY | 1/0/1/1 | 线控、歌名显示、封面显示 0..2、歌词显示 |
| OTHERS | DOTPRESSKEY | （运行时） | 点按按键（“辅助按键”） |
| OTHERS | LANG | 缺失则 `first_open=1` | 语言 0..10 |
| OTHERS | FONTSIZE | 1 | 字体大小 |
| OTHERS | MCUUPDATE | 1 | 置 1 触发下一次开机升级 MCU |
| OTHERS | TURNTABLEVOICE | 1 | 转盘提示音（控制 `/sys/class/input/input1/device/hummer_ctrl`） |
| OTHERS | BOOTRESET | 缺失则删除 `database.db` 并重置 LOADCOUNT | 配置版本升级标记 |
| — | BLUEADDR_Controler / BLUETYPE_Controler / BLUEADDR_Headphones / BLUETYPE_Headphones / BLUECOUNT | 运行时写入 | 最近连接的蓝牙设备 |

- `ConfigInit()` 中 `LANG` 缺失或 >=11 → `first_open=1`，首次进入会 `SetLanguage(1)`。
- `BOOTRESET` 缺失 → `rm /mnt/mtdblock7/database.db -rf`，清空媒体库并写回标记。

### 4.4 MCU 协议与 MSP430 升级

**正常通信**（`mcu_module` + `/dev/msp430`）：

- 应用侧线程 `mcu_module::run()` 每 200ms：
  - `ioctl(1, &ready)`：查询内核 IRQ 标志
  - `ioctl(2, &status)` 取 `msp430_status`
  - `ioctl(3, &cmd)` 取 `msp430_cmd`
- 命令发送 `send_mcucommand(cmd)`：把 `1 << cmd` 加入队列，经 `ioctl(4, value)` 以 4 字节大端写入 MSP430；另有最高位 `0x80000000` 作为特殊队列指令（用于 `send_initconfig`）。
- `send_initconfig(value)` 直接发 32 位配置字（开机后根据 dock/way_output/linecontrol 计算：如 0x02100000、0x04200000 | 0x01000000 / 0x00800000 等）。
- 状态字位（`DealMcuStatus`）：
  - bit24：输出异常 → 停播并显示文案 363/367
  - bit26：`headphone_det` 耳机插入
  - bit27：`play_prepare`
  - bit28：`po_lo_status`（PO/LO 输出状态）
  - bit29：`mcuwork_status`（MCU 就绪）
  - bit30：`dock_status` 底座
  - 低 8 位：`mcu_version`
- 命令位（`DealMcuCommand` → 键值映射；**第二阶段经 IDA 重新反编译修正，并与 MCU 固件对照，详见 §13.4**）：
  - 不受 `dotpresskey` 门控（立即生效）：bit30 → 70，bit29 → 71，bit28 → 93，bit27 → 95，bit26 → 94，bit25 → 96/82，bit24 → 97/83，bit21 → 91，bit20 → 92；bit22、bit19 只清命令字
  - 受 `countdown_flag==0 && dotpresskey && !screen_flag` 门控：bit15 → 2/1/70，bit14 → 71/2/1（播放/暂停/短按语义），bit13 → 57（上一曲），bit12 → 58（下一曲），bit11 → 82/65/64，bit10 → 83/65/64，bit9 → 59，bit8 → 60
  - 这些位直接来自 MCU 命令字 0x2134/36（§13.4）：bit13/14 = 触摸轮两个方向转过 20 步，bit12/11/10 = 长按后 1/2/3 次点击，bit9 = 长按，bit8/7/6/5/4 = 松开类事件。
  - 主机→MCU 命令（`send_mcucommand(n)` 发 `1<<n`，MCU 按 bit31→bit12 解码）：n=31 `0x80000000` 特殊标记（MCU 端触发 DBC2）、30 耳机插入后置 `play_prepare`、29/23 E0D0（P2.4 关、等待、P2.1/2.0 清零）、28 置 `poweroff_pend`、27/26 PO/LO 切换（置/清 `po_lo`，操作 P2.5/P2.1/P2.0）、25/24 **触摸输入使能/禁止**（RAM 0x2012；旧报告误标为“线控”）、22 清 `play_prepare`、21 拉低 INT(P2.2) 并休眠、20/19 P2.5 置/清 + `po_lo` 清/置、18/17 P2.4 清/置 + 状态 bit23 置/清（蓝牙电源）、16/15/14 触摸灵敏度 1/2/3（阈值 270/200/130）、13/12 空操作。
- 状态轮询线程中还维护 `firstmcu_default`，MCU 就绪后发送初始配置。

**MCU 固件升级**（`IntoMcuUpdate` → `UpdateMcuFun`，0x413504）：

1. `MSP430BSL_unlockDevice()`（发送 BSL 解锁序列）两次，失败则 `update_retok=-1`。
2. `MSP430BSL_SendData("/usr/pv-project/mcusoft.txt")`（最多 3 次），再 `mcuother.txt`。
3. 发送格式（`MSP430BSL_SendData`）：解析文本 hex（`@addr` 设置地址，后续每字节一个 hex 数），每累计 128 字节按 MSP430 BSL 帧发送：
   - 帧：`0x80`，字节数（10 位？）+ 4 字节地址，然后数据，最后 CRC16；地址/数据大端，CRC16 多项式 0x1021、初值 0xFFFF（`calculateCRC16`）。
   - 每次写后 `read(fd, 8)` 并用 `CheckBSLResponse` 校验回显。
4. 读回校验 `MSP430BSL_ReadData(addr, len)`；读 `0xFFFE` 的复位向量，`MSP430BSL_setProgramCounter()` 跳转。
5. 结果码：`-1` unlock 失败、`-2` mcusoft 发送失败、`-3` mcuother 失败、`-4` 参数空、`-5` 读回失败、`-6` 复位向量失败、`-7` 设置 PC 失败、`1` 成功。
6. 成功/失败都会写 `MCUUPDATE=0` 到 `/mnt/mtdblock7/Config.ini` 与 `320x240-Resource/Config/Config.ini`，并 `touch /usr/pv-project/.alreadymcu`；随后 main `reboot`。
7. MCU 固件数据见 §7。

### 4.5 ALPU-C 加密芯片验证（`CheckEnctryptChip`，0x4aa8a4）

- 打开 `/dev/alpuc`（`O_RDWR|O_NONBLOCK`，0x82）。
- I2C 器件地址 0x7A（8 位写法；内核 7 位地址 0x3D）。
- 首次初始化序列：
  1. 向 0x80 写 16 字节 0（延时 1ms）
  2. 向 0x20 写 1 字节 0，向 0x22 写 0x83
  3. 读 0x30 共 16 字节 → `alpu_EDR()` → 写回 0x30
  4. 延时 45ms；读 0x73/0x74/0x75/0x76 各 8 字节，拼出两组 8 字节 USI 序列号 → `Read_USI()`
  5. `alpu_CERTI()` 生成 16 字节 → 写 0x40
- 之后循环最多 10 次挑战-应答：
  - 用 `alpu_rand()`（LCG：`1103515245*(rand()+seed)+12345` 取第 16 位）生成 8+8 字节随机数
  - 读 0xE9 共 16 字节到 v30；`aselp_pitch_check(v19, v20, v29, v30)` 得到 16 字节响应写回 0xE9
  - 45ms→5ms 后读回 0xE9 16 字节；`aselp_pitch_check2(v18, v30)` 得到 8 字节，与 v19 比较，全等则成功
  - 失败置 `flag_init=0` 重跑初始化；10 次失败 close 并返回 -1
- 成功打印 `tx Data`/`dx Data` 并返回 1。库 `libalpu-c-000.so` 是 ET_REL 对象（`alpu_EDR`、`alpu_CERTI`、`Read_USI`、`aselp_pitch_check`、`aselp_pitch_check2`、`alpu_dec` 等已静态链入主程序；`alpu_dec` 为 ALPU 数据解密例程）。
- 主程序在此处失败不会继续启动 UI，而是关机 → 构成硬件绑定/防克隆检查。

### 4.6 USB 模式切换、SN/MAC 烧录

`check_ppcpu` 线程每秒调用 `GetUsbLinkStatus()`（读 `/sys/devices/platform/musb_hdrc.0/uh_cable`）：

- `vbuslink=1, pc_link=1`（USB 接电脑）→ 主循环进入 `CheckUsbLink()`：
  - 停止播放；`GetDeviceNum()` 枚举 `/dev/mmcblk0p0..4` 再 `/dev/mmcblk0..4`，找到第一个存在者作为 TF 卡设备 `s`。
  - **若 `s` 为空**（无可导出 TF 卡）：卸载 `g_file_storage.ko`、加载 `g_serial.ko`，出现 `/dev/ttyGS0` 后启动 `RunWriteSnFun` 线程 —— **产线 SN/MAC 烧录模式**：
    - 设备收到 `GET` → 回 128 字节 `X1II-<SN>-<MAC>`（`ReadSnCode` + `ReadMac`，缺失则 `X1II-` 加 MAC）
    - 收到 `X1II-<sn>`（含 2 个 `-`）→ 写 `/mnt/mtdblock7/sncode.ini`
    - 收到 `MAC-<mac>`（1 个 `-`）→ 写 `/mnt/mtdblock7/blemac.ini`
    - 收到 `X1II-<sn>-<mac>`（3 个 `-`）→ 同时写两文件
    - 写成功删除 `/bluez.psr`（使蓝牙 MAC 重新生成），并向 `/dev/ttyGS0` 执行 `echo X1II-success > /dev/ttyGS0` / `echo X1II-fail > /dev/ttyGS0`
  - **若 `s` 存在**：加载 `g_file_storage.ko file=<s> removable` 导出 TF 卡为 USB 大容量存储，直到退出。
- `vbuslink=1, pc_link=0`（接充电器）→ 仅充电管理。
- `CheckUsbLink()` 内部还会按键处理、TF 卡状态变化、重新挂载 `/mnt/mmc`（vfat→utf8→ntfs-3g）。

### 4.7 蓝牙子系统

- 硬件：CSR8311 A08（PSR 注释 `gem_5hci_rom_bt4.0_gemA08_...`），挂在 `/dev/ttyS2`（BCSP，`hciattach -s 3000000 /dev/ttyS2 bcsp 3000000`）。
- `Init_bluetooth`（0x422d74）：
  1. 如无 `dbus-daemon` 则 `dbus-daemon --system`
  2. 若 `/mnt/mtdblock7/blemac.ini` 存在且 `/bluez.psr` 不存在 → `SetBluetoothMac()` 生成 `/bluez.psr`：
     ```
     &0001 = 00xx xx xx xx xx xx
     &01fe = 6590
     &01BE = 01d8
     &01EA = 002D C6C0
     ```
  3. 可选 `/bluez.psr` 存在则 `bccmd -t bcsp -d /dev/ttyS2 -b 115200 psload -r /bluez.psr`，否则加载固件自带 `/csrinit.psr`；然后 `hciattach`、`bluetoothd -d`、`hciconfig hci0 piscan`、`agent -a hci0 0000 &`
  4. 自动回连：读取 `BLUEADDR_*`/`BLUETYPE_*`/`BLUECOUNT`，`hcitool lp <mac> RSWITCH`、`hidd -H --connect <mac>`、D-Bus 调用 `org.bluez.AudioSink.Connect` / `org.bluez.Headset.Connect` 等
  5. 支持 A2DP 接收与 HID（`/dev/input/event3` = hidd，`/dev/input/event4` = a2dp input）两套输入线程
  6. 本地名 `FiiO X1II`（`/usr/local/bluez/etc/bluetooth/main.conf`），Class `0x000100`，DiscoverableTimeout=0、PairableTimeout=0
- `csrinit.psr`：CSR Synergy 18.5 的 `pb-109r16_8241_csr8311.psr`（2014-01-08 构建，2015-10-05 check-in）；含 23 个 PSKEY：`&01fe/01BE/01EA/003c/0021/216d/2175/241a` 及 `PATCH50..55/58..61/63..65/107/112` 等
- 蓝牙相关关闭/重启命令：`hciconfig hci0 down`、`killall -9 bluetoothd/hciattach/bccmd/hidd/dbus-send/hcitool`。

### 4.8 显示与 UI 资源

- `gui_module` 基于 DirectFB 1.4（fbdev 系统模块，`/dev/fb0`；`echo 1/0 > /sys/class/graphics/fb0/lcd_gpio_config` 控制 LCD 配置）。
- 屏幕 320×240，资源目录 `usr/pv-project/320x240-Resource/`：
  - `Config/Config.ini`：默认配置
  - `Config/pic_list1.txt ... pic_list6.txt`：各主题图片索引（`[id, 路径, x, y]`，约 650 行/个）
  - `Config/txt_list_{en,ch,big,de,fr,ita,jp,kor,rus,sp,thai}.txt`：11 种语言文本表（`[id, 文本, x, y]`）
  - `Image/`：`theme1..theme6`（各 391/391/391/80/80/208 个 PNG）、`boot_animation`（62）、`quick_guide/{cn,en}`（44）、`factory_testing`（18）、`number_letter`（75）、`common_pic`（34）、`update`（2）
  - 字体 `/usr/Font/Msyh.ttf`（微软雅黑，9.8 MB）
- `pic_list` 关键 ID：726 = 通用空白/黑底，892+ = 电池电量图标，113 = 启动/恢复界面，menu 文本 1..5 为主菜单项。

### 4.9 媒体库、数据库与输入格式

- SQLite 3.6.22 静态编入，数据库 `/mnt/mtdblock7/database.db`：
  - `tfcard(id INTEGER PRIMARY KEY AUTOINCREMENT, name VARCHAR(1024), url VARCHAR(1536), album VARCHAR(512), songer VARCHAR(512), style VARCHAR(512), title VARCHAR(512), time INTEGER, time_end INTEGER, time_create INTEGER, Initial INTEGER, track INTEGER)`
  - `favority(...10 列，少 track)`
  - SQL 大量使用 `like ""`/`like "%s"`、`group by ... COLLATE NOCASE`；插入/删除字符串直接拼接（文件名进入 SQL 时未转义，存在 SQL 注入/损坏风险）。
- 支持扩展名（大小写混合列举）：`.mp3 .wav .wma .ape .aif/.aiff .m4a .aac .ogg .flac`，播放列表 `.m3u/.m3u8/.cue`，歌词 `.lrc`。
- 媒体库同步：`LoadMusicLib`、`LoadFileDir`、(`LoadFolderList`、`GetMusicInfo`、`GetId3Info` 使用内嵌 TagLib + 原生 ID3/FLAC/APE/WAV/AIFF 封面解析)、`SyncDatabase`、`AutoSyncData`、`UpdateDatabase`。
- 中文排序：`fifo-audio-trans-pinyin.cpp`（`utf8_2_pinyin`），20,902 字节的小写字母拼音数据表 @0x552ee0。
- 封面/歌词：`/tmp/coverpic.jpg`、`/tmp/tmplyric.txt`、`/tmp/tmploadm3u.txt`、`/tmp/tmploadcue.txt`、`/tmp/nosupport`。

### 4.10 播放引擎接口（`mcl_module` ↔ MPlayer）

- `mcl_module::init` 创建 AF_UNIX 流 socket `/tmp/sock_play`，`listen(1)`，启动 `./mplayer -vo NULL -colorkey 0x020202 -dynamicbuf 0 &`。
- MPlayer 连接后，应用发送文本命令：
  - `{set-songname\<filename>|ss=<a3>|<a4>|...|90}`（`mplayer_mcl_start`，携带路径、音量、滤波/输出参数）
  - `{mcl-seek\%d}`、`{mcl-playmode\%d}`、`{set-bluetooth-vol\%d}` 等
- MPlayer 侧字符串可见：`{player-status\ready}`、`{player-status\playing}`、`{player-status\exit|%d}`、`{player-status\exit|101}`、`{media-info\no-playing-status}`。
- 音量/混音：`/dev/mixer`（`ioctl 0xC0044D00`，`SOUND_MIXER_WRITE_*`），均衡器 `mcl_set_eq` 8 段，`mcl_set_filter`、`mcl_set_fixedgain`。
- `mplayer_comms` 线程解析 MPlayer 回报的播放状态/进度，用于 UI 更新、切歌、无缝播放（Gapless）。

### 4.11 固件升级逻辑（TF 卡 `x1.fw`）

- `CheckUpdate()`（0x47a5b4）：
  ```
  tools_module::fw_update("/mnt/mmc/x1.fw", "FIFO", "FW1.7.2", "X1II-", 1)
  ```
  注意：**在当前二进制中 `CheckUpdate` 没有任何代码/数据引用（无 `jal`、无函数指针、无符号引用），是死代码**；`TFupdate_firware()` 仅显示确认 UI，`SysSet_Fun` case 27 调用它后也仅返回界面。因此应用内按键“固件升级”在当前构建里不会真正执行 `fw_update`（是否由 U-Boot/其他层处理无法从此包确认；包内只有应用层函数）。
- `fw_update(name, hw, sw, type, a6)` 流程：
  1. `mount -o remount,rw relatime=1 /`；清理旧 `/mnt/mmc/update`
  2. 把 `name` 拷为 `/mnt/mmc/update/update-firmware.bin`，`tar zxvf ... -C /mnt/mmc/update/` 解出 `update-script`
  3. 逐行解析 `update-script`：
     - `hardware_version=` 与传入硬件串 `FIFO` 比较，不一致 → 返回 -2（清场）
     - `software_version=` 与 `FW1.7.2` 比较，相同 → 返回 0（无需升级）
     - `type_version=` 与 `X1II-` 比较，不一致 → -2
     - `md5_check=<file>`：读取 `<file>.md5`（a6=1 时位于 `/mnt/mmc/update/`，否则根目录 `/`），对 `<file>` 计算 MD5 并比对（`md5_file`），不一致 → -1
     - `command_execute=<cmd>`：直接 `system_d(cmd)`（**以 root 执行脚本内任意命令**）
     - 其他行：`rm <line> -rf`
  4. 校验全部通过：`mkdir /mnt/mmc/update/update`，`tar zxvf update-files.tar.gz -C /mnt/mmc/update/update/`，`echo up > /mnt/mmc/update/update/up`，返回 1
- `update_file()`：若 `/mnt/mmc/update/update/up` 存在，则删 `update-files.tar.gz`/`update-firmware.bin`，执行 `cp /mnt/mmc/update/update/* / -rf`，`sync`、`sleep(5)`。
- 结论：升级包**无签名校验**，只有 MD5 列表与版本字符串；只要文件名匹配 `x1.fw` 且进入升级流程，`update-script` 的 `command_execute=` 会被 root 直接执行。
- **网络检索更正（见 §12）**：官方 X1II 升级流程并不是在应用内点升级，而是把 TF 卡根目录的 `X1II.fw`（注意大小写和 "II"）通过“按住转盘左上角快捷键 + 电源键开机”触发，出现 TF 卡升级对话框后由引导/恢复层完成刷写并自动重启。因此应用里的 `CheckUpdate()` 死代码与此一致——真正的升级入口在开机早期（很可能是 U-Boot 或恢复镜像，而非 `fifo-audio-app`）。

### 4.12 工厂测试

- 触发：`dword_5CCB1C == 1` 且 `/mnt/mmc/x1ii.bin` 存在且 MD5 == `29738475434e12f867276168d30d6f62`（4.2 节）。
  - 复核：`dword_5CCB1C`（0x5CCB1C，.bss 零初始化）在当前二进制中只有 main 内 3 处引用：两次读（0x42812C、0x4291D0）和一处写 `-1`（0x428150），**没有任何代码把它写成 1**。因此零售版中该分支处于“休眠”状态，单靠 x1ii.bin 不会触发；它需要工厂版固件/产线工具或内存补丁把该标志置 1（或这是工厂固件遗留、量产后被关掉的入口）。
- 流程：`factoryTesting()` → `showFactoryTest_Step2/3/4`（按键、屏幕、背光、音量、TF 卡、蓝牙等测试；`README` 资源里有 `factory_testing/*.png`）→ `factoryTest_step5()`。
- 进入 factory test 时 `ConfigInit` 会强制用默认配置覆盖 `/mnt/mtdblock7/Config.ini`（`factory_test != 0` 条件）。
- 进入前会保存/恢复音量、播放模式、背光、省电、睡眠标志。
- Factory 模式还可通过 `Setting` 菜单特殊行为进入（`factory_test` 使 SetStart 初始为 2）。
- `factoryTest_step5` 会先确保蓝牙开启（写 `BLUETOOTH=1`、GPIO 上电、`Init_bluetooth`），然后进入 `Setting()`。

### 4.13 电源/电池（AXP173）

- `mcl_module::mcl_set_axp173(cmd,val)` 映射 `/dev/axp173` ioctl：
  - 1（关机/关电）→ ioctl 1（读 reg0x32 后写 0x80）
  - 2（充电电流/电压档）→ ioctl 2（450→reg0x30 0x82/0x33=0xC4；1080→0x80/0xCC）
  - 3（充电使能）→ ioctl 3（reg0x32 bits 0x30）
  - 4（DAC 供电）→ ioctl 5（reg0x12 bits 0xA）
  - 5（蓝牙电源）→ ioctl 6（reg0x12 bit 2）
  - 6（充电使能2）→ ioctl 9（reg0x33 bit 7）
  - 7 → ioctl 0x10（GPIO 脉冲 0xB0010514/0xB0010518）
  - 8 → ioctl 0x11（reg0x80 bits 0xC）
- `GetBatteryValue()`：读取 AXP173 电池电压（`mcl_get_battery`），“首次”阈值 3301/3451/3581/3681/3781/3880 mV 分档 0..5；后续阈值 3310/3460/3590/3690/3790/3880 mV（`current_battery`）；另读 `mcl_get_bat_an`（电流 ADC，0x29 阈值）与 `vbuslink` 判断充满/电压跌落，动态开关充电（`mcl_set_axp173(3,0/1)`）。
- 车载模式（`car_mode`）：改变充电状态、USB PC/适配器电流、`CARCHARGE` 持久化；未插耳机/底座状态切换输出。

### 4.14 其他值得记录的应用逻辑

- **`system_d()` / `system-daemon`**（见 §5）：应用所有需串行化的 shell 命令都通过 `{system-command\<cmd>}` 发给常驻守护进程，收到 `{system-ok\NULL}` 才继续。
- **按键/输入**：`input_module` 打开 `/dev/input/event0..2`，启动 3 个线程；读取 Linux input 事件；支持片上按键、MSP430 虚拟键、蓝牙 HID/A2DP 输入、转盘事件（`humm…` 相关 `/sys/class/input/input1/device/hummer_ctrl` 控制提示音）。
- **省电**：`savepower_flag`/`savepower_time`（60s×N）进入屏保/待机；`sleep_flag`/`sleep_time` 写 `/sys/power/state` `echo mem` 或 AXP173 关机；`SpecialKeyFilter` 处理电源键 88/81 等。
- **调试输出**：大量 `DoEmpty("...")` 与 `printf`，如 `Enter factory Testing`、`=====mcuwork_status==[%d]===`、`========version=====%d===`、`=====headphone_det===%d===`、`----display_update cost time` 等。
- **DES 加解密（遗留代码）**：`tools_module::des_encode_string` / `des_decode_string` / `des_decode_file` 使用 `DES_string_to_key` + ECB；默认密钥字符串 `"i4&3*fp9"`（可被调用方覆盖）。当前二进制中无调用者（死代码），但代码与 OpenSSL DES 实现仍完整保留。
- **MD5**：`md5_file` 用于 factory md5 与升级校验；`MD5_*`/`md5_dgst.c` 链入。
- **外壳/系统命令注入点**：`tools_module::iconv_convert`、`GetMusicInfo` 拼 SQL；`system()`/`system_d()` 中多处以 `%s` 拼接文件路径/配置值（多为可控性有限的路径）。
- **版本相关全局**：`FW1.7.2`、`X1II-`、`FIFO`、`X1Fiio 20171117-1517`。

---

## 5. `system-daemon`（10,011 字节）分析

- ELF32 MIPS LE，未 strip，已反编译（`work/analysis/` 与 IDA DB `work/idb/system-daemon.i64`）。
- `main()` @0x400c38：
  - `unlink("/tmp/sysdaemon_d"); mkfifo("/tmp/sysdaemon_d", 0602); open(...,O_RDONLY)`
  - 以 O_WRONLY 打开 `/tmp/sysdaemon_a`
  - 循环 `read(fd, buf, 0x400)`，非空则 `deal_commnad(buf)`，`usleep(20000)`
- `deal_commnad()` @0x400860：
  - 扫描 `{...}` 块，以 `\` 分隔命令名/参数
  - 若命令名 == `system-command`：
    - 若参数字符串包含 `chdir` → `strstr("chdir ")` 后 `chdir(arg+6)`
    - 否则直接 `system(参数)`
    - 然后写回 14 字节响应 `{system-ok\NULL}`（无长度前缀、无错误码）
- 安全面：FIFO 权限 0602（同机其他用户可写），接收任意 shell 命令并以 root 执行；设计上作为应用特权命令代理。当前设备只有 root 用户，实际风险取决于是否被其他本地进程利用。

---

## 6. MPlayer（`usr/pv-project/mplayer`）分析

- MPlayer `SVN-r32106-snapshot-4.1.2 (C) 2000-2010 MPlayer Team`，全符号保留（8,886 个 STT_FUNC；17,344 个 symtab 符号），12,864,752 字节。
- 配置字符串（.rodata 0xb7c56c，完整行见 `work/analysis/mplayer_strings.txt`）：
  ```
  Configuration: --host-cc=gcc --cc=mipsel-linux-gcc -mips32 --target=mips-linux --enable-cross-compile
  --ar=mipsel-linux-ar --ranlib=mipsel-linux-ranlib --disable-x11 --disable-xinerama --disable-vm
  --disable-termcap --disable-freetype --enable-fbdev --enable-ossaudio --disable-esd --disable-ivtv
  --enable-hardcoded-tables --disable-mencoder --disable-mp3lib --enable-mad --disable-faac
  --disable-faac-lavc --enable-pvr --enable-tv-v4l1 --enable-tv-v4l2
  --extra-libs=-L/usr/local/ -lrt -L ../platform-build/device-extern -lssl -lcrypto -llcms
  --extra-ldflags=-L/home/zhangy/workspace/release/X12/2018_01_18/skytc-project-fifo/mplayer4760b_debug/libmad
  --extra-cflags=-I/home/zhangy/.../libmad-0.15.1b/ -DUSE_IPU_THROUGH_MODE
  -imacros /home/zhangy/.../libjzcommon/com_config.h -I/usr/local/
  -I/opt/musicpd/include/glib-2.0 -I/opt/musicpd/lib/glib-2.0/include
  ```
- 定制点：
  - 构建路径 `.../X12/2018_01_18/skytc-project-fifo/mplayer4760b_debug`（X12 项目、skytc、fifo、mplayer4760b）
  - 自定义源文件：`fifo.c`、`jz47_soc.c`、`jz47_soc_mem.c`、`jz47_soc_rsize.c`、`jz47_vae_map.c`
  - 自定义 ELF 段 `.cache_text0`、`.cache_text1`（地址 0x45c000/0x460000），放置 H.264 CABAC 硬件协同解码函数：`decode_cabac_mb_ref_hw`(0x45c000)、`decode_cabac_mb_mvd_hw`(0x45c0c0)、`decode_residual_bs`(0x4615e0) 等，说明对 JZ4760B 视频硬件 IPU/H.264 解码路径做了定制（`USE_IPU_THROUGH_MODE`）
  - JZ 内存/显示函数：`jz4740_alloc_frame`、`jz4740_alloc_frame_k0`、`jz47_free_alloc_mem`、`jz47_put_image_with_ipu`、`jz47_put_image`、`jz47_calc_ipu_outsize_and_position`、`jz47_get_output_panel_info`、`jz47_calc_resize_para` 等
  - `libmad`、`libasound`、`libpng`、`libjpeg`、`zlib`、`lcms`、`openssl` 依赖；`-vo NULL`、`-colorkey 0x020202`、`-dynamicbuf 0` 由主应用传入
- 与主应用的 socket 协议（见 §4.10）；`/tmp/sock_play` 为 AF_UNIX 路径。

---

## 7. MCU 固件文件（MSP430）

> **第二阶段修正**：MCU 已确认为 **TI MSP430FR2633**（FRAM 15.5 KB、RAM 4 KB、eUSCI_B0 I2C 从机、ADC10、CapTIvate 触摸）。FR2633 的中断向量表实际从 0xFF88 起共 60 项，`mcuother.txt` 只写入其中 0xFFD8–0xFFFF 的 20 项有效向量（第 41–60 号，第 41 号即 CapTIvate）。完整反编译与协议见 §13.4，带注释的反汇编在 `work/analysis/mcu_ida_disasm.txt`。

- **`mcusoft.txt`**：文本 hex，`@c400` 起始，地址 0xC400–0xE899，共 9,370 字节（转成 `work/mcu/mcusoft.bin`）。
  - 指令特征符合 TI MSP430（16 位，如 `30 41` = RET，`B0 12 xx xx` = CALL，`1C 43` = CLR 等）
  - 结束地址 0xE89A；复位向量 0xE74A 落在该范围内
- **`mcuother.txt`**：`@ffd8` 起始，40 字节 = 20 个 16 位小端中断向量：
  ```
  ffd8: DF84 E878 E878 E1AC D2D2 E878 E878 E878 E6F4 E878
  ffe8: E878 E878 E166 E878 E878 E878 E878 E878 E878 E74A
  ```
  0xFFFE（复位向量）= `0xE74A`；0xFFFC = `0xE878`
- 升级路径与协议见 §4.4。注意这些 MCU 固件以**明文 hex 文本**形式放在根文件系统中，未加密/无签名，可被改写并通过 BSL 重新刷入 MCU。

---

## 8. 固件内遗留的开发信息（元数据）

- tar 打包者：`zhangy`（uid/gid 1012），打包时间 2018-02-02 21:24 CST。
- rootfs 全部对象 uid/gid=1012（与打包者一致），部分文件 mtime 2017-12-22，最早 2016-07-04。
- 编译路径/用户名：
  - 主应用：`/home/jlwei/work-svn/mid/system/base/gcc-glibc/build/...`、SQLite `/home/chenyou/sqlite3/sqlite-3.6.22`
  - MPlayer：`/home/zhangy/workspace/release/X12/2018_01_18/skytc-project-fifo/mplayer4760b_debug/...`
  - 内核：`eagle@skytc7`（svn888）、`gd@skytc7`（svn850）；arch 路径 `arch/mips/jz4760b/...`
  - 其他：`jlwei`、`lchen`（`.ash_history` 中 `/home/lchen`）、`skytc7` 编译机、“skytc-project-fifo”项目名
- `.ash_history`（7,503 字节，位于根目录）记录了开发调试命令：`mplayer check.avi`、`ftpget ... 192.168.2.133`、`runqpe -qws&`（Qtopia）、`ts_calibrate`、`jz4760/g_file_storage.ko`、`flash_eraseall /dev/mtd3 /dev/mtd4`、`mkfs.vfat /dev/mtdblock3`、`mplayer40 1.rmvb`、`insmod jz4740_udc.ko` 等 —— 是旧版（Qtopia 时代）开发环境的遗留历史，也泄露了内部 IP（192.168.2.133）与调试习惯。
- `/mnt/mtdblock7/author` 内容 `2b7cf27a193b1089c4c1c074b2a4c126a\n`（33 位字符串，疑似配置分区初始化标记）。

---

## 9. 安全与架构观察

1. **默认 root shell/空密码**：`/etc/passwd` root 无密码，`/etc/inittab` 直接 respawn `-/bin/sh`；物理 UART/console 可拿到 root。`/etc/inetd.conf` 配置了 telnetd，但 rcS 未启动 inetd（默认不监听网络；设备也主要靠 USB 大容量存储/串口）。
2. **升级链路无签名**：`update-script` 支持 `md5_check=` 与 `command_execute=`，仅靠 MD5 与版本串匹配；进入后 `command_execute=` 直接 `system_d` 以 root 执行。`CheckUpdate` 是死代码，但 `fw_update()` 实现与字符串仍完整存在，若其它路径/后续版本调用即构成受控刷机包的任意命令执行面。
3. **MSP430 MCU 固件明文**：`mcusoft.txt`/`mcuother.txt` 未加密，可被替换；升级用 BSL 无口令校验（使用 mass erase/unlock），升级控制完全在应用层。
4. **SN/MAC 无认证**：USB 串口 (ttyGS0) 协议接受任意 `X1II-x-x`/`MAC-x` 写入 SN/MAC；`GET` 可读出。产线通道默认可用，无挑战/签名。
5. **ALPU-C 客户端算法完整保留**：`alpu_dec`/`alpu_EDR`/`alpu_CERTI`/`aselp_pitch_check*` 和 `libalpu-c-000.so` 都在固件内，可用于静态分析或模拟；硬件缺失仅触发 UI 关机，不是强密码学边界。
6. **system-daemon FIFO 任意命令执行**：`/tmp/sysdaemon_a` 模式 0602，同机任意用户可写；`deal_commnad` 解析 `{system-command\...}` 后 `system()`。当前系统基本只有 root 进程在跑，但蓝牙/USB 文件系统挂载等外部输入若被利用可放大。
7. **蓝牙攻击面**：BlueZ + D-Bus + `hidd -H --connect`、`hciattach`，引脚/配对策略宽松（PairableTimeout=0、DiscoverableTimeout=0）；`hidd -H` 以 root 运行，历史上存在多处漏洞的 BlueZ 老版本（需结合具体 BlueZ 版本评估）。
8. **旧内核/无加固**：Linux 2.6.31.3（2009 年基线，2017 年编译），无 KASLR/栈保护等现代缓解（需看编译选项）；MIPS32 用户态老 glibc/NSS/内核网络栈（含 CIFS、IPv6 等未裁剪模块）。
9. **调试信息泄露**：主应用、MPlayer、system-daemon 均未 strip；内核保留完整 kallsyms；`/rootfs` 留有 `.ash_history`、源码路径、内部主机名/IP、构建项目名。对分析非常友好，但对产品发布是明显的信息暴露。
10. **SQL 字符串拼接**：`insert/delete/select ... "%s"` 使用文件名/元数据直接拼接，恶意构造的文件名（U 盘/TF 卡）可破坏查询或造成 SQL 注入（SQLite 层面仍受限于单进程 root 权限）。
11. **`tools_module::des_*` 默认密钥硬编码**（`i4&3*fp9`），当前为死代码；若曾被用于数据加密，密钥已公开。
12. **`/mnt/mtdblock7/Config.ini` 明文**保存音量/输出模式等；`blemac.ini`/`sncode.ini` 明文；无防篡改标记（除 `BOOTRESET`/`author` 字段）。
13. **TF 卡文件名 → root 命令注入（§14.2，第三阶段新发现）**：`LoadCue`/`LoadLyric`/`ParseM3u8Format` 把未过滤的文件路径拼进 `iconv ... "%s"` 交给 `system()`，`DeleteDir` 的 `rm "%s" -rf` 同理。一张特制 TF 卡 + "更新歌曲库"（或浏览进入目录）即可 root 执行任意代码，所有官方版本 1.2–1.7.2 均受影响。

---

## 10. 产物索引（当前目录 `E:\Projects\X1II\`）

```
X1II.fw                          原始固件
REPORT.md                        本报告
tools/                           全部可复现脚本（step1..step61 为第一阶段；step62..step69 + x1ii_fwtool.py 为第二阶段，见 §13）
  x1ii_fwtool.py                 X1II.fw 解包/重打包 + YAFFS2 原位/追加修改 + 反向扫描校验（§13.5）
  step62_strings.py              通用 strings（本机无 strings 命令）
  step64_mcu_elf.py              把 MCU bin + 向量表包成 EM_MSP430 ELF 供 IDA 加载
  step65_sfr_match.py            用 TI 头文件把固件引用的外设地址匹配到具体型号（→ FR2633）
  step66_mcu_sfr_annotate.py     给反汇编加 FR2633 寄存器名
  step67_mips_elf.py             把裸 MIPS 二进制（spl.bin）包成 ELF 供 IDA 加载
  step68_check_modimg.py         检查修改后镜像追加块/擦除块的原始字节
  step69_compare_trees.py        修改后镜像的提取树与原始提取树全量比对
  x1ii_trojan_card.py            不拆机 dump/备份：生成特制 TF 卡（.cue 文件名命令注入 → root 执行卡上脚本，§14；--backup 为完整归档，§16）
  x1ii_backup_verify.py          PC 端校验真机备份：md5、镜像尺寸、全 FF 块、X-BOOT!!/uImage 魔数（§16.3）
  step75_backup_localtest.sh     在假根上本地仿真完整备份脚本（含假 nanddump/坏块/回退，§16.3）
  step76_build_oobread.py        用 keystone 生成 work/mips_tools/oobread（静态 MIPS32 ELF，Ingenic MTD ABI，§16.6）
  step77_emu_oobread.py          自制 MIPS32 子集解释器 + 假 MTD，仿真验证 oobread（§16.6）
  step78_oob_localtest.sh        本地仿真 --oob 卡脚本 + x1ii_oob_merge.py 合并 + 校验（§16.6）
  step79_full_localtest.sh       本地仿真 --full 一键全备份脚本 + merge + 校验（§16.7）
  step80_make_toolpack.py        打包备份工具 zip 到 dist/（§16.8）
  x1ii_oob_merge.py              data.img + oob/mtdN.oob.img → mtdN.full.oob.img（2048+64/页，§16.6）
  step70_trojan_localtest.py     在 PC 上用 POSIX sh 模拟设备端命令行，验证注入语义
  step71_name_chars_test.py      测试触发文件名里的字符在 Windows/FAT 上是否可创建
  step1_unpack.py                gzip 解压 → X1II_unpacked.bin
  step3_tarlist.py / step4_extract.py  tar 成员列举/提取
  step5_uimage.py / step6..7     uImage 解析、内核解压
  step10..14_yaffs*.py           YAFFS2 扫描/字段探测/提取
  step20_elf_parse.py / step21_extract_syms.py  ELF 段/符号/字符串
  step31_dwarf.py                DWARF CU/源文件信息
  step36_kernel_syms.py          vmlinux-to-elf 内核符号整理/对比
  step39..43_*.py                内核分区表、MCU 解析、跳转表、capstone 反汇编
  step50_jznand_diff.py          两内核 jznand_init 差异
  step52_hashes.py / step55..61  哈希、命令列表、资源统计、IDA DB 归档
work/
  X1II_unpacked.bin              解压后的 tar（96,378,880 字节）
  extracted/                     6 个 tar 成员（含 .md5）
  kernels/
    fifo_uimage.payload(.gzip)   内层 gzip 与解压后的裸内核（svn888）
    fifo_uimageesmt.payload(.gzip)  同上（svn850）
    vmlinux_svn888.elf           带 12,902 个 kallsyms 符号的可分析 ELF
    vmlinux_svn850.elf
  rootfs/                        提取出的完整根文件系统（232 目录/1971 文件/378 符号链接）
  rootfs_manifest.json           根文件系统对象清单（objid/path/type/size/mode/mtime）
  mcu/
    mcusoft.bin                  MSP430 代码镜像（基址 0xC400，9370 字节）
    mcuother.bin                 MSP430 向量表（基址 0xFFD8，40 字节）
  analysis/
    fifo-audio-app_funcs.txt     主应用所有函数（地址 大小 名称）
    fifo-audio-app_imports.txt   依赖库 + 231 个导入符号
    fifo-audio-app_strings.txt   4,748 条字符串（带 VA）
    mplayer_funcs.txt / mplayer_strings.txt   MPlayer 符号与 38k 条字符串
    system-daemon_funcs.txt / _strings.txt
    kernel_svn888_syms.txt / kernel_svn850_syms.txt   内核符号表
    kernel_interesting.txt / kernel_hits2.txt / keystr_diff.txt  内核关键字与版本差异
    jznand_diff.txt              两内核 NAND 初始化差异反汇编 diff
    msp430_driver.asm.txt / msp430_driver2.asm.txt / drivers3.asm.txt  内核驱动汇编
    dwarf_out.txt                主应用/MPlayer DWARF 编译单元信息
    hashes.json                  文件哈希汇总
    group_funcs_out.txt / fifo-audio-app_by_file.txt 等
  idb/                           IDA Pro 数据库（fifo-audio-app.i64、mplayer.i64、
                                 system-daemon.i64、vmlinux_svn888.elf.i64）
x1ii_dump_info_only/            真机第一次 --info-only 触发写回的卡上目录（系统快照，§16.1）
x1ii_dump_part/                  真机第二次 dump 触发写回的目录：run.log、mtd{0,1,2,4,5}.img（全 0xFF，§16.2）、
                                 mtd5_conf_files.tgz / conf 清单与身份文件、etc_live.tgz、dev/sysfs 列表
x1ii_dump_backup/                --backup 卡真机结果（§16.5）：x1ii_backup/{mtd0..5.data.img、rootfs.tar、conf.tar、
                                 etc_live.tar、tmp.tar、backup.log、md5sum.txt...} + x1ii_tools/
work/mips_tools/oobread          自制静态 MIPS32 ELF：OOB 采集（Ingenic MTD ABI，§16.6）
work/testcard/                   x1ii_trojan_card.py --backup 生成的示例卡（演练用，§16.3）
work/backup_sim/                 step75 本地仿真的假根与产物（§16.3）
work/testcard_oob/               x1ii_trojan_card.py --oob 生成的示例卡（§16.6）
work/testcard_full/              x1ii_trojan_card.py --full 生成的示例卡（§16.7）
work/oob_sim/                    step78 本地仿真的假根与产物（§16.6）
work/full_sim/                   step79 本地仿真的假根与产物（§16.7）
```

> `doc-tools/`（源码/手册，见 §15）与 `work/web/ingenic/`（数据手册、Debian mtd-utils 等下载物）不重复列出。

### 复现要点

- Python 3.10（`py`）；依赖：`pyelftools`、`capstone`（已通过 `http://127.0.0.1:7890` 代理 pip 安装），以及可选的 `vmlinux-to-elf`（同代理安装）。
- 原始固件仅依赖 Python 标准库即可完成 gzip/tar/YAFFS2 的解包与大多数分析；`vmlinux-to-elf` 仅用于恢复内核符号。
- IDA 9 MCP 用于 `fifo-audio-app`、`system-daemon`、内核 ELF 的反编译；所有反编译结论均有对应汇编/符号证据。

---

## 11. 未决/不确定点

> 第二阶段更新见 §13.7：升级入口已定位到 X-Boot SPL（一代实现已反编译），MCU 型号已确认，官方封包工具已获取；仍未解决的是 X1II 版 X-Boot/mtd4 的内容、BootROM USB boot 可达性、重打包器的真机验证。

- 内核 `root=` 命令行与 U-Boot 环境不包含在本固件包中；mtd3（ROOTFS）作为根设备的判断来自分区名/大小与应用挂载 `/dev/mtdblock5`（CONF）到 `/mnt/mtdblock7` 的命名习惯（若 U-Boot bootargs 指定其它组合，需实机/uboot dump 验证）。
- `CheckUpdate()`、`update_file()`、`des_*` 等在应用二进制中无调用者（死代码），无法从本包判断它们在量产流程中是否曾被调用或被其它隐藏入口（如 U-Boot/恢复模式）使用。
- “esmt” 变体与 NAND 具体料号的对应关系未在包内直接标注，只能确认其内核为旧版 svn850，且 `jznand_init` 的 ECC/NFC 配置在新版 svn888 中发生变化（ESMT 为 `ESMT_FM16AD1G12A/MA` 之类 NAND 型号字符串在内核中存在，但两个内核都包含这些字符串）。
- ALPU-C 芯片内部的 `alpu_dec` 密钥/算法细节仅从客户端反编译得到，未做硬件侧验证。

---

## 12. 网络检索补充信息（2026-12-22）

检索产物保存在 `work/web/`，历史固件保存在 `work/fws/`，版本对比结果在 `work/analysis/versions*`。

### 12.1 官方固件版本与升级方法

- **官方最新（也是论坛唯一列出的）版本为 FW1.7.2**：
  - FiiO 社区《X1II-Firmware download》（id=202107051614167932408）：只列出 FW1.7.2，下载地址 `http://x1pack.fiio.net/1.7.2/X1II.fw`（另附 Google Drive 备份链接），changelog 与 `work/web/ia_changelog.md` 一致。
  - 我们的 `X1II.fw` 与 Internet Archive 保存的官方 `X1II-FW1.7.2.fw` **逐字节完全一致**（大小 39,741,998，MD5 `8dffffcc0c648557f2d1c81a02426013`）。
- **官方升级触发方式**（来自 FiiO 官方《1.如何升级X1Ⅱ?》与 archive 的说明文件）：
  1. 把固件文件**保持原文件名 `X1II.fw`** 拷到 FAT32 microSD 卡根目录（不要重命名，例如 `X1II-FW1.5.6.fw` 不被识别）；
  2. 关机、插入卡，**按住转盘左上角的“快捷键”不放，再按“电源/锁屏”键开机**，直到出现 “TF 卡升级” 对话框再松手；
  3. 进度条完成后自动重启，首次启动会再次要求选择语言；之后建议删除卡上的 `X1II.fw` 并重新“更新歌曲库”。
  - 这说明升级对话框/刷写逻辑位于**开机早期阶段（U-Boot / 恢复层，而不是 `fifo-audio-app`）**——应用里的 `CheckUpdate()` 是死代码也就不足为奇。
  - 升级失败时官方建议：用 ≤32GB 空白卡、在机器内格式化后重试；升级不破坏卡上原有文件；不需要逐版本升级，可直接升到最新版。
- **历史版本列表与 changelog**（FiiO 社区《X1II 固件汇总贴》id=201711140937061838589）：FW1.7.2、1.6.6、1.6.0、1.5.6、1.5.3、1.4.1、1.3.3、1.2.0（另有 1.0 未归档）。各版本修改点与日期见 `work/web/ia_changelog.md`（其中 1.7.2 标注 “2017-02-09” 与 1.6.6 的 2017-11-09 顺序矛盾，结合固件构建时间 2018-02-02 及发布时间，应为原文笔误，大约 2018-02-09）。

### 12.2 已下载的历史固件与版本对比

Internet Archive 条目 `FiiOX1II`（https://archive.org/details/FiiOX1II ，2022-10-22 由 Don Rizzelli 上传，13 个文件，254 MB）保存了 7 个官方版本；通过其镜像主机 `dn721602.ca.archive.org` 已全部下载到 `work/fws/`：

| 版本 | 文件大小 | 主/备内核版本（构建者，日期） | fifo-audio-app 大小 / MD5 | rootfs 对象数 |
|---|---:|---|---|---|
| 1.2 | 37,305,120 | 2.6.31.3-svn663 ×2（chenyou@skytc7，2016-10-01） | 2,521,986 / `e7192847…` | 2561（files 1948） |
| 1.3.3 | 37,288,192 | 同 1.2（svn663） | 2,526,385 / `4c7051f0…` | 2561 |
| 1.4.1 | 37,311,302 | 2.6.31.3-svn747 ×2（chenyou@skytc7，2016-11-24） | 2,539,866 / `c77cab4c…` | 2562（files 1949） |
| 1.5.3 | 38,204,299 | 同 1.4.1（svn747） | 2,596,966 / `11ae1257…` | 2558（files 1945） |
| 1.5.6 | 38,203,096 | 同 1.4.1（svn747） | 2,598,581 / `a0a691e0…` | 2558 |
| 1.6.0 | 38,232,384 | 2.6.31.3-svn850 ×2（chenyou@skytc7，2017-03-20/21） | 2,607,748 / `327ec6e0…` | 2558 |
| 1.7.2（本包） | 39,741,998 | 主 `svn888`（eagle，2017-11-21）；esmt `svn850`（gd，#4，2017-05-26） | 2,652,914 / `e3ab7cf0…` | 2584（files 1971） |

（完整数据：`work/analysis/versions/*.json`、`versions_summary.txt`、`versions_file_diff.txt`）

**有价值的版本差异**：
- **1.2 / 1.3.3 内核为 svn663（解压后 5,175,732 字节）**，1.4.1–1.5.6 升级为 svn747（5,196,212），1.6.0 为 svn850，1.7.2 主内核才变为 svn888、而 esmt 分支仍用 svn850。
- **1.3.3 首次出现工厂测试文件 `x1ii.bin` 与固定 MD5 `29738475434e12f867276168d30d6f62`**（1.2 的 app 中两者计数均为 0）。即“TF 卡 x1ii.bin 触发工厂测试”是 1.3.3 引入的，之后各版本（含 1.7.2）一直保留。
- **1.5.3 把蓝牙栈从旧 BlueZ 2.x（`hcid`、`libbluetooth.so.2.11.2`、hcid.conf、audio/input/network/serial 插件）升级为 BlueZ 4.x（`bluetoothd`、`libbluetooth.so.3.11.2`、`agent`、`main.conf`）**。
- **1.7.2 新增** `lib/libsacd.so`、意大利语文本表 `txt_list_ita.txt`、以及英文 quick_guide 第 11–34 页（共增加 26 个文件）。对应 changelog 中“新增意大利语”。
- 所有版本都包含：`/mnt/mmc/x1.fw`、`/mnt/mmc/update`、`update-script`、`command_execute=`、“Not Entrypt Chip”、`/dev/msp430`、`/dev/alpuc`、`X1II-success`、`mcuother.txt`、`mcusoft.txt`。即 ALPU 认证、MSP430 MCU、USB SN/MAC 协议、以及 `fw_update()` 代码从 1.2 起就存在。
- 各版本 `Config.ini` 键集合相同（32 项）。

### 12.3 社区修改/解包线索

- 百度贴吧《◇02-04◆【产品交流】飞傲自制主题封包问题》（2017-02-04，帖子 id 4966183852）楼主描述定制主题步骤：
  1. 下载官方 `.fw` 固件包；
  2. **使用官方发布的“解压工具”，运行 `unpack.bat` 会把 FW 解压成一个文件夹**（不同播放器需用记事本修改 `unpack.bat` 中的型号参数，例如 X1）；
  3. 解压目录里有 **`litegui`** 文件夹、**`boot_animation`**、**`theme1~6`**（与我们在 rootfs 中看到的 `320x240-Resource/Image/theme1..6`、`boot_animation` 结构吻合）；
  4. 修改主题图片/开关机动画后按其官方指导重新封包。
- CSDN 上有网友上传的 **`飞傲固件修改器.rar`**（约 2.5 MB，声称支持 X1/X3/X5 一代二代，可改开机画面、主题、开关机动画，含修改教程，页面日期 2020/2021 前后；下载需 CSDN 积分/登录，本次未获取到文件本体）。
- 这说明**官方曾发布过固件解包/重打包工具**，社区也有人制作过修改器；对“改固件”的目标而言，除了我们自己写的 YAFFS2 打包器外，还可以继续寻找这个官方 `unpack.bat`/`litegui` 工具包（可能在 FiiO 论坛旧帖/网盘或 CSDN 资源里），以便复用其压缩/MD5/封包逻辑。
- 贴吧另一帖《飞傲x1二代怎么拆?新人拆解发现相当不好拆!》提到内部**屏蔽罩是焊上去的**，拆机困难——这也解释了为什么不拆机方案更有价值。
- 硬件评测补充：X1II 使用 **PCM5242 DAC**（一代为 PCM5142）、**ISL28291** 耳放、**OPA2322** 低通滤波；不支持硬解 DSD（与我们 MPlayer/内核中未见 DSD 硬解路径一致）。

### 12.4 ALPU-C 的厂商与定位（公开资料）

- ALPU 系列是韩国 **Neowine（纽文微）** 的防复制/嵌入式加密芯片系列（百度百科词条“嵌入式加密芯片”/腾讯云开发者社区 2024-07-18 文章/CSDN《Neowine ALPU加密芯片原理》2020-09-02）：
  - I2C 通信接口、ASIC 硬件实现，核心采用 **AES-128**（Rijndael）算法，并带可编程参数（如 ALPU-CV 为 192 位可编程参数、SOT23-6 封装、1.8–3.3V）；
  - **ALPU-C 型号：无 EEPROM 空间，带 4 字节 OTP**（ALPU-FA 为 4KB EEPROM）；
  - 方案为“硬件芯片 + 软件加密库”结合，**为每个客户单独定制算法**；公开宣传语称“即使盗版系统复制了 PCB、内核甚至存储器中的固件，但若缺少 ALPU 芯片，该系统仍然无法工作”——与我们对 `CheckEnctryptChip()` 的静态分析完全一致。
- 因此 X1II 的 ALPU-C 是一颗防克隆/防固件移植的绑定芯片；其客户端协议和认证库已被我们完整静态定位（§4.5），但芯片内部密钥/定制算法未在本次静态分析中恢复。

### 12.5 Ingenic JZ4760 系的 USB 烧录/救砖工具线索

- 国内存在君正通用烧录工具：**`JZ47xx USBbootTool V2.2`**（含 `usb_boot.bin`、`USBbootTool V2.2.exe`、`Usb_Boot_Driver.sys` 等）、**君正生产烧录器 V2.73.3**、以及使用说明“按 M 键连接电脑”进入 USB 下载（CSDN/数码之家/百度文库等来源）。不同机型进入 USB boot 的按键/上电方式不同，FiiO X1II 是否开放需实机测试。
- 开源工具 `gcwnow/ingenic-boot`（GitHub，GPLv3，Ingenic USB boot 工具的 Linux 移植，支持 `--probe`/`--boot`/`--system` 等）：**第二阶段核查修正**——仓库源码树里其实带有 `source/fw_src/stage1/jz4760(B)/`（DDR 初始化 stage1，可用 mipsel 交叉编译器自行构建 `fw_ddr1/ddr2/mddr.bin`）和 `nandflash_4760.c`、`4760mmc.c`，但预编译的 `fw/usb_boot.bin`、`current.cfg`、`*.cfg` 全是 JZ4770（GCW Zero）的。要用于 X1II 需自写 `x1ii.cfg`（CPU_ID=0x4760、EXTCLK、CPUSPEED、SDRAM 类型/位宽/BANK/行列地址）并取得 JZ4760B 的 `usb_boot.bin`，而且前提是 BootROM 能进入 USB boot 模式（X1II 的进入方式未知，需实机验证）。
- 结论：如果实机能在上电时通过按键组合进入 BootROM/U-Boot USB 下载模式，这可能是**不拆机读写 NAND 的硬件级通道**；在未实测前只能作为待验证线索（见 §11 未决点）。

### 12.6 主要网络来源

- FiiO 官方教程：`fiio.com/newsinfo/66937.html`（How to upgrade the X1 2nd gen）
- FiiO 社区固件页：`forum.fiio.com/note/showNoteContent.do?id=202107051614167932408`（X1II-Firmware download）
- FiiO 社区固件汇总：`bbs.fiio.com/note/showNoteContent.do?id=201711140937061838589`
- Internet Archive：`archive.org/details/FiiOX1II`（含 7 个版本固件、changelog、说明）
- 百度贴吧：`tieba.baidu.com/p/4966183852`（飞傲自制主题封包问题）、`tieba.baidu.com/p/8217368025`（X1二代 DIY 固件）、`tieba.baidu.com/p/...`（X1二代拆机）
- ALPU：百度百科“嵌入式加密芯片”、腾讯云开发者社区《韩国Neowine(纽文微)推出四款I2C接口、防复制的强加密芯片》(2024-07-18)、CSDN《Neowine ALPU加密芯片原理》(2020-09-02)
- Ingenic USB boot：CSDN《JZ47xx君正方案MP5固件刷机升级工具V2.2》、GitHub `gcwnow/ingenic-boot`、GitHub `CaesarRulezzz/FiiO-X1II-FW-Updater`

---
## 13. 第二阶段分析（接续，2026-12-22）

新增材料：`doc-tools/`（`FiiO-X1II-FW-Updater`、`ingenic-boot` 两个 GitHub 仓库）、`播放器美化主题工具.rar`（官方 `packtools` + X1 一代引导文件）。新脚本在 `tools/`（`step62`–`step69`、`x1ii_fwtool.py`），新产物在 `work/analysis/`、`work/mcu/`、`work/theme-tool/`、`work/idb/`。

### 13.1 两个 doc-tools 的性质

| 工具 | 实际内容 | 对 X1II 的价值 |
|---|---|---|
| `FiiO-X1II-FW-Updater` | 一个 94 行的 Python 脚本（可打包成 exe）：抓 `fiio.me` 论坛帖里的 `http://x1pack.fiio.net` 链接，比较版本号后下载 `X1II.fw` | 只是下载器，**没有任何刷写/解包逻辑** |
| `ingenic-boot` | Ingenic USB boot 工具的 Linux 移植；含 JZ4760(B)/4770 的 stage1 DDR 初始化源码、stage2 usb_boot、NAND/SD 驱动 | 预编译件与配置全是 JZ4770；见 §12.5 修正 |

### 13.2 `播放器美化主题工具.rar` = FiiO 官方封包工具（X3/X5/X1 一代）

解压到 `work/theme-tool/`，6 个文件：

| 文件 | 说明 |
|---|---|
| `readme.txt` / `unpack.bat` / `pack.bat` | `packtools --unpack -i x5.fw -o x5` / `packtools --pack -i x5 -o x5.fw -m x5` |
| `packtools.exe` | 17,408 字节 PE32，"Copyright (C) 2013-2014 Ringsd"，PDB 路径 `E:\jz\sau_4760\packandunpack\Release\packtools.pdb`（**sau_4760** = JZ4760 项目） |
| `spl.bin` | **FiiO "X-Boot" SPL**，MIPS32 LE，加载基址 0x80600000（大小 0xB9CF0），构建 `Aug 23 2014 16:04:59` |
| `ipl-MCP_ATO_MST9D16D32FMH-540ES.bin` | Ingenic IPL（"IPL Build time: Aug 23 2014 16:01:54"，BCH、坏块处理、"Starting X-Boot"，跳转 X-Boot） |

**结论**：这是 X1 一代（`factory.x1`、`x1.fw`）的工具链，不是 X1II 的。X1II.fw 是 Linux 构建机上 `tar czf` 出来的标准 gzip+tar（uname=zhangy），与 packtools 无关；但 SPL 揭示了 bootloader 层的升级机制（下节），packtools 揭示了一代的容器格式（§13.3）。

### 13.3 一代固件容器（packtools / IHFS）与 X-Boot 升级流程（反编译）

**packtools `--pack` 输出格式（IDA 反编译 0x401F60）**——即一代 `.fw` = **IHFS 镜像**：

- 512 字节头（u32 LE）：`[0]=0x49484653 "IHFS"`、`[1]=0x07F00000`、`[2]=4`、`[4..5]="YYYYMMDD"`、`[6]="HHMM"`、`[7]=文件数`、`[8]=2`、`[12..14]=机型字符串`（`-m` 参数，偏移 0x30，如 `x3`/`x5`/`x1`）、`[127]=0x55AA55AA`
- 再写 3 个 512 字节零扇区（头区共 2048 字节），然后 **2048 × 64 字节目录项**（名字 ≤55 字节、偏移 56 = 起始扇区、偏移 60 = 文件大小；条目按名字排序），再是文件数据（每个文件补齐到 512 字节），最后回头把目录写到偏移 2048
- 末尾追加 **CRC-16/CCITT**（多项式 0x1021，256 项表，以 32 位写入）——不是 CRC32

**X-Boot SPL 启动流程（`start` @0x806000E0）**：

1. 打印 "Getting boot sel keys"，读 GPIO：Port A bit30 / Port E bit10 任一按下才算“按住唤醒键”，否则 `not press wkup key, power off`
2. 初始化（LCD、NAND、MMC、电源），在 RAM 里现算一张 <1024 的**素数表**（埃氏筛，172 个）
3. 读 **Port E bit11**：为高 → "Getting boot message"（显示 `logo.bmp`）→ `boot_normal`；为低 → **"Enter Recovery(boot) routine"** → `boot_recovery`
4. `boot_normal`：从 NAND 上的 ihfs 读 `sys.bin`，用素数表低字节循环 **XOR 解密**，跳到 0x80001000 执行（一代是单体固件，不是 Linux）
5. `boot_recovery` → `update_firmware()`：
   - SD 卡上有 `factory.x1` → 同样 XOR 解密后跳到 0x80001000 执行工厂程序
   - 否则打开 `x1.fw`：读 512 字节头，`machine` 字段必须 == `"x1"`（错误码 10 "machine error"）；读文件末尾 4 字节 CRC，分块计算并显示进度；与 NAND 中 `header_os` 的版本字段比较（"firmware is the diff/the same"）；然后把整个文件从扇区 0 起 **逐块写入 NAND 并回读比对**，最后写回头部 → "update success" → 重启
   - 屏幕状态信息表在 0x80617D50（"start update"/"update success"/"update failed"/"update file not found"/"upgrade file is corrupted"/"waiting sdcard"…共 13 条）
6. SPL 还编译进了 **USB FastBoot**（Android fastboot 文本协议：`erase`/`reboot-bootloader`/`boot`/`recovery`，jz4740 UDC 端点 EP1 in/out）和 `charge_logo_display`，但这两个子系统在这份 SPL 里**没有从 `start` 可达的调用**（`charge_logo_display` 零引用），属于未接线代码

**对 X1II 的推论**：X1II 官方说明“按住转盘左上角快捷键 + 电源开机 → TF 卡升级对话框 → 进度条 → 自动重启”，与此 SPL 的“按键选择 → Recovery → update_firmware → 屏幕进度”完全同一架构。X1II 的新版 X-Boot（mtd0，不在固件包内）应把 `update_firmware()` 换成了解析 `X1II.fw`（gunzip → tar → 按 `fifo_uimage`/`fifo_uimageesmt`/`fifo_rootfs.yaffs2` 名字分别写入 mtd1/mtd2/mtd3）。这一点**仍需实机 dump mtd0/mtd4 才能最终确认**；另一个可能是 mtd4 "NAND ROOTFS BACK"（18 MiB）存放一个小型恢复系统，SPL 用 `mem=192M ... root=/dev/ram0 rdinit=/init` 那类 cmdline 启动它。

**应用层再次确认**：IDA 交叉引用显示 `CheckUpdate`(0x47a5b4) **零引用**，`/mnt/mmc/x1.fw` 字符串只被 `CheckUpdate` 自身引用；应用内没有任何 `X1II.fw`/`fifo_uimage`/nand/mtd 写入字符串；主应用和 MPlayer 里也没有 mtd4。`320x240-Resource/Image/update/{updateback,updateplan}.png`（各 212 字节）和文本 243–246 是死代码 `x1.fw` 路径的遗留。

### 13.4 MSP430 固件：型号确认与完整协议

#### 13.4.1 为什么是 MSP430FR2633

- 代码是 MSP430X 指令集（`mova/pushm/popm/rrum.a/rlam.a/clrx.a/.rpt`），IAR 编译，C++（虚调用、构造表）
- SP 初值 0x3000；FRAM 从 0xC400 起；向量表 0xFFD8–0xFFFF 共 20 项
- 用 TI 官方 `msp430-gcc-support-files` 全部 699 个型号头文件逐一匹配固件引用的外设地址：**只有 FR2433 / FR2633 同时满足 "RAM 到 0x2FFF + FRAM 从 0xC400"**；而向量 41（0xFFD8）在 FR2633 头文件里正是 `CAPTIVATE_VECTOR`，对应固件里读 `CAPIV@0x0B24` 的中断 0xDF84 → **FR2633**
- 全部外设引用都能用 `msp430fr2633_symbols.ld` 解析：CSCTL0-7@0x180、WDTCTL@0x1CC、PM5CTL0@0x130、FRCTL0@0x1A0、Port A（P1/P2）@0x200、RTC@0x300、TA2@0x400、MPY32@0x4C0、eUSCI_B0@0x540、ADC10@0x700、CapTIvate@0xA00（CAPIFG@0xB22、CAPIV@0xB24）
- 这也解释了 I2C 地址 0x48（TI FR 系列 ROM BSL 的 I2C 从地址默认值）和 FRAM 可被 ROM BSL 整体擦写

#### 13.4.2 内存与启动

- 复位 0xE74A：`SP=0x3000` → 停看门狗（WDTCTL=0x5A80）→ IAR C++ 静态构造表（0xC4A6 起）→ `main`(0xCF42) → 空转 `nop; jmp $`，**全部工作在中断里完成**
- 向量表：0xFFD8 CapTIvate→0xDF84，0xFFDE ADC→0xE1AC，0xFFE0 USCI_B0→0xD2D2，0xFFF4 TIMER1_A0→0xE166，0xFFF8 TIMER0_A0→0xE6F4，0xFFFE RESET→0xE74A，其余为陷阱 0xE878（`bis #0x10,SR; jmp $`）
- 时钟：DCO ≈16 MHz（CSCTL2 FLLN=487）；TA2 = SMCLK/8 增计数，CCR0=4000（2 ms）或 100000（50 ms）作超时；RTC 作轮询延时（RTCMOD=3/5）；ADC 通道 **A6** 用于耳机检测（<700 → 插入，置 bit26；≥801 → 拔出）
- 61 处 C++ 虚调用经由固定地址 `mem[0x4004]` 指向的函数表，该地址在 FR2633 公开内存映射中未定义（FRAM 从 0xC400 起），疑为 IAR 工程链接脚本自定义段，**未解**，不影响协议分析
- 关键 RAM 变量：`0x2138/0x213A` 状态字（32 位，`0x213C/3E` 为上次快照）、`0x2134/0x2136` MCU→主机命令字（发完即清零）、`0x2112–0x2115` 主机写入的 4 字节、`0x203E/0x2040` 解析后的主机命令字、`0x2012` 触摸使能、`0x2046` 待关机标志、`0x2058/0x207C/0x2094/0x20AC/0x20C4` 触摸灵敏度

#### 13.4.3 I2C 协议（eUSCI_B0 从机，地址 0x48，P1.2/P1.3）

- 初始化 `E338`：`UCB0I2COA0=0x448`（OAEN|0x48），`UCB0IE=0x0F`（RX/TX/START/STOP）
- **主机写 4 字节**（大端）：START 复位计数器 → RXIFG0 把字节存入 `0x2112+n` → 凑满 4 字节置 `rx_frame_ready`(0x200A) 并唤醒 CPU → 主循环 `C4B8` 拼成 32 位 `hostcmd`，**从 bit31 到 bit12 逐位**查 20 项跳转表（@0xC5FE），处理完清零
- **主机读 8 字节**：START 后 TXIFG0 依次发送 `status[31:0]`（字节 0–3，大端）和 `cmd[31:0]`（字节 4–7，大端），发完清零命令字并唤醒 CPU；P2.2 为 INT 线（`E806`：拉低后进 LPM0）
- 主机命令位 n（应用层 `send_mcucommand(n)` 发 `1<<n`）→ MCU 动作（`C4B8` 跳转表，i = 31−n）：

| n | MCU 动作 |
|---|---|
| 31 | `0x80000000` 特殊标记 → DBC2（应用层在 MCU 未就绪时入队的占位） |
| 30 | `E468`：若 bit24/bit27 未置 → 置 `play_prepare`(bit27) |
| 29 / 23 | `E0D0` / `E84E`：P2.4=0，置 bit23，延时，P2.1=P2.0=0，清 bit23/bit27 |
| 28 | 置 `poweroff_pend`(0x2046) |
| 27 / 26 | `E4A2`/`E656`（需 `po_lo` 已置）：P2.5=0/1、P2.1/P2.0 切换，清/置 `po_lo`(bit28) |
| 25 / 24 | RAM 0x2012 = 1/0 → **触摸轮输入使能/禁止** |
| 22 | 清 `play_prepare` |
| 21 | P2.2=0（INT 有效）+ LPM0 |
| 20 / 19 | P2.5 清/置 + `po_lo` 清/置 |
| 18 / 17 | P2.4 清/置 + bit23 置/清（蓝牙电源控制） |
| 16 / 15 / 14 | 触摸灵敏度 3/2/1（阈值 0x10E/0xC8/0x82） |
| 13 / 12 | 空操作 |

- 状态字位（内核 `ioctl(2)` 的 bytes[0..3]）：bit0–3 = **版本号 0x0B（11）**；bit23 切换中标志（P2.4 相关，E0D0/E234/E5FC/E656 置、E0D0/E234/E4A2/E5FC 清）；bit24 输出异常（CDFA 在耳机插拔沿处理中置位 cf3a、清位 ce5e，应用层据此停播并显示 363/367）；bit26 耳机检测（ADC A6，D084 置/清）；bit27 `play_prepare`；bit28 `po_lo`（P2.5 = 1）；bit29 `mcuwork`（D782/DA74 开始长操作时清零、DBC2 完成后置位——应用层只在此位为 1 时才下发命令）；bit30 `dock`（置位点非立即数指令，未单独定位；D084 拔出耳机路径及 D782/DA74 中清除）；bit31 过渡标志（D532/E234 置位，CDFA/E0D0/E5FC 清除）
- MCU→主机命令字位（bytes[4..7]，`C6C6` 触摸手势状态机 + `D3BC`）：bit13/14 = 触摸轮两个方向累计 ≥20 步；bit12/11/10 = 长按（计数 ≥100）后 10 个 RTC tick 内 1/2/3 次点击；bit9 = 单纯长按；bit8 = 旋转结束；bit7/6 = 方向事件结束；bit5/4 = 长按变体结束（E56C/E508）；bit15 = `D3BC` 标志字映射

#### 13.4.4 BSL 升级协议（应用层 `mcu_module` 反编译）

- 内核 `ioctl(5)` 在 **PE14 / PE0**（PEDATS/PEDATC @0xB0010414/418，旧报告误写成中断寄存器）上打 RST/TEST 进入时序，等待 ≈200 ms
- 帧格式：`80 <len_lo> <len_hi> <cmd> <data…> <crc16_lo> <crc16_hi>`，CRC-16 poly 0x1021 init 0xFFFF，**只覆盖 cmd+data**；响应 `00 80 <len_lo> <len_hi> <data…> <crc16>`，首字节必须为 0，帧头必须 0x80，不检查应答码
- 命令码：`0x11` RX Password（32 字节）、`0x10` RX Data（每帧 ≤128 字节，大端地址）、`0x18` TX Data（每次 ≤8 字节）、`0x15` Mass Erase（代码存在但升级流程未调用）、`0x17` Set PC（数据 `00 hi lo`）
- **口令是全 0xFF**（`init()` 把 this[20..51] 置 0xFF），`UpdateMcuFun` 连续调两次 `unlockDevice`：第一次“错误口令”触发 ROM BSL 的 mass erase（FRAM 变全 0xFF，向量表即口令），第二次口令“正确”解锁——这就是流程里没有任何显式擦除命令的原因
- 之后写 `mcusoft.txt`（0xC400–0xE899）和 `mcuother.txt`（0xFFD8–0xFFFF），回读校验，读 0xFFFE 复位向量（0xE74A）后 Set PC。**MCU 固件没有任何加密或签名保护**

#### 13.4.5 对旧报告 §4.4 / §7 的修正

- 命令位映射：旧版把 bit11/10 与 bit9/8 写反，bit15/14 的含义也不完整（见 §4.4 已更新）
- cmd 25/24 是触摸输入使能/禁止，不是“线控”；cmd 16 也是灵敏度档；cmd 22 清 `play_prepare`
- 内核 `ioctl(5)` 操作的是 Port E 数据置位/清除寄存器，不是中断寄存器
- MCU 不是普通 F2xx/F4xx，而是 FR2633；向量表“20 项”只是有效部分

### 13.5 X1II.fw 重打包器 `tools/x1ii_fwtool.py`

**设计**：不重排镜像，只做最小改动；所有改动在写出前都用**反向扫描模拟器**（与内核 `yaffs_ScanBackwards` 同语义：同一对象同一 chunk 以闪存高地址者为当前版本，标签全 0xFF 视为已擦除）重新解析并与预期文件树逐字节比对。

- `unpack`：gunzip → 6 个 tar 成员 + `_fw_meta.json`（记录原始 mtime，供重打包复现）；`--rootfs` 可顺带导出文件树
- `repack`：按原始 GNU tar 格式重建（ustar、0777、uid/gid 1012、uname/gname zhangy、devmajor/minor 全 NUL、按 10240 补齐），重算两个镜像的 `.md5` 成员，gzip 头沿用原始 mtime/OS=3；写出后自带解压回读校验
- `ylist` / `yverify` / `yextract`：列对象、与提取树比对、导出
- `ymod` / `mod`：`--replace PATH=FILE`、`--add PATH=FILE`、`--mkdir PATH`、`--del PATH`、`--dry-run`。策略：
  - 新旧文件**同尺寸** → 原位覆盖数据（结构零变化）
  - 尺寸变化/新增/删除 → 在镜像末尾追加 `[头块, 数据块…]`（seq 0x1000、头块 byteCount=0xFFFF、尾块 byteCount=实际字节数、0xFF 填充、头块 name 零填充 + 0x109–0x10B 为 0xFF、0x1CC 四字节为 0——全部按原镜像统计出的约定），并把旧头块/数据块的 OOB 标签置 0xFF
  - 新对象 objId 从 2840 起（原镜像最大 2839）；新文件继承一个普通文件的属主/时间，mode = 0x81FF（镜像构建机是 x86，`S_IFREG=0x8000` 被原样存入，内核按 YAFFS 对象类型判定，mode 只用低 12 位）

**验证结果**：

- 不修改直接 `repack`：**tar 与原始 `X1II_unpacked.bin` 逐字节相同**（仅 gzip 压缩流不同，39,530,275 vs 39,741,998 字节）
- `yverify` 原始镜像 vs 前人提取树：1,971 文件 0 不一致
- 修改测试（同尺寸替换、缩小 212→100、放大 131→5000、新增文件、新建目录、删除文件）全部通过内置校验；用独立进程 `yextract` 后与前人提取树比对：1,967 个未改动文件完全一致，改动/新增文件内容正确
- 端到端 `mod X1II.fw → X1II.test.fw` → 再 `unpack` → 比对：一致

**使用**：

```
py -3 -I tools/x1ii_fwtool.py mod X1II.fw X1II.mod.fw --replace "usr/pv-project/320x240-Resource/Image/theme1/xxx.png=本地.png" --dry-run
py -3 -I tools/x1ii_fwtool.py ylist work/extracted/fifo_rootfs.yaffs2 usr/pv-project/320x240-Resource
py -3 -I tools/x1ii_fwtool.py unpack X1II.fw work/out --rootfs work/out/rootfs
```

**限制/风险（必须如实说明）**：

- 全部基于静态分析，**没有在真机上刷过**。重打包的正确性靠“与官方镜像格式逐字节一致 + 模拟内核扫描”保证，但 X1II 的新版 X-Boot 如何消费 tar（是否校验总大小、是否流式写 NAND）未知
- 分区 mtd3 共 46,080 chunk，官方镜像已用 43,538，**只剩 2,542 chunk（≈5.1 MiB）可追加**；整包替换 6 套主题可能超限（工具会报错而不是写出坏镜像）。超限时需要“全量重建”模式（未实现）
- 替换 `fifo-audio-app`/`mplayer`/MCU 文本等大文件时同样受此限制
- 刷机仍走官方流程（按住快捷键开机 → TF 卡升级），**变砖风险由使用者承担**；请保留原始 `X1II.fw`（MD5 `8dffffcc…`）

### 13.6 对旧报告的修正汇总

| 位置 | 原说法 | 修正 |
|---|---|---|
| §0/§7 | MCU 为 MSP430，向量表 20 项 | **MSP430FR2633**（CapTIvate），20 项只是 0xFF88 起向量表中的有效部分 |
| §2.4 | `ioctl(5)` 写 `0xB0010414/418` 为中断寄存器 | 是 Port E 的 PEDATS/PEDATC，在 PE14/PE0 上打 BSL 进入时序 |
| §4.4 | 命令位 bit11/10 ↔ bit9/8 写反；25/24 为“线控” | 见 §4.4 新表；25/24 = 触摸使能/禁止 |
| §4.4 | BSL 口令未说明 | 口令全 0xFF，两次 unlock = mass erase + 解锁 |
| §4.11 | 升级入口“很可能在 U-Boot/恢复层” | 确认为 FiiO 自研 **X-Boot SPL** 的 Recovery 分支（mtd0）；一代实现已完整反编译，X1II 版本不在包内 |
| §12.3 | 官方 unpack 工具待寻找 | 已获取：`packtools.exe`（一代 IHFS 封包器），格式见 §13.3 |
| §12.5 | ingenic-boot 只带 JZ4770 | 源码含 JZ4760(B) stage1，预编译件/配置为 JZ4770 |
| §10 | 产物索引 | 新增 `tools/x1ii_fwtool.py`、`step62–69`、`work/analysis/mcu_ida_disasm.txt`、`spl_strings.txt`、`mcu_sfr_match.txt`、`work/idb/{msp430fr2633_mcusoft, spl_x1gen, packtools}.*.i64`、`work/mcu/hdr_keep/`（FR2633 头文件与链接脚本） |

### 13.7 未决事项（更新）

1. **X1II 的 X-Boot 本体不在固件包内**（mtd0 2 MiB，mtd4 18 MiB 同样未知）：升级时如何校验/写入 tar 成员、是否需要特定文件顺序或大小、mtd4 是否为恢复系统，都需实机 dump 后才能定论。**不拆机的 dump 方法见 §14**（特制 TF 卡 → 设备自行 `dd` 到卡上）；若能 dump 出 mtd0，可用与本次相同的方法（包成 ELF 交给 IDA）在 10 分钟内读完 `update_firmware()`。
2. `mem[0x4004]` 函数表（§13.4.2）。
3. USB boot 通道（BootROM 层）是否可达：X1 的 SPL 在一代固件里未接线 USB FastBoot；X1II 的 BootROM 进入条件未知。
4. ALPU-C 芯片内部算法仍未触及（与本次目标无关）。
5. 重打包器未经真机验证（§13.5 风险说明）。

---

## 14. 不拆机读取 NAND 的方法（2026-12-22）

目标：拿到 mtd0（X-Boot）、mtd4（ROOTFS BACK）等分区的原始内容，而不打开机身、不接 UART。

### 14.1 攻击面盘点

设备对外只有三个输入面，所有进程都以 root 运行，所以任何一条能把字符串送进 shell 的路径都等于 root：

| 输入面 | 能到达的代码 | 结论 |
|---|---|---|
| **TF 卡**（文件名、.cue/.m3u8/.lrc 内容、标签） | 文件浏览器 `LoadFileDir`、媒体库扫描、播放 `LoadLyric`、.m3u8 `ParseM3u8Format` | **存在 root 命令注入**（下节） |
| USB（无卡时 `g_serial.ko` → ttyGS0 产线 SN/MAC 协议） | `RunWriteSnFun`：收到的 128 字节只做 `strcmp("GET")`/`strncmp("X1II-")`/`strncmp("MAC-")`，写入 `sncode.ini`/`blemac.ini`；`system()` 只用固定的 `echo X1II-success > /dev/ttyGS0` | 无注入 |
| USB（有卡时 `g_file_storage.ko`） | 把 TF 卡导出给 PC | 等同于 TF 卡面 |
| 蓝牙（BlueZ 4.x，PIN 固定 `0000`，`hidd`/A2DP） | 命令里的 `%s` 都是 MAC 地址或 D-Bus 对象路径 | 未发现 shell 注入；远端名不进命令 |

### 14.2 漏洞：`.cue` 文件名 → root 命令注入（`LoadCue` → `system_d` → `system()`）

链路（fifo-audio-app 1.7.2，IDA 反编译；所有官方版本 1.2–1.7.2 都含同样代码）：

1. `LoadFileDir(dir)`（0x43862c）列目录：对每个**普通文件**，取末 4 字符在 `".cue .CUE .Cue"` 里匹配，再找**同名主干**的音频文件（`.flac` 等 5 字符扩展名走 `strlen==5` 分支）→ `LoadCue(dir, dir+"/"+name, audioName, 0)`。**没有任何字符过滤**。
2. `LoadCue()`（0x436780）：`fopen` 读前 4 字节，若为 `FF FE`：
   `sprintf(buf, "iconv -f unicodelittle -t utf-8 \"%s\" > /tmp/tmploadcue.txt", cuePath); system_d(buf);`
3. `system_d()`（0x41a154）：`sprintf("{system-command\\%s}")` 写入 FIFO `/tmp/sysdaemon_a`，阻塞等待 `{system-ok\NULL}`。
4. `system-daemon`（0x400860）：取 `{` 到**第一个 `}`** 之间的内容，以**第一个 `\`** 分隔命令名与参数；参数含 `"chdir"` 则 `chdir()`，否则 **`system(参数)`**。
5. `/bin/sh → busybox`（ash）；busybox init 设置 `HOME=/`，rcS 只改 PATH/LD_LIBRARY_PATH，守护进程环境里 `HOME=/`。

路径只被双引号包着，而 `sh` 在双引号内仍做 `$( )` 替换 → 文件名 `a$(命令).cue` 即可执行命令。

**对命令的硬约束**（来自 FAT 文件名 + 守护进程帧格式）：

| 约束 | 原因 | 绕法 |
|---|---|---|
| 不能有 `/` | 路径分隔符，任何文件系统都禁止 | 逐级 `cd`：`cd $HOME;cd mnt;cd mmc` |
| 不能有 `}` `\` | 守护进程帧的结束符/分隔符 | 不用 `${}`、不用反斜杠 |
| 不能含子串 `chdir` | 守护进程会当作切目录（`strstr("chdir ")+6` 为 NULL 时还会崩） | 用 `cd` |
| 不能有 `* ? " < > \| :` | FAT 禁止 | 不能重定向/管道，用 `dd`/`cp`，或干脆只执行卡上的脚本 |

因此触发文件名只放一条最短的引导命令，真正的逻辑放在卡根目录的普通脚本里（脚本内容不受任何字符限制）。

**触发时机**（都是插卡后的常规操作）：文件浏览器**进入**该目录（`fList_Enter`）、**返回上级**（`ReturnUpList`）、**更新歌曲库**（`UpdateDatabase → SyncDatabase → ScanFolderFile → LoadFolderList → LoadCue`，以及 `ScanFirstFile → LoadMusicLib → LoadCue`）、开机记忆播放（`ReadMemPlay`）。`system_d` 阻塞到脚本结束，所以 dump 期间 UI 会定格几十秒。

**备用触发**：`LoadLyric()`（0x4633b0）在 `StartPlay`/`NextPlay`/`ChangeMusic` 时把当前曲目路径换扩展名为 `.lrc`，`FF FE` 开头则同样 `iconv ... "%s"`；`ParseM3u8Format` 对 `.m3u8` 同理（格式串与调用者已确认，守卫条件未逐行核对）。`DeleteDir` 的 `rm "%s" -rf` 也是同类问题。

### 14.3 工具：`tools/x1ii_trojan_card.py`

```
py -3 -I tools/x1ii_trojan_card.py make <卡根目录> [--info-only] [--all] [--lrc] [--watch] [--subdir NAME]
```

生成：

```
<卡>/
├─ a$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh).cue    以 FF FE 开头（UTF-16LE BOM）
├─ a$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh).flac   42 字节最小合法 FLAC 头（同名主干音频文件）
├─ b$(...).lrc / b$(...).mp3                          --lrc 时的备用触发
└─ x1ii_dump.sh                                       设备端脚本（LF 换行）
```

设备端实际执行：`iconv -f unicodelittle -t utf-8 "/mnt/mmc/a$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh).cue" > /tmp/tmploadcue.txt` → 替换式里以 root、cwd=卡根目录跑 `x1ii_dump.sh` → 之后 iconv 报"文件不存在"、`/tmp/tmploadcue.txt` 为空，`LoadCue` 正常继续，**对设备无副作用**。

`x1ii_dump.sh` 默认产出 `x1ii_dump/`：`run.log`（id/uname/env/mounts/proc/mtd/cmdline/cpuinfo/meminfo/ps/dmesg）、`dev_listing.txt`、`sys_class_mtd*.txt`、**`mtd0.img` `mtd1.img` `mtd2.img` `mtd4.img` `mtd5.img`**（`dd if=/dev/mtdblockN bs=2048`，跳过 90 MiB 的 mtd3，`--all` 可含）、`mtd5_conf_files.tgz`（`/mnt/mtdblock7` 整树）、`mtd5_conf_listing.txt`、CONF 里的 `Config.ini/sncode.ini/blemac.ini/author/blueconfig.ini/playlast`、`etc_live.tgz`，最后 `sync` 并写 `DONE`（再次触发时直接退出）。`--watch` 会留一个后台循环：卡根目录出现 `cmd.sh` 就执行并改名 `cmd.done`（一个"文件系统 shell"）。

> **真机修正（§16）**：真机上 `/dev/mtdblockN` 是 Ingenic FTL 块驱动（`mtdblock-jz.c`），读回来**全是 0xFF**，不能用来 dump；轻量脚本的 `mtd*.img` 已改成 `dd if=/dev/mtdN`（字符设备，仅数据、无 OOB）。完整留档请用 `--backup`（§16.3）。

**验证情况（必须如实说明）**：

- 静态链路每一环都在 IDA 里逐函数确认；`{system-command`/`iconv -f unicodelittle`/`tmploadcue.txt` 在 1.2–1.7.2 七个官方包里都存在
- 触发文件名在本机 NTFS 上可创建；设备命令行用 PC 上的 POSIX `sh` 以 `HOME=<假根>`、`cwd=usr/pv-project` 完整模拟：`.cue` 与 `.lrc` 两种命令行都执行了脚本、生成了 `x1ii_dump/`、`/tmp/tmploadcue.txt` 为空文件（`tools/step70_trojan_localtest.py`）；生成的脚本通过 `sh -n` 并在模拟环境跑完（PC 上没有 `/dev/mtdblock`，dd 按预期失败并记入日志）
- **已真机验证（2026-12-22，§16.1）**：用户用 `--info-only` 与默认参数各触发一次，卡上出现 `x1ii_dump_info_only/`、`x1ii_dump_part/`；`run.log` 的 `ps` 里直接可见 `sh -c iconv -f unicodelittle -t utf-8 "/mnt/mmc/a$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh).cue" > /tmp/tmploadcue.txt` 与 `sh x1ii_dump.sh`，`uid=0(root)`、`HOME=/`、`PWD=/mnt/mmc`；`iconv` 随后正常失败，UI 结束后恢复正常。实测还暴露了 `/dev/mtdblockN` 的坑（§16.2）

**建议操作顺序**：

1. 先 `--info-only` 生成一次（只收集 /proc、dmesg，不做 dd），插卡后在文件浏览器进入卡根目录或"更新歌曲库"，看卡上是否出现 `x1ii_dump/run.log`——这一步就顺带拿到了**真实的分区表、内核 cmdline、挂载表、dmesg（含 X-Boot 传给内核的信息）**
2. 再用默认参数做完整 dump
3. `mtd0.img` 用 `tools/step67_mips_elf.py` 包成 ELF（基址按镜像内容定，X1 一代 SPL 是 0x80600000）交给 IDA，读 X1II 版的 `update_firmware()`；`mtd4.img` 看是 YAFFS2 还是 uImage

**安全含义**：这是一条**零点击级别的产品漏洞**——任何人给 X1II 插一张特制 TF 卡并让机主"更新歌曲库"，就能以 root 执行任意代码（读走 SN/MAC、改配置分区、通过 BSL 刷 MCU 固件等）。同时这也意味着本报告 §9 的"默认 root shell"不止限于物理 UART。

### 14.4 其他不拆机通道的评估

| 通道 | 可行性 | 说明 |
|---|---|---|
| **特制 TF 卡（§14.2–14.3）** | **高** | 零风险（不改写任何分区）、零工具依赖、所有固件版本适用 |
| BootROM USB boot（Ingenic `USBbootTool`/xbboot/ingenic-boot） | 未知 | 能直接读 NAND（xbboot `nread`），但有三个未知：X1II 进入 USB boot 的按键组合（BootROM 文档未公开；可试"关机、按住电源键/快捷键再插 USB"看 PC 上是否出现 Ingenic 设备，这一步本身无风险）、JZ4760B 的 stage2 `usb_boot.bin`（ingenic-boot 只带 JZ4770 的）、SDRAM 参数（stage1 需要正确的 DDR 类型/位宽/BANK/行列，错了只是停在那里，断电即恢复） |
| 重打包固件 + 开机脚本 | 中低 | 用 §13.5 的 `x1ii_fwtool.py` 往 `/etc/init.d/rcS` 追加一段"等 `/tmp/mmc_add` 出现后执行卡上脚本"，走官方 TF 卡升级刷入。依赖未经真机验证的重打包器；失败时可用官方固件重刷（X-Boot 的 Recovery 独立于 rootfs），但比第一种多一层风险 |
| USB 串口（ttyGS0） | 无 | §14.1 |
| 蓝牙 | 无 | §14.1；BlueZ 4.x 老版本的内存破坏类漏洞不在本报告范围 |
| 应用内 `x1.fw` 升级（`command_execute=`） | 无 | `CheckUpdate` 零引用（§13.3） |
| SQLite 注入（文件名进 SQL） | 理论可行 | `ATTACH DATABASE` 可在 rootfs 上落文件，但内容是 SQLite 页格式，要再拼成可执行脚本远比 §14.2 麻烦，未深入 |

## 15. JZ4760B / X-Boot 公开资料汇总（网络检索，2026-12-22）

所有下载物放在 `doc-tools/`（源码仓库）与 `work/web/ingenic/`（文档、工具包），均经 `127.0.0.1:7890` 代理获取；镜像站需强制 TLS 1.2 并多次重试（`tools/step72_dirlist.py`、`step73_fetch.py`）。

### 15.1 拿到了什么

| 资料 | 位置 | 要点 |
|---|---|---|
| **JZ4760B 数据手册**（Ingenic，2013-09） | `work/web/ingenic/soc/JZ4760B_DS.PDF`（+ 修订记录） | §1.2.8 Bootrom = 8 KB；**§3.5.3 BOOT**：`BOOT_SEL[2:0]` 决定启动源，NAND/SD/SPI 启动失败回落 USB-12MHz boot，USB 10 s 连不上主机则重来，重复 >10 次进休眠；复位后 PWRON 输出 1；封装 BGA345；电压 3.3/1.8/1.2 V |
| **JZ4760B 板级设计指南 V1.2** | `work/web/ingenic/lepus_hw/JZ4760B_BOARD_DESIGN_GUIDE_V1.2_EN.PDF` | 启动配置表（与数据手册表 3-22 一致）：`111`=NAND@CS1、`100`=SD 卡 MSC0、`101`=SPI(SPIO/CE0)、`011`=NOR@CS4、`110`=USB OTG device EXCLK=12 MHz、`000`=USB EXCLK=13 MHz、`001`=USB 26 MHz、`010`=USB 19.2 MHz；NAND 8/16 位接法；DDR2 接法；USB/OTG；**JTAG 7×2 排针**；RTC：PWRON=N6、**WKUP_N/PA30=P2**、PPRST_N=P1 |
| **LEPUS 参考板原理图** V1.3/V1.3.2/HW V1.4（中英文）/LCD | 同目录 | Ingenic 代号 Lepus = JZ4760B 参考设计（本机内核字符串 "JZ4760B Lepus board setup" 即此） |
| **Ingenic 官方 Linux 2.6.31.3 内核**（与本机内核版本完全一致） | `doc-tools/jz47xx-linux-2.6.31.3/`（稀疏克隆：`arch/mips` + `include`） | `arch/mips/jz4760b/board-lepus.c`、`platform.c`、`prom.c`；`arch/mips/include/asm/mach-jz4760b/` 下 **全套寄存器头文件**（cpm/gpio/ddrc/nemc/bch/emc/msc/otg/rtc/sadc/otp/i2c/uart/lcdc/tcu/intc…），可当寄存器手册用；`memsize` 来自引导程序传入的环境变量（缺省 64 MB）；参考板 `BOOT_SEL0-2 = GPD17-19`，`GPIO_POWER_ON = GPA30` |
| **X-BOOT-WARRIOR**（Ingenic 官方 X-Boot 源码，GitHub `IngenicSemiconductor/X-BOOT-WARRIOR`） | `doc-tools/x-boot-warrior/` | **FiiO X-Boot 的源头**，见 15.2 |
| **xburst-tools**（xbboot / usbboot / jzboot） | `doc-tools/xburst-tools/` | BootROM USB boot 主机工具：`usbboot` 支持 `boot/load/nread/nreadraw/nreadoob/nerase/nmark`；BootROM USB **VID 0x601A、PID 0x4760** |
| **retrofw/uboot**（JZ4760B LEPUS 的 U-Boot 1.1.x + nand_spl） | `doc-tools/retrofw-uboot/` | RetroFW 掌机用，含 JZ4760B DDR 初始化与 NAND SPL，可作 SPL 参考（未深入） |
| **USBBurnTool V1.3.2/1.4.0/1.4.2 + 用户手册** | `work/web/ingenic/usbburn/` | Ingenic 产线烧录器；手册 V1.2 明确“暂时支持 4780/4770/**4760B**”，**Debug 界面可读取/擦除 NAND 指定范围**（图 3.2）；但镜像上的三个版本包只带 4775/4780 的 `fw_*.bin`/`usb_boot.bin`，没有 4760B 的 |
| Rockbox wiki IngenicJz4760B | `https://www.rockbox.org/wiki/IngenicJz4760B`（已读，未存盘） | CP0 寄存器实测、BootROM 逆向笔记（D-cache 当 RAM 映射 0x8000000-0x80003FFF、USB boot 时不要先发 VR_SET_DATA_LEN 等）；Rockbox 主线 **没有 FiiO X1/X1II 目标**（JZ4760B 只有 iBasso DX50/DX90、ErosQ，均为 Android 机） |

### 15.2 启动链（资料与本机证据对齐）

```
BootROM (8 KB, 芯片内)
  └ 读 NAND 第 0 页的 IPL/SPL(≤8 KB) 到片内 cache 执行        ← 主题工具里的 ipl-MCP_ATO_MST9D16D32FMH-540ES.bin (7,760 B)
      ├ 初始化 DDR（X1 用带 DQS "mask delay" 训练的 DDR2 初始化）、PLL、BCH NAND
      └ nand_load(): 从 NAND 块 2(0x40000) 起，跳过坏块，加载 X-Boot 镜像到 0x80600000   ← 主题工具里的 spl.bin (760,016 B)
          └ X-Boot boot_main()（源码 boot/third/third.c）
              ├ 读按键：fastboot/recovery 键 → RECOVERY 或 FASTBOOT_RECOVERY（等 USB，5 s 无主机则 Recovery）
              ├ Recovery 签名：CPM_CPSPR 低 16 位 == 0x4359 ("RECY") → RECOVERY
              ├ bootloader_message（MISC 分区，"boot-recovery"/"update-radio"/"update-xboot"）
              └ 低电量/充电 logo、休眠 → nand_boot(NORMAL/RECOVERY)
```

- X-Boot 镜像格式：`mkxbootimg --image --runaddress --name --type`，文件魔数 **`X-BOOT!!`**，多镜像用 `--addto` 追加（logo、usb/recovery logo、second/third 阶段）。拿到 X1II 的 `mtd0.img` 后可直接在 0x40000 附近找这个魔数。
- FiiO 在这套代码上做的改动（已在 X1 一代 SPL 中反编译证实）：自定义开机按键逻辑（PA30=WKUP_N/PE10 为唤醒键，PE11 为 Recovery 键，替代 `__recovery_keys_pressed()`）、`sys.bin`/`factory.x1` 用素数表 XOR 混淆、自家 IHFS 容器 + CRC16 的 `update_firmware()`、**USB FastBoot 代码存在但未接线**（`charge_logo_display` 亦零引用）。
- X-Boot 源码里的 `boot/usb/` 是标准 Android fastboot 服务端（`getvar/erase/flash/flash:raw/reboot`，**没有读分区命令**），README 写明“按住 SW4 开机进 fastboot、SW5 进 recovery”——若 X1II 的新版 X-Boot 保留了它，也只对救砖有用，对读取无用。
- 应用侧再次核实：`TFupdate_firware()`（菜单“固件升级”）只是显示 243（“确定升级固件？”）并处理音量/底座/耳机/TF 状态按键的循环，不调用 `CheckUpdate`、不写 `CPM_CPSPR`、不重启——**菜单项不能触发 X-Boot Recovery**，唯一入口是官方说明的开机按键。

### 15.3 BootROM 级 USB boot 对 X1II 的可行性

- 进入条件（数据手册 + 设计指南 + USBBurnTool 手册）：`BOOT_SEL[2:0]` 为 USB 码（参考板用 GPD17-19 的电阻决定，开发板上的 SW7 键复位时拉住某个 BOOT_SEL 即可进 USB boot，手册 3.1 节）；或 NAND 启动失败时的自动回落。
- X1II 是 NAND 启动的产品，正常状态下 BOOT_SEL 应固定为 111。**它是否有任何一个按键连着 BOOT_SEL 引脚，没有资料能证明**；可做的无风险实验：USB 接电脑，按住某个键（电源/快捷键）同时捅 reset 孔，看设备管理器是否出现 VID 0x601A 的设备。
- 即使进了 USB boot，还需要三样东西：JZ4760B 的 stage1（DDR 参数：类型/位宽/BANK/行/列 + 时序）和 `usb_boot.bin`（镜像上 1.3.2–1.4.2 版工具都没有 4760B 的，需从更早的 `usbboot1.4b-tools.zip` 或自行用 `xburst-tools`/X-BOOT-WARRIOR 的 `spl/common/jz4760b_ddr.c` 交叉编译）、以及与 X1II 实际 SDRAM 参数一致的 cfg。参数错的后果只是停在该阶段、断电即恢复，不会写坏东西。
- 结论：在能正常启动的 X1II 上，BootROM USB boot 既不可达也不必要（§14 的 TF 卡方案已能 dump 全部分区）；它的价值在于**变砖后的救砖**，而且前提是先把 stage1/cfg 准备好并验证过。拿到 `mtd0.img` 后可以从 X1II 自己的 IPL 里直接读出 DDR 参数（`spl/common/jz4760b_ddr.c` 的寄存器序列），到时再把这套救砖通道配起来。

### 15.4 其他

- `DevSupport/Linux` 在镜像上只有 Linux-3.0.8（JZ4775/JZ4780），没有 4760B 的；`DevSupport/Tools` 另有 ADB 驱动和 SDBurner（JZ4780），与 X1II 无关。
- `ftp.ingenic.cn` 原站已 502；可用的镜像：`https://ftp.radix-linux.su/3pp/Ingenic/ftp.ingenic.cn/`（需 TLS 1.2）、Rockbox 提到的 `ftp://grids.be/mirror/ftp.ingenic.cn/`（未试）。
- 网络检索来源：[Rockbox IngenicJz4760B](https://www.rockbox.org/wiki/IngenicJz4760B)、[jz47xx/linux-2.6.31.3](https://github.com/jz47xx/linux-2.6.31.3)、[retrofw/uboot](https://github.com/retrofw/uboot)、[IngenicSemiconductor/X-BOOT-WARRIOR](https://github.com/IngenicSemiconductor/X-BOOT-WARRIOR)、[Ingenic FTP 镜像](https://ftp.radix-linux.su/3pp/Ingenic/ftp.ingenic.cn/)、[Rockbox IBassoDXPort](https://www.rockbox.org/wiki/IBassoDXPort)。

---

## 16. 真机实测结果与完整备份脚本（2026-12-22）

用户把 §14.3 的卡插进真机：先 `--info-only`、再默认 dump。设备写回的 `x1ii_dump_info_only/` 与 `x1ii_dump_part/` 证明**注入链路在真机上工作**；但 `dd /dev/mtdblockN` 的产物全部是 0xFF——原因不是注入失败，而是内核的 mtdblock 是 Ingenic FTL 驱动（16.2）。据此重做了**完整归档备份卡**（16.3）。

### 16.1 真机信息（`x1ii_dump_part/run.log` 等）

| 项目 | 真机实测 |
|---|---|
| 注入确认 | `ps` 里出现 `sh -c iconv -f unicodelittle -t utf-8 "/mnt/mmc/a$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh).cue" > /tmp/tmploadcue.txt` 与 `sh x1ii_dump.sh`；`uid=0(root)`，`HOME=/`，`PWD=/mnt/mmc`；结束后 `iconv` 正常报错，UI 恢复 |
| 内核 | `Linux version 2.6.31.3-svn850 (gd@skytc7) (gcc version 4.1.2) #4 PREEMPT Fri May 26 09:16:33 CST 2017` → **运行的是 `fifo_uimageesmt`（svn850），不是主内核 svn888** |
| CPU / 板 | `system type: JZ4760B`、`Ingenic JZRISC V4.15`、BogoMIPS 344.88；`CPU clock: 432MHz, System clock: 144MHz, Peripheral clock: 72MHz, Memory clock: 72MHz`；`JZ4760B Lepus board setup`；`Jz47XX Floating coprocessor work on 32*32bit mode` |
| 内存 | cmdline `mem=64M`；dmesg `Memory: 59444k/65536k available`；IPU 保留 `0x2100000`/`0x3e00000` 各 1 MB |
| NAND | `JZ NAND init`、`DMA mode, using DMA buffer in upper layer.`、`dev_id:0x0000c8a1 ext_id:0x7f401580`、`NAND device: Manufacturer ID: 0xc8, Chip ID: 0xc8a1 (ESMT ESMT_FM16AD1G12A) planenum:1`、`Scanning device for bad blocks` |
| cmdline | `mem=64M console=ttyS1,57600n8 ip=off rootfstype=yaffs2 root=/dev/mtdblock3 ro` |
| 挂载 | `/dev/root / yaffs2 rw`（内核：`Mounted root (yaffs2 filesystem) readonly on device 31:3`，之后 rcS remount rw）；`/dev/mtdblock5 /mnt/mtdblock7 yaffs2 rw`；tmpfs：`/dev` `/var` `/tmp` `/etc`；`/dev/mmcblk0p1 /mnt/mmc vfat rw,relatime,fmask=0022,dmask=0022,codepage=cp437,iocharset=utf8,shortname=mixed,errors=remount-ro` |
| TF 卡 | `mmc0: new high speed SDHC card at address aaaa`、`mmcblk0: mmc0:aaaa ACLCD 29.7 GiB` |
| 外设 | `axp173_probe`、`musb_hdrc ... Peripheral mode`、`g_file_storage gadget`、`input: gpio-keys as input0`、`corona-keys as input1`、`msp430 as input2`、`msp430_probe`/`alpuc_probe` 正常；`msp430_status=3080000b`；`jz4760b-rtc: rtc status reset by power-on` → 时钟被设成 `2010-10-01 12:00:00 UTC`（所以卡上时间戳全是 2010-10-01） |
| 看门狗 | `JzSOC Watchdog Timer: timer margin 60 sec`（只 probe，无进程 open `/dev/jz_wdt` → 计数未启动，见 16.3） |
| 进程 | `init`、`fifo-audio-app`、`-/bin/sh`、`./system-daemon`、`./mplayer -vo NULL ...`、`udevd`、`[mtdblockd]`、`[mmcqd]`、`[file-storage-ga]` 等 |

**真机分区表**（`/proc/mtd` 与 dmesg 一致，擦除块 128 KiB / 2048+64 页）：

| 设备 | 偏移 | 大小 | 块数 | 名称 |
|---|---|---|---|---|
| mtd0 | 0x00000000–0x00200000 | 2 MiB | 16 | NAND BOOT partition |
| mtd1 | 0x00400000–0x00800000 | 4 MiB | 32 | NAND KERNEL partition |
| mtd2 | 0x00800000–0x00c00000 | 4 MiB | 32 | NAND KERNEL BAK partition |
| mtd3 | 0x00c00000–0x06600000 | 90 MiB | 720 | NAND ROOTFS partition |
| mtd4 | 0x06600000–0x07800000 | 18 MiB | 144 | NAND ROOTFS BACK partition |
| mtd5 | 0x07800000–0x08000000 | 8 MiB | 64 | NAND CONF partition |

- 0x00200000–0x00400000（2 MiB，块 16–31）是未分配空洞；内核从 0x400000 起，与 §15.2 的"BootROM 读第 0 页 IPL，SPL 从块 2（0x40000）起加载 X-Boot"相容：**X-Boot 位于 mtd0 内块 2**。
- dmesg 分区行：`0x... : "NAND ... partition" "dma_mode" "jz_mtdblock_valid"`。
- `/sys/class/mtd/mtd*/` 值：size 2097152 / 4194304 / 4194304 / 94371840 / 18874368 / 8388608；erasesize 131072；writesize 2048；oobsize 64；flags 0x400。

### 16.2 为什么 dump 出的 `mtd*.img` 全是 0xFF

`x1ii_dump_part/mtd{0,1,2,4,5}.img` 大小 1,572,864 / 3,670,016 / 2,097,152 / 17,825,792 / 8,388,608 字节，**非 0xFF 字节数均为 0**。原因（`doc-tools/jz47xx-linux-2.6.31.3/drivers/mtd/mtdblock-jz.c`）：

1. 本机 `/dev/mtdblockN` 不是透明 mtdblock，而是 Ingenic 的 **FTL 块设备**（`mtd_blktrans_ops`，进程表里的 `[mtdblockd]`），做虚拟块→物理块映射与磨损均衡。
2. 首次 open 时 `mtdblock_zone_init()` 扫描每块 OOB **偏移 2** 的"假文件系统"签名 `struct mtdblk_fake_fsbuf { block_addr_field1, block_addr_field2, lifetime }`（12 字节），用 `block_addr_field1` 当虚拟块号填 `block_lookup[]`。本机 NAND 实际是 YAFFS2 布局——OOB+2 是 YAFFS2 标签（seq/objId/chunkId/byteCount，§1/§13）——于是 `block_addr_field1` 读到的是 YAFFS 字段的垃圾值，映射表基本无效。
3. 读路径 `do_cached_read()`：`mtdblock_address_translate()` 失败（逻辑块未分配）时直接 `memset(buf, 0xFF, 512)`（mtdblock-jz.c:826–834，注释 "All data returned should be set to 0xFF when accessing this logical block"）→ dd 得到全 0xFF。
4. 长度也短：`mtdblock_add_mtd()` 把块设备大小减去 `jz_badblock_table[dev]` 个"预留坏块"（`reserved_sectors = badblock_table[dev] * erasesize >> 9`）→ dd 只读到 12/16、28/32、16/32、136/144、64/64 块。
5. dmesg 的 `kmalloc 0x20000 bytes for jz_mtdblock3 ... total_phys_block:720 bad_block_num:8 total_virt_block:712`（mtdblock5：64/0/64）里的 `bad_block_num` 来自预留表 `get_jz_badblock_table()`，不是 NAND 实扫坏块数。

**正确读法**：字符设备 `/dev/mtdN`（mtdchar，c 90:0..10）。内核 `drivers/mtd/mtdchar.c` 提供 `read()`（`mtd_read`，ECC 纠错后数据）、`MEMREADOOB`（→ `mtd_do_readoob` → `MTD_OOB_PLACE` → `nand_do_read_oob` → `chip->ecc.read_oob = nand_read_oob_hwecc_bch`，返回每页 64 字节原始 OOB）、`MEMGETINFO`/`MEMGETOOBSEL`/`MEMGETBADBLOCK`/`ECCGETSTATS`/`MTDFILEMODE`。JZ NAND 驱动的 `nand_read_page_hwecc_bch`/`read_oob` 即使 ECC 不可纠也返回 0（只累加 `ecc_stats.failed`），单页出错不会中断整片 dump；错误通过 `ECCGETSTATS` 前后差值显现。

注意：`/dev/mtdblock5` 能正常挂 YAFFS2（`/mnt/mtdblock7`）并不代表 `dd /dev/mtdblock5` 能读原片——yaffs2 走自己的 mtd 访问路径。

### 16.3 完整备份卡：`tools/x1ii_trojan_card.py make <卡> --backup`

**生成命令**：

```
py -3 -I tools/x1ii_trojan_card.py make <卡根目录> --backup [--tools-dir DIR]
```

```
<卡>/
├─ a$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh).cue / .flac    触发对（同 §14.3，不变）
├─ x1ii_dump.sh                    完整备份脚本（ASCII + LF；相对卡根目录，绝对路径 /mnt/mmc 由 pwd 得出）
└─ x1ii_tools/                     nanddump nandwrite mtd_debug flash_erase flash_eraseall flash_info flash_lock flash_unlock
```

- 工具来自 `work/web/ingenic/debian_mtd/x2008/x/usr/sbin/`（Debian mipsel `mtd-utils 20080508`）：`nanddump`/`nandwrite` 的 NEEDED 仅 `libc.so.6`（GLIBC_2.0/2.2）、`PT_INTERP /lib/ld.so.1`、`e_flags 0x1007`，与设备上的 busybox/fifo-audio-app 完全一致（设备 `libc-2.6.1.so`/`ld-2.6.1.so`）。卡是 vfat `fmask=0022` → 文件 0755 可执行；脚本另有 `/lib/ld.so.1 ./x1ii_tools/nanddump` 回退。
- `nanddump`（源码 `nanddump.c` 与内核核对）：`MEMGETINFO` 校验 writesize 2048/oobsize 64；默认（无 `-n`）读 ECC 纠错后的数据并用 `ECCGETSTATS` 打印 `ECC failed/corrected` 与逐页 `ECC: N uncorrectable bitflip(s) at offset ...`；`MEMREADOOB` 取 OOB；每页输出 **2048 数据 + 64 OOB = 2112 字节**。每块开始 `MEMGETBADBLOCK`：默认（无 `-b`）坏块不读、数据+OOB 写 0xFF（保持物理偏移）；`-b` 跳过坏块（得"逻辑流"）。

**脚本在设备上的流程**（全部写入 `<卡>/x1ii_backup/`；`exec > backup.log 2>&1`，逐步记录 exit/size）：

| 步骤 | 内容 |
|---|---|
| 0 | 系统快照：`proc_{mtd,cmdline,version,cpuinfo,meminfo,partitions,devices,filesystems,interrupts,mounts,iomem,ioports,kallsyms,yaffs}.txt`、`dmesg_before.txt`、`ps.txt`、`env.txt`、`dev.txt`、`sys_class_mtd.txt`、`sys_class_mtd_values.txt`、`root_listing.txt`、`pv_project_listing.txt`、`conf_listing.txt` |
| 1 | nanddump 冒烟：`nanddump -f _nd_test.bin -l 4096 /dev/mtd0` 须得 **4224** 字节（2 页×2112）；失败/缺失则置 `ND_OK=0`，自动退化为只做 dd（无 OOB），并在日志写明 |
| 2 | mtd0..5：`nanddump -f mtdN.full.oob.img /dev/mtdN`（数据+OOB 物理布局，坏块=全 FF）；mtd3/mtd5 另做 `nanddump -b -f mtdN.logical.oob.img`（去坏块，YAFFS2 线性视图）；每分区再做 `dd if=/dev/mtdN of=mtdN.data.img bs=2048 conv=noerror,sync`（纯数据，含坏块页；与 full.oob 互校/回退） |
| 3 | 文件级：`rootfs.tar`（`/` 除 `mnt proc sys dev tmp var`；含 `.ash_history`、`.mplayer`、`csrinit.psr`、`lost+found`、`system`、`usr` 等）；`conf.tar`（`/mnt/mtdblock7` 整树）；`etc_live.tar`（tmpfs 的 `/etc`）；`tmp.tar` |
| 4 | 扁平拷贝：`Config.ini sncode.ini blemac.ini blueconfig.ini playlast`（/mnt/mtdblock7）、`mcusoft.txt mcuother.txt`（/usr/pv-project） |
| 5 | `dmesg_after.txt`、`files.txt`、`md5sum.txt`（全部 `.img/.tar/.txt/.log`，排除在写的 `backup.log` 与 md5sum 自身）、2×`sync`、最后写 `DONE`（含 `ls -la`）；再触发因 `DONE` 存在直接退出 |

> **真机结果（§16.5）**：`--backup` 卡在真机上跑完（~7 分钟），但 nanddump 冒烟测试因 **MTD ABI 不匹配**（Ingenic 内核 `struct mtd_info_user` 40 字节 / `MEMGETINFO` 0x40284d01，Debian 二进制 32 字节 / 0x40204d01 → ENOTTY）失败，脚本自动回退为只做 dd：`mtdN.full.oob.img`/`logical` **未产生**，只有 `mtdN.data.img` + 文件级 tar。OOB 由 §16.6 的 `oobread` + `--oob` 卡补采。

**容量/用时**：`full.oob.img` 合计 136,249,344 字节（mtd0 2,162,688；mtd1/2 各 4,325,376；mtd3 97,320,960；mtd4 19,464,192；mtd5 8,650,752）；`data.img` 合计 132,120,576；logical（mtd3 712 好块×135,168 = 96,239,616；mtd5 8,650,752）；`rootfs.tar` 约 82 MB；**总计约 460 MB**。真机实测（§16.5）：字符设备 `/dev/mtdN` 的 dd 读速约 **0.6 MB/s**（mtd3 90 MiB 用了 151 s），整个 `--backup` 卡 12:00:16 → 12:07:10，**约 7 分钟** UI 定格（app 阻塞在 `system_d()`）→ **不要断电/拔卡**；若 >15 分钟仍无 `DONE` 再长按电源关机重来（无 `DONE` 时重跑会覆盖；有 `DONE` 需先删 `x1ii_backup/`）。若 nanddump 可用（非本机 ABI），全片约 4–6 分钟。
**长时间阻塞安全**：`drivers/watchdog/jz_wdt.c` 仅 `open("/dev/jz_wdt")` 才启动计数；真机 `ps` 与所有脚本都没打开它（dmesg 只说明 probe 过）→ 硬件看门狗未运行。

**PC 端校验**：`py -3 -I tools/x1ii_backup_verify.py <卡>/x1ii_backup` —— 校验 `md5sum.txt`；按 `sys_class_mtd_values.txt` 核对 `full.oob`（=页数×2112）、`data`（=分区大小）、`logical`（须为 `erasesize/writesize×2112` 整数倍，打印好块数与首页 OOB 十六进制）；统计各分区全 0xFF 块；在 mtd0 中找 `X-BOOT!!`（报页号/偏移，预期页 128 附近/0x40000）；检查 mtd1/mtd2 首 4 字节是否 uImage 魔数 `27 05 19 56`。

**本地仿真**：`bash tools/step75_backup_localtest.sh` 在 `work/backup_sim/` 造假根（6 个假 `mtdN`、假 `/proc`/`/sys/class/mtd`/`/mnt/mtdblock7`/`/usr/pv-project`/`/etc`/`/tmp`、按 2048+64 输出的假 `nanddump`，mtd3 第 2–3 页当坏块、假 `dmesg`），把脚本内绝对路径改写到假根后跑完：断言 smoke 4224、各 full/logical/data 尺寸、坏块页全 FF、`-b` 跳过、4 个 tar 的包含/排除、扁平拷贝、`md5sum -c` 全过、`DONE` 幂等、去掉 nanddump 后只剩 dd 的回退，以及 `x1ii_backup_verify.py` 的结论（识别 mtd3 坏块 1 个）——**全部通过**。新脚本已在真机上做过 `sh -n` 级的逻辑仿真但**新备份卡尚未真机运行**（下一步）。

### 16.4 拿到完整 dump 后要做的分析

1. **mtd0**：在 `mtd0.full.oob.img` 中找 `X-BOOT!!` → 抽 X-Boot 镜像（`step67_mips_elf.py` 包成 MIPS ELF 给 IDA）→ 读 X1II 版 `update_firmware()`/Recovery 逻辑；页 0 的 IPL 与主题工具里的 `ipl-*.bin`/`spl.bin` 对照。
2. **mtd1/mtd2**：确认两分区各是哪版内核（本机运行 svn850）、uImage 头字段，与 `work/kernels/` 对照。
3. **mtd3**：`mtd3.logical.oob.img` 即 YAFFS2 线性 chunk 流（结构同 `fifo_rootfs.yaffs2`），可用 `x1ii_fwtool.py` 的 YAFFS2 扫描代码解析，与固件包 rootfs 对比差异（`.alreadymcu`、`Config.ini`、数据库等）。
4. **mtd4**：判断是 YAFFS2 还是 uImage（ROOTFS BACK 的用途）。
5. **mtd5**：CONF 整树已在 `x1ii_dump_part/mtd5_conf_files.tgz` 有一份；`full.oob` 给出含 OOB 的物理镜像（坏块/ECC 证据）。

### 16.5 第二次真机结果（`x1ii_dump_backup/`）：MTD ABI 不匹配、data.img 内容与回写评估

用户用 `--backup` 卡真机实测：`x1ii_dump_backup/x1ii_backup/` 里有 `backup.log`（12:00:16 → 12:07:10，约 7 分钟，UI 定格但设备正常）、`mtd0..5.data.img`（2,097,152 / 4,194,304 / 4,194,304 / 94,371,840 / 18,874,368 / 8,388,608 字节）、`rootfs.tar`（83,978,752 B）、`conf.tar`（322,560 B）、`etc_live.tar`（56,832 B）、`tmp.tar`（60,928 B）、散文件、系统快照、`md5sum.txt`（39 项全过）——**但没有 `mtdN.full.oob.img` / `logical.oob.img`**。`backup.log`：

```
x1ii_dump.sh: line 67: can't open /mnt/mmc/x1ii_backup/_nd_test.bin: no such file
smoke test: exit=1 size= (expect 4224)
MEMGETINFO: Inappropriate ioctl for device
```

**原因：Ingenic 内核改了 MTD 用户态 ABI，Debian mipsel mtd-utils（标准头编译）第一步就死在 `MEMGETINFO`：**

| 项 | 本机内核（`include/mtd/mtd-abi.h` + `vmlinux_svn850.elf` `mtd_ioctl` 反汇编核实） | Debian mtd-utils 20080508（主线标准） |
|---|---|---|
| `struct mtd_info_user` | `{u8 type; u32 flags; u64 size; u32 erasesize; u32 writesize; u32 oobsize; u32 ecctype; u32 eccsize;}` = **40 字节**（`size` 改 u64） | u32 size 旧布局 = **32 字节** |
| `MEMGETINFO` | `_IOR('M',1,40)` = **0x40284d01**（vmlinux: `lui $v0,0x4028` … `ori $v0,$v0,0x4d01`） | `_IOR('M',1,32)` = **0x40204d01**（nanddump 0x400e70: `lui $a1,0x4020; ori $a1,$a1,0x4d01`）→ 内核 switch 无此项 → `-ENOTTY` |
| `struct erase_info_user` | `{u64 start; u64 length;}` = **16 字节** | 8 字节 |
| `MEMERASE` | `_IOW('M',2,16)` = **0x80104d02** | `_IOW('M',2,8)` = 0x80084d02 |
| `MEMREADOOB` | 0xc00c4d04（`mtd_oob_buf` 12 字节；与主线相同） | 同 0xc00c4d04 |
| `MEMGETBADBLOCK` | 0x80084d0b（u64 偏移；与主线相同） | 同 0x80084d0b |

nanddump 在第 190 行 `MEMGETINFO` 立即 `exit(1)`，所以 `full.oob.img`/`logical.oob.img` 一个都没产生；`--backup` 脚本按设计置 `ND_OK=0` 只跑 `dd` 与 tar/md5。同理 Debian 的 `nandwrite`/`flash_erase`/`flash_eraseall`/`mtd_debug` **也都在开头调 `MEMGETINFO`（或 MEMERASE 结构不符），在本机不可用**。

**`mtdN.data.img` 内容抽查**（每页 2048 字节数据区，物理页顺序，**无 OOB**；dd 读速 ~0.6 MB/s）：

| 分区 | 判断 | 证据 |
|---|---|---|
| mtd0 | 启动区：块 0 前 0xA0 字节 `55…55 aa…aa` 填充 + MIPS 代码（`3c08b000`…），之后像混淆数据；块 2–4 是 X-Boot 代码（字符串 `BOOTP broadcast %d\n`、`Linux\0VxWorks\0QNX\0U-Boot` 等）；**全片无明文 `X-BOOT!!`**（X1II 的 X-Boot 可能去头/混淆，待分析） | 块 0/2/3/4 非 FF，块 1、5–15 全 FF |
| mtd1 | **uImage**，name `Linux-2.6.31.3-svn850`，size 0x21a64b，load 0x80010000，ep 0x80015a20，kernel，gzip（0x40 起）→ 当前运行内核 | uImage 头 |
| mtd2 | **uImage**，name `Linux-2.6.31.3-svn503`，size 0x1d667c → KERNEL BAK 是更老的 svn503 | uImage 头 |
| mtd3 | YAFFS2 数据面：页 0 起 `03 00 00 00 01 00 00 00 ff ff 00 00 …`（根目录对象头 type=3/parent=1）；含 `fifo-audio-app`（偏移 44,816,394）、`Config.ini` 等 | 结构/字符串 |
| mtd4 | YAFFS2 数据面（ROOTFS BACK）：页 0 同 `03 00 00 00 01…`（type=3/parent=1）；含 `fifo-audio-app`（偏移 802,826）；块 103–143 全 FF | 结构/字符串 |
| mtd5 | YAFFS2 数据面（CONF）：页 0 是 `playlast` 数据页（`1320:2:61669382:4:262149:0…m4a`，正常 GC/复用所致）；含 `Config.ini`(6154)、`database.db`(131082)、`blueconfig.ini`、`M3U8DIR`、`sncode.ini`、`blemac.ini`；21 块全 FF | 字符串 |

**这些备份能不能 dd 回写？**

- **不能拿现在的 `mtdN.data.img` 直接 `dd` 写回 `/dev/mtdN`（更不能用 `/dev/mtdblockN`）恢复系统**：
  1. **mtd3/mtd4/mtd5 是 YAFFS2**：每 chunk 属于哪个对象/chunk 号/序列号全在每页 **64 字节 OOB** 里（§1/§13）。`dd` 只读写了 2048 字节数据区，**OOB 标签没备份**；写回后 OOB 为空 → YAFFS2 识别不到 chunk，分区等于空/挂载失败。这三个分区现在能靠的是文件级 `rootfs.tar`、`conf.tar`。
  2. `/dev/mtdblockN` 是 Ingenic FTL（§16.2），读是 0xFF，写也不是 raw 写。
  3. NAND 写前必须擦除（`MEMERASE`），`dd` 不擦除（对已编程页直接写会失败/写坏）；每个分区都有全 FF 块（含坏块），裸 dd 无坏块跳过；Debian 的 `flash_erase`/`nandwrite` 又因上表 ABI 用不了。
  4. **mtd0/mtd1/mtd2 是线性内容、不依赖 YAFFS2 标签**（SPL/X-Boot、uImage 内核），数据面可用于回写——但仍需"擦除 + 跳坏块 + Ingenic 结构的 `MEMERASE`/写页"，现有工具做不到；`mtd0` 尤其危险，不要碰。
- **当前可用的恢复路子**：设备能进系统/能触发注入时，用 `conf.tar` 恢复 `/mnt/mtdblock7`（或散文件 Config.ini、database.db、sncode.ini、blemac.ini、blueconfig.ini、playlast、M3U8DIR/1 等），用 `rootfs.tar` 解包覆盖 `/`（设备 busybox tar，注意保留权限/链接；`/etc` 为 tmpfs，重启由 rcS 重建）；变砖则走官方 `X1II.fw` 的 X-Boot Recovery 重刷（按键流程未真机验证）后再恢复文件级数据。
- **要具备"原样整片回写"能力必须先补 OOB** → 见 §16.6。

### 16.6 自制 `oobread`（静态 MIPS32，直连内核真实 ioctl ABI）与 `--oob` 卡

`tools/step76_build_oobread.py` 用 keystone 汇编 + 手写 ELF 头生成 `work/mips_tools/oobread`（780 字节静态 ELF，`EM_MIPS` ET_EXEC，`e_flags 0x1007`，`PT_LOAD` 基址 0x400000，无 libc/无解释器；只走 o32 原始 syscall：open 4005 / read 4003 / write 4004 / close 4006 / ioctl 4054 / exit 4001）：

- `MEMGETINFO 0x40284d01`（40 字节 Ingenic 结构：size@8 u64、erasesize@16、writesize@20、oobsize@24）；
- 每块开头 `MEMGETBADBLOCK 0x80084d0b`（u64 偏移）：坏块 → 整块每页写 64×0xFF 并把偏移 u64 LE 追加到 `mtdN.badblocks.bin`；
- 每页 `MEMREADOOB 0xc00c4d04`（`mtd_oob_buf {u32 start; u32 length; ptr}`）：取 64 字节原始 OOB 写出（**只采 OOB，不再读数据**，与已有 `data.img` 互配）。

用法：`oobread <mtdchar dev> <oob_out> <badblock_list_out>`；返回码 0/1/2。验证：`tools/step77_emu_oobread.py`（自带 MIPS32 子集解释器 + 假 MTD：3 块、第 1 块坏、MEMREADOOB 写入可识别 pattern）——正常、无坏块、MEMGETINFO 失败、argc 错四条路径全过（坏块页全 FF、badlist=0x20000、readoob 调用 128 次、坏块页未读）。

**卡片**：`py -3 -I tools/x1ii_trojan_card.py make <卡根目录> --oob [--oob-bin F]` → 触发对不变；`x1ii_dump.sh` = OOB 脚本；`x1ii_tools/oobread` 拷入。设备上（同卡同 `x1ii_backup/`）写 `x1ii_backup/oob/`：

| 产出 | 大小 |
|---|---|
| `mtd0.oob.img` | 1024 页×64 = 65,536 |
| `mtd1.oob.img` / `mtd2.oob.img` | 2048×64 = 131,072 各 |
| `mtd3.oob.img` | 46,080×64 = 2,949,120 |
| `mtd4.oob.img` | 9,216×64 = 589,824 |
| `mtd5.oob.img` | 4,096×64 = 262,144 |
| 合计 | 64,512 页 ×64 = **4,128,768 B（~3.9 MiB）** |
| `mtdN.badblocks.bin` | u64 LE 坏块偏移表（可能为 0 字节） |

另写 `oob.log`（每分区 `expected = size/2048*64` 与 `got`）、`files.txt`、`md5sum.txt`、`dmesg_after.txt`、`DONE`。预计 3–4 分钟。

**PC 合回**：`py -3 -I tools/x1ii_oob_merge.py <x1ii_backup 目录>`：校验 `oob.img == pages*64`、`badblocks.bin` 8 字节对齐/偏移按 erasesize 对齐且在范围内/对应 OOB 全 FF，再按 nanddump 布局交错写出 `mtdN.full.oob.img`（2048 数据 + 64 OOB = 2112 B/页；合计 136,249,344 B），打印每分区 md5 与坏块。之后 `x1ii_backup_verify.py` 可按 §16.3 复查（尺寸、X-BOOT!!/uImage、全 FF 块）。

**本地验证**：`bash tools/step78_oob_localtest.sh`（`--oob` 卡生成 → 假根/假 oobread → 跑 OOB 脚本 → `oob_merge` 合并 → `x1ii_backup_verify` 校验）与 `bash tools/step75_backup_localtest.sh` 全部通过。**`--oob` 卡尚未真机运行**——下一步执行后，才算拿到带 OOB 的完整原始归档；届时若要真做 raw 恢复，还需一个按 Ingenic ABI 调 `MEMERASE` + 写页/写 OOB 的对应恢复工具（尚未编写）。

### 16.7 一键全备份 `--full`（合并只在 PC 上做）

`py -3 -I tools/x1ii_trojan_card.py make <卡根> --full`：一次触发跑完全部采集，写入新目录 `x1ii_full/`（与旧 `x1ii_backup/` 的 DONE 不冲突）：

| 步骤 | 内容 |
|---|---|
| 0 | 系统快照（同 §16.3 的 `--backup`：/proc 系列、dmesg、ps、env、sysfs mtd 值、目录列表） |
| 1 | 每个 mtd0..5：`dd if=/dev/mtdN bs=2048 conv=noerror,sync` → `mtdN.data.img`；随后 `x1ii_tools/oobread /dev/mtdN oob/mtdN.oob.img oob/mtdN.badblocks.bin`（每页 1 次 `MEMREADOOB`，坏块整块写 0xFF OOB 并记偏移）；`backup.log` 记录 `expected=pages*64 got=` |
| 2 | `rootfs.tar`、`conf.tar`、`etc_live.tar`、`tmp.tar` |
| 3 | 散文件 Config.ini/sncode.ini/blemac.ini/blueconfig.ini/playlast/mcusoft.txt/mcuother.txt |
| 4 | `files.txt`、`md5sum.txt`（根目录 + `oob/md5sum.txt`）、`sync`、`DONE`（存在则再次触发直接退出） |

- **设备上不做合并**：`mtdN.full.oob.img` 不在设备上生成——设备只写 `mtdN.data.img`（2048 B/页）和 `oob/mtdN.oob.img`（64 B/页）两个独立文件，没有大内存分配、没有计算密集操作；`oobread` 是 780 B 静态 ELF（栈 256 B，每页一次 ioctl，内核 kmalloc 64 B 后释放）。回到 PC 后 `py -3 -I tools/x1ii_oob_merge.py <x1ii_full>` 流式交错合并出 `mtdN.full.oob.img`（PC 上数秒），再 `x1ii_backup_verify.py` 校验。
- **时间/负载**：瓶颈是 `/dev/mtdN` NAND 读速 ~0.6 MB/s（§16.5 真机实测）与卡写入：data 132 MB + OOB 64,512 页（4.1 MB）+ tar 84 MB + md5，预计 **10–12 分钟** UI 定格；之前 `--backup` 真机 7 分钟（~216 MB 写入、同款 dd+tar+md5）已跑通，故设备性能没有问题；看门狗未启动。嫌单次太久可用两步模式（`--backup` 7 min + `--oob` 3–4 min，总时长相当），或后续加分段续跑。
- **本地验证**：`bash tools/step79_full_localtest.sh` —— 假根（假 `/dev/mtdN`、假 oobread 含 mtd3 坏块）→ 跑 `--full` 脚本 → 断言 data/oob 尺寸、badblocks、4 个 tar 内容、md5sum -c（根与 oob）、DONE 幂等 → `x1ii_oob_merge.py` 合并尺寸/坏块行 → `x1ii_backup_verify.py` 通过。**全过**；真机尚未跑 `--full`（等同把已真机验证的 `--backup` 与已验证的 `--oob` 合成一次脚本）。

> **真机教训（2026-12-22 晚，`x1ii_full/` 首次真机 --full）**：`--full` 的 dd/tar/md5 全部成功（7 分钟，`x1ii_full/` 数据完整），但每分区 `oob exit=1`、`oob/mtdN.oob.img` 未生成，导致 `x1ii_oob_merge.py` 全部 skip。原因：`oobread` 创建输出文件时用了 **x86 的 open flag** `O_WRONLY|O_CREAT|O_TRUNC=0x241`（`O_CREAT=0x40`），而 **MIPS Linux 的 `O_CREAT=0x100`、`O_TRUNC=0x200`，正确值是 `0x301`**（`arch/mips/include/asm/fcntl.h`；内核 `sys_creat` 也是 `addiu $a1,$zero,0x301`）。缺 `O_CREAT` 对不存在的文件 → `ENOENT` → `open` 失败 → `oobread` 走 `fail1` 退出 1；`backup.log` 里报 `can't open /mnt/mmc/x1ii_full/oob/mtd0.oob.img: no such file`（busybox ash 把行号报成外层 `for` 的 `done` 行 71）。修复：`step76_build_oobread.py` 两处 `li $a1, 0x301`，重编 `work/mips_tools/oobread`（780 B）；`step77_emu_oobread.py` 的 open 仿真加了 flag 检查（无 `O_CREAT` 视为 ENOENT，再犯会被仿真拦下）。另外 `--oob` 脚本改为自动选择输出目录：卡上有 `x1ii_full/mtd0.data.img` → 写 `x1ii_full/oob/`，否则写 `x1ii_backup/oob/`（step78 增加该场景断言，全部仿真通过）。**对已有 `x1ii_full/`（仅缺 OOB）的卡：用修好的 `--oob` 卡再跑一次（~3–4 分钟）→ 把 `x1ii_full/oob/` 拷回 PC → `python tools/x1ii_oob_merge.py x1ii_full` 即补齐 `mtdN.full.oob.img`。**

### 16.8 工具包（`dist/X1II_backup_toolpack_<date>.zip`）

`py -3 -I tools/step80_make_toolpack.py` 生成 `dist/X1II_backup_toolpack_20261222.zip`（~121 KB；同时保留解压目录 `dist/X1II_backup_toolpack/`）：含 `tools/{x1ii_trojan_card.py, x1ii_oob_merge.py, x1ii_backup_verify.py, step76_build_oobread.py, step77_emu_oobread.py, step75/78/79_localtest.sh}`、`work/mips_tools/oobread`（780 B 静态 ELF）、`work/web/ingenic/debian_mtd/x2008/x/usr/sbin/` 的 8 个 mtd-utils、`REPORT.md` 与中文 `README.txt`（一页操作说明：`make <卡根> --full` → 插卡触发 → 拷回 `x1ii_full/` → `x1ii_oob_merge.py` → `x1ii_backup_verify.py`；以及分步模式与注意项）。在 `work/pack_test/` 解压验证过：包内目录直接 `make <卡> --full` 成功、`step79_full_localtest.sh` 全过（仅需 Python 3 标准库，无需 pip）。

### 16.9 真机完整归档验收（`x1ii_full/`，2026-12-22 晚）

用户用修好的卡重跑了一次 `--full`（`backup.log`：12:01:18 → 12:08:35，约 7 分钟；6 个分区 `dd exit=0` + `oob exit=0`，`expected=pages*64 got=` 全对，`badlist_bytes=0`；`md5sum entries: 40 (oob: 12)`），在 PC 上 `x1ii_oob_merge.py x1ii_full` 生成 6 个 `mtdN.full.oob.img`。完整校验结果：

| 检查项 | 结果 |
|---|---|
| 根 `md5sum.txt`（40 项：data.img×6、4 tar、配置/快照） | `md5sum -c` 40/40 OK |
| `oob/md5sum.txt`（12 项：oob.img×6 + badblocks.bin×6，FULL_SCRIPT 按 `*.img *.bin` 生成） | 12/12 OK |
| `full.oob.img` 尺寸（=pages×2112） | mtd0 2,162,688；mtd1/2 4,325,376；mtd3 97,320,960；mtd4 19,464,192；mtd5 8,650,752；合计 **136,249,344** 全对 |
| 交错正确性 | 从每个 full.oob 拆出的 data 流 md5 == `data.img`，oob 流 md5 == `oob.img`（6/6） |
| `x1ii_backup_verify.py` | RESULT OK（含 mtd1/mtd2 首 4 字节 uImage magic `27 05 19 56` YES） |
| OOB 标签（YAFFS2，OOB+2 起 16 字节） | mtd3：1275 擦除页 + 2584 classic header(chunkId=0,bc=0xffff) + 722 extra-info header + 41499 data，0 异常，header 类型 nibble 与数据页 type 全部一致；mtd4：2713 擦除 + 388 header + 6115 data；mtd5：1374 擦除 + 1367 extra-info header + 1355 data（166 对象，maxchunk 142），0 异常。extra-header-info 格式（chunkId 最高位=0x80000000\|parentId，objId 高 4 位=对象类型，byteCount=文件大小）与 yaffs2 源码 `yaffs_packedtags2.c` 一致 |
| 坏块 | 6 个 `badblocks.bin` 均 0 字节；OOB 第 0 字节全 FF（nand_block_bad 位置）→ 无出厂坏块（§16.2 的 `bad_block_num:8` 是 FTL 预留表，不是实扫） |
| mtd0 结构 | 页 0–7（16 KiB，SPL/IPL）**OOB 全 FF（无 ECC 的 raw 写）**；页 8–127 擦除；页 128–286（159 页=325,632 B，X-Boot，含 `BOOTP`/`U-Boot` 字符串）带 ECC；页 287–1023 擦除。data 非 FF 页 167 = 159+8 与 OOB 非 FF 页 159 对得上 |
| mtd1 | used 2,205,323 B，**与官方固件 `fifo_uimageesmt` 逐字节相同（md5 b79fd8b593be）**；uImage hcrc/dcrc OK，gzip 解压 5,196,196 B 成功 → 当前运行内核 svn850 |
| mtd2 | uImage `Linux-2.6.31.3-svn503`，hcrc/dcrc OK，gzip 解压 4,382,104 B 成功。注：块 14 页 915–940 读时内核日志报 ECC uncorrectable（`global_page 5011..5036`，dmesg_after 255 行全是这个），但 uImage CRC 与 gzip 均正确 → 数据完好，是这 26 页的 ECC 校验不匹配（写入时的 ECC 方案/参数与驱动 BCH 解码不符），不是数据损坏 |
| 文件级 | `rootfs.tar` 2583 成员（1984 文件/221 目录/378 符号链接，数据 82,102,579 B）全量可读；`conf.tar` 24 成员；`etc_live.tar` 31；`tmp.tar` 36；散文件与 conf.tar 内同名文件逐字节一致 |
| 与前一次 `--backup` 对比 | mtd0/1/2/4 的 data.img md5 与第一次完全相同；mtd3/mtd5 变化（rootfs/CONF 是可写分区，期间设备有使用，属正常） |
| `full.oob.img` md5 | mtd0 `bd8392009e153ccfa5ef426e35997a83`；mtd1 `129a1299debda2ca548bb4a73d4e319e`；mtd2 `efc6438676ba6ccb65ef8d0389a1a683`；mtd3 `552f319f73c59c9754bdb82a4fb61fef`；mtd4 `60bbf23e18c3421f220f0815cecdf1e8`；mtd5 `9fd49ebbdf4ae0d5c60c9983b0a3bc86` |

结论：`x1ii_full/` 是**一次触发、数据/OOB/文件级/快照/哈希齐全**的完整原始归档（data 132,120,576 + oob 4,128,768 + full.oob 136,249,344 + tars/配置等）；所有校验通过，可作留档及后续分析（mtd1 官方 svn850 核对一致；mtd2=svn503；mtd0 含 16 KiB 无 ECC SPL + X-Boot；mtd3/mtd4/mtd5 YAFFS2 标签完整）。

---

## 17. 第六阶段：mtd0 SPL / X-Boot / mtd4 恢复系统（2026-12-22 晚）

数据来源：`x1ii_full/`（§16.9 的真机完整归档）。新增脚本：`tools/step81_spl_decrypt.py`、`tools/step82_yaffs_parse.py`、`tools/step83_xboot_elf.py`；产物在 `work/mtd0_analysis/` 与 `work/mtd4_rootfs/`。

### 17.1 mtd0 前 16 KiB：SPL 的存储方式与 XOR 解密

**存储布局**（页=2048 B，OOB 全 FF 无 ECC）：

| 物理页 | 文件偏移 | 内容 |
|---|---|---|
| 0 | 0x0000 | 0x000–0x09F：40 个字的 BootROM NAND-boot 配置字（32×`0x55555555` + 8×`0xaaaaaaaa`）；0x0A0–0x0FF：明文 stub；0x100–0x7FF：SPL 密文 part0（0x700 字节） |
| 1 | 0x0800 | 0x138 字节高熵数据 **B0**，其余 0xFF |
| 2 | 0x1000 | 2048 字节 SPL 密文 part1 |
| 3 | 0x1800 | 0x138 字节 **B1**，其余 0xFF |
| 4 | 0x2000 | 2048 字节 SPL 密文 part2 |
| 5 | 0x2800 | 0x138 字节 **B2**，其余 0xFF |
| 6 | 0x3000 | 2048 字节 SPL 密文 part3 |
| 7 | 0x3800 | 0x138 字节 **B3**，其余 0xFF |

即 **SPL 镜像 = 偶数页（页 0 的 0x100–0x7FF + 页 2 + 页 4 + 页 6）解密后的 8 KiB**（0x80000000 起），奇数页各带 312 字节的附加数据。见 `work/theme-tool/spl.bin`、`ipl-*.bin` 同款布局（§13）。

**加密算法**：对文件偏移 ≥ 0x100 的有效负载做 **256 字节周期 XOR**（key 下标 = 文件偏移 mod 256，key[0] 对齐偏移 0x100）。恢复出的 256 字节 key（`work/mtd0_analysis/spl_key.bin`）：

```
a5161c0fab3bf5988a8d13b65ecafb0f2b35d49b1e8ff19ee38485262843c640
761c9d6b1e6011a4c44a789a0ad7b6a042c55034dead5e160d39af54188bae13
fcd8d8cf87827eef9b4639e7020a0e8697bca8c05361947ea63754c1bb99ed91
48bf70bea2ced5f628d666643555c53fdac58904e95333866a869674a8b1c37d
1359bef0dcc1d689f60f6e6fc5472edb45eb67f10f33a1d28f3706d3afb94cb
121b52a2e20dfd4764ab57e3835727d367bb7f21a936291fe615c6495a1ec433
8c84843828067a519260c7bcf06045f8d1f5c5de9afc1b8afed5aa48c1c6a1f2
253f6d05a59b622dee4f204f56534b3874586dfeaba457be5d40ebeabb2d7bbd0
```

**推导/校验**：按列做代码字节频率模型（MIPS 代码高频字节 `00 8f 24 3c 34 ac af 8c 00 90 01 10 40 01` 等），再用明文串/指针修正少量列。恢复后强校验全过：

- 偏移 0x1A0 起线性 capstone 解码 1816 条全是合法 MIPS32 指令，跨 0x800/0x1000/0x1800 接缝连续无错位；0x1D00 起才进入字符串/数据区；
- 0x80001D1A 起明文串：`NAND Secondary Program Loader`、`Uncorrectable`、`Correctable`、`NAND:err count is too big.`、`Starting U-Boot ...`、`DDR INIT ERROR: can't find a suitable mask delay.`；
- GOT（gp=0x80001E10）全部为有效 `0x8000xxxx` 代码/数据指针；各 PIC 函数前缀（`lui gp; addiu gp,X; addu gp,t9`）给出的 gp 基址一致（如 0x1c70 + t9=0x1D18 → 0x1E10）；
- I/O 基址合理：CPM 0xb0000000、GPIO 0xb0010000（`__gpio_as_uart1` 模式 0xb0010344/334/358/378 = PXFUNS/PXPES/PXSELC/PXTRGC(3)，值 0x14000000）、UART1 0xb0031000、NEMC 0xb3410000（SMCR1 0xB3410014=0x11444400、NFCSR 0xB3410050）、DDRC 0xb3020000、MDMAC 0xb3030000、BCH 0xb34d0000、NAND 端口 0xba400000(CMD)/0xba800000(ADDR)/0xba000000(DATA)、GPIO PXPIN(0) bit20 轮询 R/B。

**仍未解释：4 个 0x138 字节的 “B 块”**（偏移 0x800/0x1800/0x2800/0x3800）。高熵（~7.3）、彼此独立、不能再用上述 key（任意相位）解出代码。312 = 8×39，而 39 字节正是 Ingenic BCH-24 对 512 字节的校验长度 → 怀疑它是工厂烧录工具按 “4096 字节页 + BCH-24（8 步）” 算出来的 ECC 校验字节，被写在 4K 槽位的后半段（因为实际 NAND 页是 2K）。这只影响烧录工具的理解，SPL 自己的 NAND 读代码用硬件 BCH 按 OOB 现算，不直接读这 312 字节；BootROM 如何从这种“偶数页”布局装入 8 KiB 仍待查（BootROM 文档称“load first 8k from NAND (SPL) into cache”，没有公开它是否跳页）。

### 17.2 SPL（0x80000000，8 KiB）代码结构与启动流程

`work/mtd0_analysis/spl_image.asm`（函数表按地址）：

| 地址 | 作用（据反汇编） |
|---|---|
| 0x800000A0 | 入口 stub（页 0 明文）：清 CP0 status=0x0040FC04 / cause=0x00800000；`bal` 取 PC 得 gp=0x80001E10；sp=0x80004000；`lw t9,0x24(gp)`→0x800001A0（冷启动）；若 0xb0000008 (HWRSR) bit2=1 则走 0x0F8 的**睡眠唤醒**路径（0xb3020050=DDRC、0xb0000010、CPSPR 0xb0000034 低 28 位 OR 0x80000000 跳转） |
| 0x80000150 | 读 0xb001a038/7a38/6c38/5c38 四个寄存器（返回 a0..v1；用途/外设不明，疑与 DDR/PMU 校准有关） |
| 0x8000017C | 循环读 0xb001a438…0xb001ab38（步长 0x100，共 8 次） |
| **0x800001A0** | **SPL main**（长函数，到 0xA8C）：CPM 时钟门控/GPIO(UART1 引脚)/CPM 0x6c 等初始化；调 0x150、0x17C；调 0xCF0（UART1 初始化）；puts 标题 → 调 0xB30（PLL 分频表 0x1CA0）、0x12B4（DDR 初始化/校准）。随后 **NAND 配置+读 X-Boot**：NEMC SMCR1=0x11444400、NFCSR.bit0/1=3；循环从 **row 0x80（页 128 = 0x40000）** 用 CMD 0x00/列 0x800 读 OOB + CMD 0x00/0x30 读每页 2048 B 数据，经 BCH-24（0xB34D0000，CR/CNT/DR/PAR/ERR/INTS；读出错会打印 Uncorrectable/Correctable 或 “NAND:err count is too big.”）**写入 0xA0100000（0x80100000 的 uncached 别名）**，按 2048 B/页推进，循环上限 0x80000/0x800=0x100（512 KiB）；读完毕清 NFCSR 位、puts “Starting U-Boot ...”、调 0xAF0（cache 写回+sync）后 `jr 0x80100000` |
| 0x80000A90 | cache/CP0 初始化（cache 8 使无效 + CP0 Config） |
| 0x80000ACC | 对 0x80000000..0x80004000 做 `cache 1`（writeback）+ `sync` |
| 0x80000AF0 | 调 0xACC，再跳到 0xA90 方向（收尾） |
| 0x80000B30 | PLL/CPM 配置：从 0x1CA0 表读 9 个 dword（0,0,1,2,3,0,4,0,5），写 CPM 0xB000006C / 0xB0000000 / 0xB0000010=0x7E1C0120 并轮询 PLL 稳定位 0x400 |
| 0x80000C1C | 写 0xB0000030=0x603CD880（CPM 其他字段），等待位 0x40 |
| 0x80000C60 | UART1（0xB0031000）GPIO/时钟/线路配置（写 0xB0000000 清 bit31；0xB0031024=0x10、1028=0、100C、1000/1004/1020；DX 寄存器 0x2080…） |
| 0x80000CF0 | UART1 初始化（0xB0031008=0xFFFFFFEF、0x1004=0、0x100C=3、0x1020=0xFFFFFFFC，再调 0x80000C60） |
| 0x80000D68 | UART1 putc（等 LSR 0x60 就绪，写 0xB0031000） |
| 0x80000DE0 | UART1 puts |
| 0x80000E34 / 0x80000E48 | UART1 状态/读字符（轮询 0xB0031014 bit0） |
| 0x80000E90 | 16 进制输出（打印 8 位 hex，调 puts） |
| 0x80000F20 | memset（按 32 字节块写重复字节） |
| 0x80000F84 | 读 DDRC 状态 0xB3020004（bit8-11/10-11/bit0/bit1）算出 “mask delay” 相关值 |
| 0x80000FD8 | DDR 内存测试/校准：用 MDMAC（0xB3030000）在 0xA0000000 与 0x9FFFF000 间做 4KB 拷贝校验，失败重试；用 0x80000F84 读数配合 |
| 0x800012B4 | **DDR 初始化/校准主函数**：读 CPM CPPCR(0xB0000010) 算时钟（12 MHz=0xB71B00、1 GHz=0x3B9ACA00 等常量做分频）；对 16 个 mask-delay 候选 × 4 组参数循环（0xB3020008/0x0C/0x10/0x14/0x18/0x1C/0x28/0x2C/0x50/0x54/0x58）调 0x80001B00 与 0x80000FD8 测试，全部不过则打印 `DDR INIT ERROR: can't find a suitable mask delay.` |
| 0x80001B00 | DDRC 寄存器配置辅助（0xB3020010/0x2C/0xB3020004/0xB3020008 等） |
| 0x1CA0..0x1D10 | 数据表：PLL 分频表（0x1CA0，0..5）、DDR 参数表（0x1CD0/0x1CE8：1,2,3,4,6,8） |
| 0x1D1A 起 | 字符串；0x1E10 起 GOT；0x1E74 起 NAND OOB 缓冲（64 B） |

> 结论：SPL 与 Ingenic x-boot-warrior 的 `spl/`（jz4760b_nand.c / jz4760b_ddr.c）同源，但被 FiiO/新版 SDK 改过（多了 DDR mask-delay 自动校准、BCH 错误统计、UART1 控制台）；SPL **不判断 recovery/按键**，只负责初始化 DDR 并把 X-Boot 从 0x40000 搬到 0x80100000。

### 17.3 X-Boot（mtd0 0x40000–0x8F800，159 页，基址 0x80100000）

- 镜像 = 裸二进制（**没有 `X-BOOT!!` 魔数/头部**），页 128 起即代码；入口 0x80100000：`nop; bal; .word 0x8014E970; move gp,ra; lw t1,(ra); move gp,t1; sp=0x80400000; lw t9,0x1A0(gp); jr t9` → 0x801006D8。gp=0x8014E970。
- 版本串：`U-Boot 1.1.6 (Aug  3 2016 - 14:25:32)`；`Board: Ingenic LEPUS (CPU Speed %d MHz)`。
- 0x8014EF88 起是 **53 条命令的 cmd 表**（name/maxargs/repeat/func/usage/help，每条 6 words）。除标准 U-Boot 1.1.6 命令（bootm/boot/nand/nboot/fatload/fatls/mmcinit/msc/setenv/saveenv/printenv/md/mw/cp/cmp/crc32/mtest/mem…）外，FiiO/Ingenic 自加：**`regread`**、**`regwrite`**、**`setdiv`**、**`setspeed`**（改 PLL/CPU 频率）、**`nupdate`**（“update file to nand from MMC/SD Card”，用法 `<interface> <dev[:part]> <addr> <filename> <off> [yaffs|yaffs2]`；函数 0x8011C420，内部带 zlib/gzip 0.95 解压，可从 FAT 读文件写 NAND——工厂/维修通道，正常启动流程不用它）。
- **双默认环境**（.data 内，0x8013A7A0 与 0x8013A8A0；X-Boot 启动早期按 bootmode 选择，0x80125EB8 末尾的 `memcpy(envbuf, mode? recovery_env : normal_env, ...)`）：

```
# normal（0x8013A7A0）
bootargs=mem=64M console=ttyS1,57600n8 ip=off rootfstype=yaffs2 root=/dev/mtdblock3 ro
bootcmd=nand read 0x80600000 0x400000 0x280000;bootm
boottype="normal"
# recovery（0x8013A8A0）
bootargs=mem=64M console=ttyS1,57600n8 ip=off rootfstype=yaffs2 root=/dev/mtdblock4 ro
bootcmd=nand read 0x80600000 0x800000 0x200000;bootm
boottype="recovery"
（两段都还有 bootdelay=0 baudrate=57600 loads_echo=1 ethaddr=00:2a:c6:7a:ac:de autoload=n bootfile="uImage"）
```

- **启动模式判定（`get_boot_mode` @ 0x80125C00，打印 @ 0x80125EB8）**：
  1. `read_bootloader_message`（0x80125FD0）：先 memset 0x800 栈缓冲，再通过 BSS 里的设备结构 `*(gp+0x414)` 的方法 `+0x1094` 读 0x30 字节、memcpy 0x440 字节到全局缓冲（0x8016B380）；随后与字符串比较：`"boot-recovery"` → 打印 `In handle_bootloader_command ... boot-recovery ...`，返回 **3**；`"update-radio"`/`"update-uboot"` 也返回 3（并打印 `Sorry,UPDATE_RADIO and UPDATE_UBOOT isn't supported in u-boot currently!` / `You could do it in recovery system!`）；命令非空但不匹配时打印 `WARNING: bootloader_message -> command [0] is not '\0' !`。
  2. 读失败/无匹配 → **按键判定**：把 GPIO **P3.27**（bit27，`GPIO_PXDATS/PXFUNC/PXSELC/PXDIRC(3)` 写 0x08000000；同时把 P0.30 bit30 也设成输入）配成输入，读 `GPIO_PXPIN(3)` bit27，**低电平 → 返回 1**。
  3. 否则返回 0。
  4. 打印：返回值 1 → `RECOVERY(Key) Booting ...`；2 → `RECOVERY(Reg) Booting ...`；3 → `RECOVERY(MISC) Booting ...`；其它 → `NORMAL Booting ...`。**注意**：0x80125F20–2C 的 `==2` 分支存在，但本版 `get_boot_mode` 没有任何路径返回 2（一代 SPL 的 `CPM_CPSPR 低16位==0x4359 "RECY"` 签名在 X1II X-Boot 里也没有引用，0xB0000034 只被睡眠唤醒 stub 用到）——**“RECOVERY(Reg)” 在本版是遗留/不可达分支**，官方升级入口实际是 **Key（开机按住转盘左上角快捷键=P3.27 低）+ MISC（bootloader_message）**。
  5. 判定非 0（任意 recovery 模式）→ 用 recovery 默认环境；0 → normal 默认环境。

- **完整引导链（对照真机数据）**：
  - **正常启动**：X-Boot 从 0x400000 读 0x280000 字节（mtd1，2.5 MB）到 0x80600000 并 `bootm` → mtd1 是 `fifo_uimageesmt`（Linux 2.6.31.3-**svn850**，§16.9 md5 对得上）→ 内核 cmdline `root=/dev/mtdblock3 ro` 挂 **mtd3（2018 固件 rootfs，svn850 对）**。
  - **恢复/升级模式**：X-Boot 从 0x800000 读 0x200000 字节（**mtd2 = NAND KERNEL BAK，svn503**）到 0x80600000，`root=/dev/mtdblock4 ro` → 挂 **mtd4 = ROOTFS BACK**（恢复根文件系统）。
  - 所以 mtd2 与 mtd4 组成一个独立的“恢复系统”（2016 年 svn503 内核 + 恢复 rootfs），mtd1/mtd3 是正常系统（2017 年 svn850）。

### 17.4 mtd4（ROOTFS BACK）= 官方升级/恢复系统

用 `tools/step82_yaffs_parse.py` 解析 `mtd4.full.oob.img`（经典 YAFFS2 标签，无 extra-header-info；全部 OOB 标签+数据完好）：

- 9216 页：6503 used / 2713 erased；**389 对象**：33 目录 / 39 文件 / 313 符号链接 / 3 特殊（dev/null、zero、console）；树根可达 388（另有 1 个无 header 的孤儿对象 objId 104，chunks 1..8，是半删除残留）；文件数据合计 **12,448,064 B**；无 duplicate key（无 GC 影子）。
- 提取到 `work/mtd4_rootfs/`（39 个文件）。init 链：`/etc/inittab` → `/etc/init.d/rcS`（**与 mtd3 的 rcS 不同**：ro remount、tmpfs /etc、udev、`cd /usr/pv-project; ./fifo-audio-app &`）→ 该 `fifo-audio-app` 仅 **24,438 B**（不是主应用！）。
- **该 24,438 B 的 `fifo-audio-app` 就是官方升级器**（ELF32 MIPS 动态链接，glibc 2.3.6/gcc 4.1.2，带符号和 `fifo-audio-main.c` 调试信息，符号：`main` 0x4022A8 / `UpdateFireware` 0x4016D8 / `CheckTFStatus` 0x401DC4 / `tar_updatepacket` 0x400CD4 / `check_ppcpu` 0x400BA0 / `stimer` 0x400C84 / `lcd_put_pixel`/`lcd_put_ascii`/`print_ascii`/`drawRect_rgb32`）。反汇编（`work/mtd0_analysis/mtd4_updater_disasm.txt`）还原的完整流程：

1. `main`：`open("/dev/fb0", O_RDWR)` → `ioctl(fd, 0x4688, 7)` + `mmap(fd, NULL, ...)` 拿 framebuffer；`CheckTFStatus()` 挂载 TF 卡（写 `/tmp/mmc_add`，对 `/dev/mmcblk0..4` 尝试 `mount -t vfat -o iocharset=utf8,shortname=mixed <dev> /mnt/mmc`，失败换 `-o iocharset=utf8` 再试）；返回 -1 时在屏上显示 **`Waiting sdcard`** 并 `sleep(1)` 循环重试。
2. 检测 `/mnt/mmc/X1II.fw`（`access(...,4)`）：无 → 屏显 **`No update file`**，sleep(2) → `reboot`。
3. `open("/dev/opt_test", O_RDWR)` → `ioctl(fd, 5, &val)`（`val` 为 NAND 厂商字节）：**0xC8 → nand_type=2（ESMT）**、0x01 → nand_type=1；其它/失败 → 屏显 **`NandFlash Error`** → `reboot`。本机 NAND ID=0xC8A1 → ESMT → nand_type=2。
4. 屏显 **`updating...`**，画进度条；`pthread_create` 起两个线程：`check_ppcpu`（每 1s 往 `/proc/sys/vm/drop_caches` 写 `"1"` 循环，防止升级时内存压力）与 `UpdateFireware`；主循环按每秒重绘进度条，直到 `update_ok` 非 0。
5. **`tar_updatepacket`**（先 `system()` 执行）：`rm -rf /mnt/mmc/fiioupdatex12`、`sync`、`mkdir /mnt/mmc/fiioupdatex12`、`tar zxvf /mnt/mmc/X1II.fw -C /mnt/mmc/fiioupdatex12/`、`sync`；然后检查 6 个文件是否存在：`fifo_uimage`+`.md5`、`fifo_rootfs.yaffs2`+`.md5`、`fifo_uimageesmt`+`.md5`；再 `popen("md5sum <文件>")` 逐行 `fgets`，把 md5 与对应 `.md5` 文本（`strncmp`）比对；全部通过才返回 1。
6. **`UpdateFireware`**：tar 校验通过后按 `nand_type`：
   - `nand_type==1`：`system("flash_eraseall /dev/mtd1")` + `system("nandwrite_mlc -ap /dev/mtd1 /mnt/mmc/fiioupdatex12/fifo_uimage")`
   - `nand_type==2`：`system("flash_eraseall /dev/mtd1")` + `system("nandwrite_mlc -ap /dev/mtd1 /mnt/mmc/fiioupdatex12/fifo_uimageesmt")`
   - 两种都再 `system("flash_eraseall /dev/mtd3")` + `system("nandwrite_mlc -ao /dev/mtd3 /mnt/mmc/fiioupdatex12/fifo_rootfs.yaffs2")`
   - 最后 `system("rm -rf /mnt/mmc/fiioupdatex12")`；成功 `update_ok=1`，否则 `-1`。
7. 主循环：成功 → 屏显 **`update success`**、`rm -rf` 临时目录、`sync`、`sleep(2)`、`reboot`；失败 → 屏显 **`Update file error`**（同样清理后重启）。
8. `check_ppcpu` 同时循环 `open("/proc/sys/vm/drop_caches", O_WRONLY)` 写 `"1"`。

> 即：**官方 TF 卡升级流程 = 按键开机进 X-Boot recovery → 启动 mtd2 的 svn503 内核 + mtd4 恢复 rootfs → 24 KB 升级器把 X1II.fw 解到 /mnt/mmc/fiioupdatex12 → 校验 md5 → 用设备自带的 flash_eraseall/nandwrite_mlc（都在 mtd4 的 `/usr/local/bin/`）擦写 mtd1（内核）与 mtd3（rootfs）→ reboot**。升级器**不写 mtd2/mtd4**（恢复系统自身保持原样）；这解释了 §16.9 里 mtd1=官方 `fifo_uimageesmt` 与 mtd4 一直存在。
> `nandwrite_mlc` / `flash_eraseall` 也在 mtd4 根下（`usr/local/bin/` 两个文件，mtd3 中没有同名文件）；它们走标准 MTD/mtd-utils 接口（peb 写入带 OOB/ECC），与 §16 的 raw dump 不冲突。

### 17.5 mtd4 vs mtd3（YAFFS2 逐对象对比）

`step82_yaffs_parse.py --diff mtd4_manifest.json mtd3_manifest.json`（按路径+type+size+md5）：

| | mtd4（ROOTFS BACK，恢复） | mtd3（当前 rootfs，svn850 正常系统） |
|---|---|---|
| 对象/可达 | 389 / 388（含孤儿 obj104） | 2615 / 2600（15 个不可达：运行期删除/影子的蓝牙文件） |
| 类型 | 33 dir / 39 file / 313 symlink / 3 special | 235 dir / 1999 file / 378 symlink / 3 special |
| 文件数据 | 12,448,064 B | 82,102,616 B |
| 标签格式 | 经典（chunkId=0 header，无 extra-info） | 混合：2584 classic header + 722 extra-header-info 页（属于运行期重写的对象） |

- 共路径 386 个：**382 个逐字节相同**（全部 313 符号链接 + 33 目录 + 3 设备 + 33 文件），**仅 4 个不同**：`etc/init.d/rcS`（1050 vs 825 B）、`etc/profile`（543 vs 66 B）、`etc/profile.org`（276 vs 64 B）、`usr/pv-project/fifo-audio-app`（24,438 B 升级器 vs 2,652,914 B 主应用）。
- mtd4 独有 2 个文件：`usr/local/bin/flash_eraseall`、`usr/local/bin/nandwrite_mlc`（升级用）。
- mtd3 独有 2214 个路径（主应用+资源、库、蓝牙、字体、mplayer 等全部正常系统内容）。
- 结论：mtd4 是**与 mtd3 同一基础系统裁剪出来的最小恢复 rootfs**（保留了相同的 busybox/glibc/udev/库/符号链接，只替换 init 脚本+升级器并补了两个 mtd 工具）；这也解释了为什么 mtd4 里那些与固件版本无关的文件（如 `.ash_history` 7503 B）与 mtd3 相同。
- 解析脚本对外接口：`python tools/step82_yaffs_parse.py <mtdN.full.oob.img> [--extract DIR] [--manifest OUT.json]`；`--diff A.json B.json` 做清单对比。支持 classic 与 extra-header-info 两种标签（`EXTRA_HEADER_INFO_FLAG`/`EXTRA_SHRINK`/`EXTRA_SHADOWS` + objId 高 4 位类型 + byteCount 携带大小/parent）；每 (obj,chunk) 取最大 seq。

### 17.6 本轮新增文件

| 文件 | 说明 |
|---|---|
| `tools/step81_spl_decrypt.py` | mtd0 → 8 KiB SPL 镜像（解密）+ key + B 块 + `spl.elf` + 反汇编 |
| `work/mtd0_analysis/spl_image.bin / spl_key.bin / spl_partB.bin / spl_image.asm / spl.elf` | SPL 复原产物 |
| `tools/step83_xboot_elf.py` | 抽 X-Boot → `xboot.bin` / `xboot.elf`（base 0x80100000）+ 两份默认 env |
| `work/mtd0_analysis/xboot.elf / xboot.bin / xboot_env_normal.txt / xboot_env_recovery.txt` | X-Boot 产物（可直接拖 IDA；gp=0x8014E970，命令表 0x8014EF88） |
| `tools/step82_yaffs_parse.py` | mtd3/mtd4/mtd5 full.oob YAFFS2 解析/清单/对比/提取（支持 extra-header-info） |
| `work/mtd0_analysis/mtd3_manifest.json / mtd4_manifest.json` | 两份对象清单（objId/path/type/mode/size/mtime/md5/…） |
| `work/mtd4_rootfs/` | mtd4 恢复 rootfs 提取结果（39 文件 + 313 链接） |
| `work/mtd0_analysis/mtd4_updater_disasm.txt` | mtd4 升级器带 GOT/字符串注释的反汇编（main/UpdateFireware/tar_updatepacket/CheckTFStatus/…） |

### 17.7 对上一阶段未决点的回答（§11/§13 的 X1II 问题）

1. **升级入口**：确认不是应用内（`TFupdate_firware`/`CheckUpdate` 死代码，§4），而是 **X-Boot 的 recovery 分支 + mtd4 恢复 rootfs 里的 24 KB 升级器**（§17.3/17.4）。
2. **按键是哪个**：X-Boot 读 **GPIO P3.27** 低电平进入 `RECOVERY(Key)`（同时把 P0.30 也配成输入，疑为另一个按键/插入检测，本版代码未用其作启动判定）；即官方“按住转盘左上角快捷键+电源键开机”。
3. **mtd4 用途**：= 恢复/升级根文件系统（不是 uImage；是 2016 年 svn503 配套的恢复 rootfs）。它由 mtd2 的 svn503 内核挂载，配 `/dev/mtdblock4 ro`。
4. **X-Boot `update_firmware()`**：X1 一代的自定义 IHFS `update_firmware()` 在 X1II 的 X-Boot 里没有；X1II 把升级逻辑挪到了 mtd4 的用户态小程序里（`tar`+`md5sum`+`flash_eraseall`+`nandwrite_mlc`），X-Boot 只负责 `boot` 和 `nupdate` 命令。
5. **mtd2/mtd4 会不会被升级覆盖**：官方升级器只擦写 mtd1（内核）与 mtd3（rootfs），mtd2/mtd4 不动。
6. **X-Boot 的 `X-BOOT!!` 魔数**：没有；此版 X-Boot 是裸 U-Boot 1.1.6 二进制，无 Ingenic mkxbootimg 头部（SPL 直接 `nand_load` 到 0x80100000）。

---

## 18. 触摸转盘“灵敏度”三档的实际行为与自定义（2026-12-22 晚）

问题：转盘太灵敏；官方“系统设置 → 转盘灵敏度”有 高/中/低 三档，它们实际改了什么？能否自定义？

### 18.1 应用层：三档就是 Config.ini 的 SENSITIVITY=1/2/3

- UI 文案：`txt_list_ch.txt` 第 94 行 `[190,转盘灵敏度]`，选项 `[380,高] [381,中] [382,低]`。
- 存储：`/mnt/mtdblock7/Config.ini` 的 `[OTHERS]` 节 `SENSITIVITY=1|2|3`（真机 `x1ii_full/Config.ini` 当前是 `SENSITIVITY=1`；`ConfigInit` @0x423b9c 用 `profile_module::ReadConfig(..., "OTHERS", "SENSITIVITY", buf, "2")` 读，随后 `if (v != 1 && v != 3) v = 2`，即 **不是 1/2/3 一律强制成 2（中）**）。
- 映射（`ShowSetRight` case 20 @0x47be8c）：`senTurn==3 → 文案 380 高`、`==2 → 381 中`、`否则(1) → 382 低`。
- 切换动作（`SysSet_Fun` case 20 @0x492e04）：按一下循环 `低(1) → 高(3) → 中(2) → 低(1)`，**把新值写回 Config.ini，并调 `mcu_module::send_mcucommand(16 - new)`**：
  - 新值 3（高）→ `send_mcucommand(13)`（hostcmd `1<<13`）
  - 新值 2（中）→ `send_mcucommand(14)`
  - 新值 1（低）→ `send_mcucommand(15)`
- 应用只在**菜单里切换的那一刻**发这条 MCU 命令；`ConfigInit`/开机流程里没有按 `SENSITIVITY` 重发的代码（`senTurn` 全局 0x5cdd14 的 xref 只有 ConfigInit 写、ShowSetRight 读、SysSet_Fun 读写）。也就是说：改 Config.ini 的值只影响界面显示，不会自动下发；要在菜单里切一次（或让 MCU 复位后重新切）。

### 18.2 固件层（MSP430FR2633）：三档 = 5 个 RAM 配置字段

MCU 主机命令是 32 位、从 bit31 到 bit13 查 19 项跳转表（`sub_C4B8` @0xC4B8，表 @0xC5FE）。bit 15/14/13 分派到 0xC5DC / 0xC5E2 / 0xC5E8，只做一件事：把栈上的 `var_2` 设成 1/2/3；随后 `loc_C694` 按 `var_2` 写入 3 组**硬编码预设**：

| `var_2` | 应用 UI | 对应 MCU 命令位 | 0x2058（word） | 0x207C / 0x2094 / 0x20AC / 0x20C4（4 个字节） |
|---|---|---|---|---|
| 1 | **低** | bit15（`send_mcucommand(15)`） | **0x10E = 270** | **5** |
| 2 | **中** | bit14（`send_mcucommand(14)`） | **0xC8 = 200** | **3** |
| 3 | **高** | bit13（`send_mcucommand(13)`） | **0x82 = 130** | **1** |

代码位置（`mcusoft.bin`，基址 0xC400）：
- 低：`0xC63C..0xC65A`（4×`mov.b #5`，`mov.w #0x10E,&0x2058`）
- 中：`0xC65C..0xC67A`（4×`mov.b #3`，`mov.w #0xC8,&0x2058`）
- 高：`0xC67C..0xC692`（4×`mov.b #1`，`mov.w #0x82,&0x2058`）

含义：`0x2058` 位于 CapTIvate 配置结构（0x2052 起；`0xCF5C` 把 `#0x2052` 和回调 `#0xD484` 一起传给经 0x4004 表的一个库函数）的 +6 字段；`captivate_process` @0xC8BC 里有 `cmp.w @R5, 6(R9)`（R9 是元素结构指针，该比较的具体字段尚未完全坐实）——结合真机实测（阈值 270→384→2048 单调变钝）推断 **0x2058 即触摸判定阈值，测量值需超过它才算触摸**，所以数值越大越不灵敏（高 130 → 低 270 单调）。另外 4 个字节（间隔 0x18，同属那 4 个转盘传感分区/元素结构）随档位 1/3/5 同步变（疑为与去抖/增益相关的字段）。合计：**三档就是纯软件改这 5 个阈值，跟硬件增益无关**。

### 18.3 能不能自定义

- **只改 Config.ini 不行**：只接受 1/2/3，其它值被强制成 2；而且开机不重发。
- **自定义 = 改 MCU 固件里的 3 组常量再刷 MCU**（可行）：
  1. `mcusoft.txt` 是明文 hex 文本（`/usr/pv-project/mcusoft.txt`，`@c400` 起始、每行 16 字节）；应用自己的 MCU 升级流程（`IntoMcuUpdate`/`UpdateMcuFun`）在 `Config.ini [OTHERS] MCUUPDATE=1` 时下次开机经 ROM BSL 写入——**没有加密/签名**（§13.4.4），且写后读回校验。
  2. 用 `tools/step84_mcu_sens_patch.py` 改常量（只改那 5+5+5 字节，其余不变）：
     ```
     python tools/step84_mcu_sens_patch.py --low 0x180,8 --mid 0x120,4 --high 0x60
       -> work/mtd0_analysis/mcusoft.sens.txt（与原 mcusoft.txt 逐字节对应，默认参数重新生成时与原文件完全相同）
     ```
     （低/中块的 4 个字节是 6 字节指令里的立即数，任意 1..255 可改；高档的 4 个 “1” 编在 `D2 43` 操作码里，这个工具只改高档阈值 0x2058，count 固定为 1。）
  3. 把 `mcusoft.sens.txt` 作为 `/usr/pv-project/mcusoft.txt` 放回设备（根文件系统可写，需要 root，可用 §14 的 `.cue` 注入或 `x1ii_fwtool.py` 重打包固件），`/mnt/mtdblock7/Config.ini` 写 `MCUUPDATE=1`，重启 → 应用自动升级 MCU → 再重启；之后进菜单切到对应档位（会发对应位）生效。
  4. 风险：MCU 固件写坏 = 触摸轮/按键不工作（但 BSL 是 ROM 里的，仍可再刷；所以务必保留原始 mcusoft.txt/mcuother.txt，先小改常量测试）。建议先只把“低”的阈值调大（如 0x140/0x180/0x1C0）验证方向与手感，再调 4 个字节（8/10）。
- 想再“加一档”：需要同时补 APP（多一个 senTurn 值/命令）和 MCU（新命令位+新常量组），比直接改现有 3 组麻烦得多；先改“低”这组等价于“把低档改得更低”。


### 18.4 “换档卡”：`x1ii_trojan_card.py --mcu-sens` + 本地验证

新增模式（`tools/x1ii_trojan_card.py`）：一个 `.cue` 触发就把“改好的 MCU 固件文本 + Config.ini 开关”装好；开机的 app 自己用 ROM BSL 刷 MCU（§13.4.4，无签名），再重启后进菜单按一下即可生效。

```
python tools/x1ii_trojan_card.py make <卡根> --mcu-sens --low 0x180,8 --target low
#  --low/--mid/--high  THRESHOLD[,COUNT]（阈值 0x2058 / 4 个元素字节；高档 count 固定 1）
#  --target low|mid|high  刷完后要生效的档位
```

卡上新增：`x1ii_dump.sh`（设备端脚本，~4.6 KB）、`x1ii_tools/mcusoft.sens.txt`（改过的明文 hex，29287 B，与原文件同长、只改那 5 个字节：4×count + 阈值低字节；例 0x180 时 `0x256:0x0e→0x80`）、`x1ii_tools/mcusoft.sens.info.txt`（目标档位/改动/原&新 md5）。

设备端脚本做的事（`x1ii_mcusens/` 输出）：
1. 备份 `/usr/pv-project/mcusoft.txt`、`/mnt/mtdblock7/Config.ini` → `x1ii_mcusens/backup/`（含 md5sum.txt）；
2. `mcusoft.sens.txt` → `/usr/pv-project/mcusoft.txt`（copy+mv，sync，**md5 回读比对**，不等则 FAILED）；
3. 把 `/mnt/mtdblock7/Config.ini` 的 `[OTHERS] MCUUPDATE` 改成 `1`、`SENSITIVITY` 改成“切换前一档”（纯 shell 行处理，其它行逐字节不动；键缺失时插入到 `[OTHERS]` 里）；
4. 写 `verify.txt`（card/device md5、MCUUPDATE=、SENSITIVITY=、行数/字节数）、`DONE`（全部校验通过才写；失败写 `FAILED`、退出 1，设备文件不动）；重复触发有 DONE 保护（先删 `x1ii_mcusens/` 才重跑）。

`--target` 与 `SENSITIVITY` 预置值的对应（app 的循环是 低(1)→高(3)→中(2)→低(1)，按下瞬间发送新值的命令）：

| 目标档位 | 脚本预置 SENSITIVITY | 重启+菜单显示 | 按一下后变成 | 发送的 MCU 命令位 |
|---|---|---|---|---|
| 低 low | 2 | 中 | **低** | bit15 → 档位 1 → 本次打补丁的“低”常量 |
| 中 mid | 3 | 高 | **中** | bit14 → 档位 2 |
| 高 high | 1 | 低 | **高** | bit13 → 档位 3 |

用户流程：插卡触发（<2 s，出现 `x1ii_mcusens/DONE`）→ 重启 → 开机显示“正在更新程序”+进度（约 10–20 s：74 帧写 + 9370 B 读回，每 8 B 一次 5 ms）→ “程序更新成功” → 自动重启 → 系统设置→转盘灵敏度，按一下（中→低）→ 生效。若失败：显示“程序更新失败”（此时 `MCUUPDATE` 已被置 0、`.alreadymcu` 也会被 touch，不会自动重试）；设备仍能启动，把卡插回、删 `x1ii_mcusens/DONE`、重新触发即可重试。

**本地验证（已完成，全部通过）**
- `tools/step84_mcu_sens_patch.py`：默认参数重新生成的 mcusoft.txt 与原文件**逐字节相同**；带 `--low 0x180,8` 时二进制只差 5 字节（4 个 count 5→8，阈值 0x10E→0x180 仅低字节 0x0E→0x80）＋诊断 `0x256` 读回字=0x180。
- `tools/step85_mcusens_verify.py`：按 app `MSP430BSL_SendData` 的文本解析规则解析 → `start=0xC400`、9370 B、16B/行；模拟 128 B 分帧：74 帧（73×128+26），总长 9370；`diff`、`cfg` 两个断言器。
- `tools/step85_mcusens_localtest.sh`（全部 PASSED）：仿根（直接用真机 `x1ii_full/mcusoft.txt` + `x1ii_full/Config.ini`）→ 生成卡 → 改写路径 → bash 跑设备端脚本并断言：exit 0；DONE/无 FAILED；两份 backup 与原件一致；设备 mcusoft 与卡上 sens.txt 一致且 md5=info 里的 patched md5；**diff 只有 5 个预期字节**、帧模拟 OK；Config.ini 只有 `[OTHERS] MCUUPDATE 0→1`、`SENSITIVITY 1→2` 两行变化且总行数不变；`verify.txt` 两行键；重复触发 no-op（3 个文件 md5 不变）；**场景2**：无 `SENSITIVITY` 的 Config + `[OTHERS]` 后还有别的节 → 插入到 `[OTHERS]` 内（`SENSITIVITY=3` 在 `[EXTRA]` 前）；**场景3**：卡上缺 `mcusoft.sens.txt` → exit≠0、FAILED、DONE 不写、设备两文件未动。
- 设备侧前提复核（来自真机 dump / 反编译）：`proc_mounts.txt` 里 `/dev/root / yaffs2 rw` 且 `/dev/mtdblock5 /mnt/mtdblock7 yaffs2 rw`；`/usr/pv-project/mcusoft.txt` 存在且= `work/mcu/mcusoft.bin`（md5 9e3cde10…）；app `main` 在进入界面前检查 `mcu_updateflag`（来自 `[OTHERS] MCUUPDATE`）==1 → `IntoMcuUpdate()` → `UpdateMcuFun()` 读 `/usr/pv-project/mcusoft.txt`+`mcuother.txt` → 成功后写 MCUUPDATE=0、touch `.alreadymcu`、`system("reboot")`。
- 注：`MSP430BSL_ReadData` 只做通信回读（不比对内容），写数据本身由每帧 BSL 应答 `CheckBSLResponse` 保证；按住电源重启前脚本已 `sync`。若更新中途断电：MCU 可能保持空片（BSL 在 ROM 里），重启后 `MCUUPDATE=1` 仍在，app 会自动再走一遍升级。

- 现成卡载荷：`dist/X1II_mcusens_card_payload/`（及 `dist/X1II_mcusens_card_payload.zip`，11,315 B，sha256 `0d7e6f29…c4722`；内容 = 示例 `--low 0x180,8 --target low` 的 5 个文件：`.cue/.flac/x1ii_dump.sh/x1ii_tools/mcusoft.sens.txt/mcusoft.sens.info.txt`），解压后把这 5 个文件按原相对路径（含 x1ii_tools/ 子目录）拷到 TF 卡根目录即可。**恢复原厂 MCU 常量**：不带 `--low/--mid/--high` 再跑一次 `make … --mcu-sens --target low`（生成的就是原版 mcusoft.txt），插卡触发→重启即可刷回。
- 完整打包：`python tools/step86_make_mcusens_pack.py` → `dist/X1II_mcusens_toolpack_20261222.zip`（122,854 B，sha256 `1d07b9439fd60ae5ba73289ccceeafb7a25e8f4e359e4caba94ae9eca72d2b7b`）：`tools/{x1ii_trojan_card.py, step84_mcu_sens_patch.py, step85_mcusens_verify.py, step85_mcusens_localtest.sh}` + `work/mcu/{mcusoft.bin, mcuother.bin}` + `x1ii_full/{mcusoft.txt, mcuother.txt}` + `card_payload/`（示例卡）+ README.txt + REPORT.md；在 `work/pack_test3/` 解压验证：包内 `x1ii_trojan_card.py make … --mcu-sens --low 0x180,8 --target low` 生成结果与 `card_payload/` 逐字节一致。


### 18.5 真机验证：0x2058/0x207C.. 确实是灵敏度杠杆 + 调参阶梯

真机结果（2026-12-23，用户实测）：

| “低”档写入 (阈值 0x2058, 4×count) | 实际手感 |
|---|---|
| 270 (0x10E) / 5（原厂低） | 偏灵敏（用户抱怨） |
| 384 (0x180) / 8 | 基本感觉不出变化 |
| **2048 (0x800) / 32** | **滚轮完全滚不动** |
| 768 (0x300) / 12（l1） | **可用，但略有异常** |
| 1024 (0x400) / 16（l2） | 滚轮失灵（和 extreme 一样） |
| 1280 (0x500) / 20（l3） | （l2 已死，未测） |

→ 证实 `--mcu-sens` 链路有效（app 命令 → MCU 写 0x2058/0x207C…… → 生效）；同时也说明这个旋钮的非线性/阈值特性明显：0x180 太轻、0x800 过头。给了一组阶梯卡（`--target low`，只改“低”档）：

```
dist/X1II_mcusens_l1_payload.zip   low = 0x300 (768),  12
dist/X1II_mcusens_l2_payload.zip   low = 0x400 (1024), 16
dist/X1II_mcusens_l3_payload.zip   low = 0x500 (1280), 20
```

每张卡用法同前（删掉卡上 `x1ii_mcusens/` → 解压覆盖到卡根目录 → 插卡触发 → DONE → 重启 → “程序更新成功” → 菜单“中”按一下变“低”）。最终选定后再用 `tools/x1ii_trojan_card.py make <卡> --mcu-sens --low <THR>,<CNT> --target low` 定稿；恢复原厂：不带 `--low` 生成一次即可。

卡在 0x300/12 可用、0x400/16 失灵之间：补一组细阶梯卡（都只改“低”档，--target low）：

```
dist/X1II_mcusens_m1_payload.zip   low = 0x340 (832),  13
dist/X1II_mcusens_m2_payload.zip   low = 0x380 (896),  14
dist/X1II_mcusens_m3_payload.zip   low = 0x3C0 (960),  15
```

**留档（用户指定，2026-12-23）**——比 l1 更灵敏一档、只改“低”档（--target low）：

| 留档卡 | “低”档 (阈值 0x2058 / 4×count) | patched mcusoft.txt md5 | zip sha256 |
|---|---|---|---|
| `dist/X1II_mcusens_n1_payload.zip`（+ 同名目录） | 0x2C0 (704) / 11 | `03d02a949b16128631ab24a0488172d2` | `2f27aabdefa62e70e8fdf1402511449ad0281681c4cbca45e855a35f4477af20` |
| `dist/X1II_mcusens_n2_payload.zip`（+ 同名目录） | 0x280 (640) / 10 | `424337f8ffee42d285a94b43378fe700` | `dc3018e8a35cc84b8b472eb68bed6a2af2bf16380c71b1dfc7d58ef9822e90aa` |

（对应 patched mcusoft.bin md5：n1 `171a3e7e623448faf59c2aadff1557ee`，n2 `f3c9c982c67ef283ad5ce97cf1a7074e`；原厂 bin md5 `9e3cde1009e246bdea0dcdc53375fcae`。另有 n3 = 0x240(576)/10，zip sha256 `d1290f1af8b0732602be3ddedd14808c52e85c643e919dd95f50406a2f756a7a`，未指定留档。）


---

## 19. Rockbox 移植可行性与收益分析（2026-12-23）

> 研究对象：FiiO X1 II（JZ4760B / Linux 2.6.31.3 / 封闭用户态 app）能否跑 Rockbox，以及 Rockbox 相比当前固件能带来什么。
> 资料来源：本地真机 dump / 内核符号 / REPORT §1–§18；Rockbox 源码树（GitHub `Rockbox/rockbox` master，2026-12-23 抓取，快照存 `work/rockbox_research/`）与 Rockbox Wiki（TargetStatus / FiioX1 / FiioX1Port / XDuooX3 / XDuooX3ii / IBassoDXPort）。

### 19.1 结论（TL;DR）

1. **目前没有任何现成的 X1 II Rockbox 移植**：Rockbox 官方稳定/不稳定/不可用目标列表里 FiiO 只有 **M3K**（Ingenic X1000 的 native port）；`rockbox/rockbox` master 里没有 fiio x1/x1ii 的 target；GitHub 仓库搜索也只有 M3K 相关。Rockbox Wiki 有 **Fiio X1（一代）** 页面和 `FiioX1Port` 页，但 Port Status 全 0%（2015 年的硬件/RAM 笔记，无代码）。
2. **但 X1 II 走 Rockbox “hosted（Linux 用户态）”移植路线是可行的**，且基础条件比一般机器好：
   - Rockbox 已有一批 **hosted** 目标（iBasso DX50/DX90、xDuoo X3ii/X20、HiBy Linux 系列、Sony NWZ、Samsung YPR…），它们在原厂 Linux/Android 内核上作为“一个用户态程序”运行，复用内核 fb/input/音频/存储驱动；Rockbox 代码里已有 `PLATFORM_HOSTED`、`lcd-linuxfb.c`（/dev/fb0，32bpp XRGB8888）、`button-devinput.c`（/dev/input/event*）、`kernel-unix.c`、`filesystem-unix.c`、`backlight-unix.c` 等现成模块。
   - X1 II 的 JZ4760B 已有 Rockbox **裸机平台代码**（xDuoo X3 target，`firmware/target/mips/ingenic_jz47xx/*-jz4760.c`）可作寄存器/驱动参考（不是直接用）。
   - X1 II 真机已确认有 `gi_fb0`（320×240）、`/dev/input/event0..2`、`/dev/dsp` + `/dev/mixer`（OSS）、`/dev/axp173`、`/dev/msp430`、`/dev/rtc`、SD/MMC、USB gadget（g_file_storage）、既有 `g_file_storage` 与 BlueZ —— 大体都能被 hosted 层包住。
   - 我们有 **不刷机的 root shell（§14 `.cue` 注入）**，可先在原厂固件上跑小工具测 fb/input/mixer 能力、甚至直接试跑 Rockbox 原型；正式安装可用 `x1ii_fwtool.py`（§13.5）改 rootfs 后走官方 Recovery 升级（§17.4），随时能刷回（mtd1/mtd2/mtd4 的恢复系统不动）。
3. **主要工作量/难点**（hosted 路线，按难度排）：
   - **音频后端**：X1 II 内核没有 ALSA（无 /dev/snd），只有 Ingenic OSS：`/dev/dsp` + `/dev/mixer`（`sound/oss/jz4760_i2s.c` + `jzdlv` 编解码控制，DAC 经 SPI 控制、按评测是 PCM5242）。需要写一个小的 `pcm-oss` 后端（`SNDCTL_DSP_*` + write 循环）和 mixer/音量 ioctl；Rockbox hosted 现成的 `pcm-alsa.c` 用不了。
   - **触摸转盘 + MCU 按键**：X1 II 物理按键在 `gpio-keys`（input0），转盘和若干虚拟键来自 MSP430（`/dev/msp430` 字符设备 ioctl 协议 §4.4/§13.4，转盘=命令字 bit13/14 步进、bit12/11/10 点击、bit9 长按…；`input2` 还有 0x60~0x66 的 EV_KEY）。hosted Rockbox 需要自己写一个 MCU 客户端线程（发 init 配置、读 status/cmd、映射成 Rockbox 的 SCROLL/CLICK 等按键），以及处理 `hummer_ctrl` 提示音、触摸灵敏度三档（§18 的 0x2058/0x207C.. 可以在 Rockbox 设置里做成选项）。
   - **电源/充电/背光**：X1 II 用 AXP173（`/dev/axp173` ioctl：关机、充电电流/使能、电池电压 ADC、DAC/蓝牙供电、USB/耳机检测等，§4.13）；2.6.31.3 内核没有标准 `power_supply`/backlight sysfs，需要像其他 hosted target 一样写定制 `power-*.c`、`powermgmt-*.c`、`backlight-*.c`。背光接口要按原厂 app 的 `SetBackLight2` 实现（待真机小工具确认）。
   - **构建/ABI**：设备是 MIPS32r1 小端 + **glibc 2.6.1**（gcc 4.1.2 时代）；Rockbox hosted 常规用宿主 gcc/Android NDK 编译，这里要搭 mipsel Linux 交叉工具链（静态链接或对 glibc 2.6 兼容）；JZ4760B 无标准 MIPS FPU（内核打印 “Jz47XX Floating coprocessor …”，有专用 FPU 协处理器），建议 soft-float 编译。
   - **安装整合**：写一个“loader”（参考 iBasso DX50 的 MangoPlayer 替换 / xDuoo X3ii 的启动选择菜单）或改 rcS 启动 Rockbox；保留原 `fifo-audio-app` 可切回。刷写走 `X1II.fw` 重打包 + 官方升级器（mtd4 的 24 KB 升级器，§17.4）。
4. **与当前固件相比的收益**：集中在“**可定制性 + DSP + 插件生态 + 开源**”——完整可换主题/字体/布局/快捷键、10 段参数 EQ + crossfeed/立体声宽度/压缩/抖动等软件 DSP、Rockbox 插件（游戏/工具）、更多冷门格式、可审计可改代码；代价是**丢掉蓝牙（Rockbox 没有蓝牙协议栈）**、原厂的歌词/CUE/m3u8/精致中文字体排版等功能需要额外补，续航/待机要重新调。详见 19.6。
5. **工作量粗估**：有经验者做到“开机、亮屏、按键、放响音乐”的 hosted 原型约 **1–3 周**；做到“稳定日用”约 **1–2 个月**（不含上游社区评审）。裸机移植（路线 B）则要数月，不建议。

### 19.2 Rockbox 现有相近目标（调研结果）

| Rockbox target | SoC | 架构 | 屏幕 | DAC/PMU | 与 X1 II 的关系/可借鉴点 |
|---|---|---|---|---|---|
| xDuoo X3 | **JZ4760B** | **native**（裸机，`firmware/target/mips/ingenic_jz47xx/xduoo_x3` + 共享 `*-jz4760.c`） | 128×64 单色 OLED | CS4398 / MCP73863 充电 | **同 CPU**：`pcm-jz4760.c`、`ata-sd-jz4760.c`、`ata-nand-jz4760.c`、`lcd-jz4760.c`、`system-jz4760.c`、`i2c-jz4760.c`、`usb-jz4760.c`、`codec-jz4760.c` 都是 JZ4760 平台寄存器级驱动，可当参考。Rockbox 状态：稳定、100% 功能（wiki）。 |
| xDuoo X3ii / X20 | Ingenic X1000 | **hosted**（原厂是 Android Linux 内核；Rockbox 作为应用跑） | 240×320 彩色 | AK4490 / ES9018K2M | 说明 Ingenic Linux DAP 用 hosted 路线成熟；wiki：“The stock firmware (and Rockbox) runs as an application under an Android Linux kernel”；通过改固件启动器进入启动选择菜单。 |
| iBasso DX50 / DX90 | Rockchip RK2928/RK3028 | hosted（Android 4.2.2 无 Java） | 320×240 彩色触摸 | WM8740 / ES9018 | **最完整的 hosted 实现范例**：`firmware/target/hosted/ibasso/{audiohw,pcm,button,lcd,power,powermgmt,system,usb,sysfs,vold}-ibasso.c`；`lcd-ibasso.c` 用 `/dev/graphics/fb0` + FBIOGET_VSCREENINFO/mmap；`button-ibasso.c` 读 `/dev/input/event*`；`pcm-ibasso.c` 用 **tinyalsa**（只适用于有 ALSA 的机器）。用一个替换原厂播放器的 loader 程序在开机时二选一（按住 hold 键进原厂）。 |
| HiBy Linux 系列 | Ingenic（Linux） | hosted | 彩色 | — | `firmware/export/config/hibylinux.h`：`CONFIG_PLATFORM PLATFORM_HOSTED`、**`CONFIG_LCD LCD_INGENIC_LINUX`、`LCD_DEPTH 32`、`LCD_PIXELFORMAT XRGB8888`**（与 X1 II 的 32bpp fb 很接近！）、`CONFIG_RTC RTC_HOSTED`、`CONFIG_STORAGE (HOSTFS|USB)`、`HAVE_BACKLIGHT_BRIGHTNESS`、battery/power 走 sysfs。 |
| FiiO M3K | Ingenic X1000 | **native**（`fiiom3k.h`：`CONFIG_CPU X1000`，`HAVE_TOUCHPAD` + 灵敏度设置） | 240×320 | — | 官方唯一有 Rockbox 的 FiiO 机型；证明 FiiO 的 Ingenic 平台能被 Rockbox 支持，但 X1000 与 JZ4760B 无代码共享。 |
| FiiO X1（一代） | JZ4760B | 仅 wiki（0%） | 320×240（S6D0171/ILI9342C 外置 LCD 控制器） | PCM5142 | Rockbox wiki 有 `FiioX1` / `FiioX1Port` 页（2015，全部 0%）；只有硬件笔记：BootROM 载 8KB → IPL 初始化 RAM → 载 SPL 到 0x80600000、SPL 在 NAND 偏移 2MiB；按键引脚表；DDR 参数。**没有代码**。注意一代的 LCD 是外置控制器、DAC 是 PCM5142，和 X1 II（JZ4760B 内建 LCDC + PCM5242/SPI 控制 + AXP173 + MSP430）并不相同。 |
| **FiiO X1 II** | JZ4760B | — | 320×240 | PCM5242 / AXP173 / MSP430 | **Rockbox 官方列表/源码/仓库里都没有**。本报告就是评估它。 |

补充：JZ4760B 的 **USB boot 恢复模式**（`601a:4760`）在 xDuoo X3/一代 X1 上可进（按住某键插 USB）；Rockbox 仓库有 `utils/jz4740_tools/jz4740_usbtool.c`、`utils/hwstub/` 支持该协议。X1 II 是否保留该按键/是否可用尚未验证（§15 有讨论）。

### 19.3 X1 II 平台要素梳理（支撑可行性判断的本地证据）

| 层 | X1 II 现状（来自真机 dump/内核符号，详见对应章节） | 对 Rockbox hosted 的含义 |
|---|---|---|
| CPU/RAM | JZ4760B MIPS32r1，432MHz（CPM 可调频），64MB LPDDR（内核可用 ~59MB） | 足够；软浮点编译 |
| 启动链 | BootROM → SPL（XOR 混淆，§17.1）→ X-Boot（U-Boot 1.1.6，读 mtd1 kernel / 恢复模式读 mtd2 kernel + mtd4 rootfs，§17.3） | **不用动 bootloader**：hosted Rockbox 只是 mtd3 rootfs 里的一个用户态程序 |
| 内核 | Linux 2.6.31.3-svn850（2017-05），`mem=64M … root=/dev/mtdblock3 ro`（rcS 里 remount rw）；mtd2 是 svn503 旧内核 | 内核自带所有设备驱动，Rockbox 用户态用标准接口即可（不需要新内核驱动） |
| 显示 | `/dev/fb0`（`jz4760fb`，320×240，内核 dmesg “colour frame buffer device 40x30”）；原厂 GUI 用 DirectFB 1.4 fbdev；升级器（§17.4）直接 mmap fb 并写 `drawRect_rgb32` → **32bpp…待最终确认**（与 Rockbox `LCD_INGENIC_LINUX` 的 XRGB8888 32bpp 一致；需真机 `FBIOGET_VSCREENINFO` 确认） | 复用 `lcd-linuxfb.c`；背光/`lcd_gpio_config` sysfs 开关需按原厂方式 |
| 音频 | OSS：`/dev/dsp` + `/dev/mixer`（`sound/oss/jz4760_i2s.c`）；codec 驱动 `jzdlv`（经 SPI 控制 DAC，评测为 PCM5242，24bit/192kHz）；app 通过 `/dev/mixer` ioctl + `mcl_set_eq`（8 段 EQ）等定制 ioctl 控制 | **要写 `pcm-oss` 后端**（无 ALSA）；音量/EQ 可用 Rockbox 软件 EQ（`HAVE_SW_TONE_CONTROLS`） |
| 输入 | `input0 = gpio-keys`（实体键，如 Power/Prev/Next/Vol/Back/Menu）；`input1 = corona-keys`（转盘相关，带 `/sys/class/input/input1/device/hummer_ctrl` 提示音属性）；`input2 = msp430`（EV_KEY 0x60~0x66）；另 `/dev/msp430` 字符设备（ioctl 1..6，§4.4/§13.4）：读 `msp430_status`/`msp430_cmd` 字，**转盘步进=命令字 bit13/14、点击/长按=bit10~12/9/8…**；`/dev/msp430` ioctl 4 发 host 命令（触摸使能、灵敏度、输出切换等，§18） | 需写 MCU 客户端线程 + 按键映射；协议已知（我方可直接照 §4.4/§13.4/§18 实现），实现难度中等；`hummer_ctrl` 提示音可选 |
| 电源 | PMIC **AXP173**（`/dev/axp173` ioctl 1..0x11：关机、充电电流 450/1080mA、充电使能、DAC 供电、蓝牙供电、电池电压 ADC、GPIO、`/sys/power/state` 休眠）；app 用电压阈值分档算电量（§4.13） | 需写 `power/powermgmt` 胶水（照 §4.13 的 ioctl 映射）；可用 AXP173 电量/充电；`/sys/power/state` 休眠可用 |
| 存储 | NAND（mtd0..5，YAFFS2：mtd3 rootfs、mtd5 config）+ TF 卡（`mmcblk0p1` vfat → `/mnt/mmc`）；内核支持 vfat/exfat/ntfs-3g | Rockbox `HOSTFS`（mtd3 根）+ 外置 SD（/mnt/mmc）或直接把 `.rockbox` 放 TF 卡；完全可行 |
| USB | musb peripheral + `g_file_storage.ko`（rcS 里 insmod；FAT 分区共享 TF 卡） | Rockbox 的 USB mass storage 大屏界面可通过控制该 gadget/mount 实现（类似其他 hosted 目标）；非阻塞项 |
| 其它 | **ALPU-C 加密认证芯片**（仅原厂 app 强制检查）、蓝牙 CSR8311+BlueZ 4、`system-daemon`、`msp430` 的 MCU 升级 | ALPU 与 Rockbox 无关；蓝牙在 Rockbox 下不可用（见 19.6）；MCU 固件升级可用原厂 app 干的（刷回原厂再升） |
| rootfs 环境 | glibc 2.6.1（32 位 MIPS）、busybox（含 tar/md5sum/sed/awk 等）、DirectFB/FreeType、SQLite、MPlayer、BlueZ 4；**无 python / 无 ALSA 内核** | 交叉编译静态/兼容 glibc 2.6 的 Rockbox；`.rockbox` 数据放 TF 卡最省事 |

### 19.4 推荐路线：Rockbox hosted（Linux 用户态）新 target

**架构选择理由**：X1 II 的 Linux 内核已经把 LCD、SD、NAND、USB、PMU、I2S、按键/MCU 都驱动好了；hosted Rockbox 只需要补 4~5 个平台文件（LCD/button/pcm/power/backlight），而且 Rockbox 的 `PLATFORM_HOSTED` 基础设施已经过 DX50、X3ii/X20、HiBy、Sony 等多个目标验证。裸机路线要把上面每个驱动重写一遍（JZ4760B 上 Rockbox 只做过 X3 那种 128×64 OLED + CS4398 的板子），风险/成本高一个数量级，不建议。

**需要新增/修改的 Rockbox 文件（按 hosted 惯例）**：

```
firmware/export/config/fiiox1ii.h          # 新 target 配置：MODEL_NAME "FiiO X1 II",
                                           # HAVE_LCD_COLOR / LCD_WIDTH 320 / LCD_HEIGHT 240 / LCD_DEPTH 32 / XRGB8888,
                                           # HAVE_LCD_ENABLE/SLEEP, HAVE_BACKLIGHT_BRIGHTNESS (0..9),
                                           # CONFIG_KEYPAD FIIO_X1II_PAD, CONFIG_STORAGE HOSTFS+SD,
                                           # CONFIG_PLATFORM PLATFORM_HOSTED, CONFIG_RTC RTC_HOSTED,
                                           # HAVE_SW_POWEROFF, CONFIG_CHARGING CHARGING_MONITOR, HAVE_USB_POWER,
                                           # CODEC_SIZE 0x100000, PLUGIN_BUFFER_SIZE 0x100000,
                                           # HAVE_SW_TONE_CONTROLS, HAVE_HOTKEY 等
firmware/target/hosted/fiiox1ii/
   lcd-target.h        # 复用 lcd-linuxfb.c（/dev/fb0，32bpp XRGB8888）
   backlight-fiiox1ii.c # 按原厂 SetBackLight2 的接口（sysfs/lcd_gpio_config 或 fb ioctl）
   button-fiiox1ii.c / button-target.h  # 读 /dev/input/event0(gpio-keys)、event1(corona-keys)、
                       # event2(msp430) + /dev/msp430 ioctl 协议线程（转盘步进/点击/长按 → BUTTON_*）
   pcm-oss.c / pcm-fiiox1ii.c  # /dev/dsp OSS：SNDCTL_DSP_SETFMT/CHANNELS/SPEED/SETFRAGMENT + write 循环
   audiohw-fiiox1ii.c  # /dev/mixer 或 jzdlv ioctl（音量/静音/耳机/lineout 切换）
   power-fiiox1ii.c / powermgmt-fiiox1ii.c  # /dev/axp173（电量 ADC、充电、关机）+ /sys/power/state
   system-fiiox1ii.c   # system_init/reboot/poweroff，sysfs 路径常量
   (usb 可复用 kernel 的 g_file_storage；可选 usb-*.c 管挂载/卸载)
```

**与现有 hosted 代码的对照**：
- `lcd-linuxfb.c`（`firmware/target/hosted/lcd-linuxfb.c`）：打开 `/dev/fb0`、`FBIOGET_FSCREENINFO/VSCREENINFO`、`mmap`、`lcd_update` 把 Rockbox 帧缓冲拷到 fb —— 直接用，只需确认 `bits_per_pixel==32` 和 pixel format。
- `button-devinput.c`：通用 `/dev/input/event*` 读键框架，可照 DX50 的 `button-ibasso.c` 改。
- `kernel-unix.c` / `system-hosted.c` / `filesystem-unix.c` / `rtc.c`：hosted 公共层可直接用。
- `pcm-alsa.c`/`tinyalsa`：**不能用**（内核无 ALSA）；照 DX50 的 `pcm-ibasso.c` 结构写 OSS 版即可（差不多 150~250 行）。
- `hibylinux.h` 的 `LCD_INGENIC_LINUX / LCD_DEPTH 32 / XRGB8888` 说明 Ingenic Linux 的 32bpp 帧缓冲在 Rockbox 里已有适配先例。

**构建/工具链**：
- 需要一个 `mipsel-linux-gnu`（glibc 2.6/2.x）交叉工具链。设备 glibc 是 2.6.1、内核对 2.6.31.3；
  可选路径：(a) 自己用 buildroot/crosstool-NG 做 gcc 4.9/8 + glibc 2.6.1/2.17（**静态链接**最稳）；(b) 用 Ingenic 旧 SDK 的 gcc 4.1.2/4.7.2 工具链（`doc-tools/` 里只有源码树，没有二进制工具链，需要另行获取）；(c) 甚至先不管 glibc 版本，直接 `-static` 链接一个 musl/glibc-static 的二进制（体积大一点，但设备 82MB rootfs 空间够，或放 TF 卡上）。
- MIPS32r1 无标准 MIPS FPU（内核 “Jz47XX Floating coprocessor” 是其专用协处理器），Rockbox 用 **soft-float** 编译最安全（Rockbox 不用硬件浮点也能跑）。
- Rockbox `tools/configure` 的 hosted 目标用 `--type=n`（Android NDK）或有普通 Linux host 编译方式；需要按 `configure` 的 hosted 分支把 CC 指向交叉编译器（参考 DX50/X3ii 的 build 脚本；这一块需要动一点构建脚本）。

**安装/启动整合（两种，推荐先 loader）**：
1. **不刷机的试验方法（强烈推荐先做）**：用现有 `.cue` root 注入卡（§14）在真机上跑小工具/原型：把交叉编译出的 MIPS ELF + `.rockbox/` 放 TF 卡；触发脚本里 `killall -9 fifo-audio-app` 后 `cd /mnt/mmc && ./rockbox`（或只用来截图/读 fb info/抓 input 事件）。这一步无需改 flash，随时恢复。
2. **正式安装**（和 DX50/X3ii 类似）：
   - 写一个小的 **loader** 可执行文件，替换 rcS 里的 `./fifo-audio-app &`：开机显示二选一（默认 Rockbox，按住某键/超时进原厂 `fifo-audio-app`），或者简单点直接 `rcS` 启动 Rockbox，原 `fifo-audio-app` 改名保留用于切回。
   - 用 `tools/x1ii_fwtool.py`（§13.5）在 `X1II.fw` 的 `fifo_rootfs.yaffs2` 里改 `/etc/init.d/rcS` / 加文件 → `python tools/x1ii_fwtool.py mod …` → 重打包 → 放 TF 卡走官方升级流程（§17.4 的 mtd4 恢复系统会 `flash_eraseall /dev/mtd3` + `nandwrite_mlc -ao … fifo_rootfs.yaffs2`）刷入 mtd3。**不要动 mtd1/mtd2/mtd4**，失败时仍可进 X-Boot 恢复系统重刷原版 X1II.fw。
   - 也可以直接把改好的 rootfs（YAFFS2）用“官方升级器”刷（它只认 tar 里的 `fifo_rootfs.yaffs2`/`fifo_uimage*` 和 md5，重打包时 `x1ii_fwtool.py` 会同步更新 `.md5` 成员）。

**分阶段计划 / 验证点**：
- **P0 真机能力确认（不改 flash，`.cue` 卡，1 天）**：`FBIOGET_VSCREENINFO/FSCREENINFO`（bpp/stride/pixfmt）、`/dev/fb0` mmap 写一个测试图（确认 32bpp 排列）、`/dev/dsp` 的 supported formats/rates ioctl、`/dev/mixer` 音量 ioctl、读 `/dev/msp430` 一次 status/cmd（不发命令只读）、读 `/dev/input/event*` 的 name/capabilities（确认 wheel 是 event1 还是走 msp430 ioctl）、`/dev/axp173` 电量 ioctl、`/sys/class/*` 清单、`cat /proc/cpuinfo`。
- **P1 构建链（1–2 天）**：交叉工具链 + 静态 hello ELF 在真机跑通（`.cue` 卡执行）；Rockbox hosted 目标骨架能编译出 `rockbox`。
- **P2 显示/按键（3–5 天）**：`lcd-linuxfb` 显示 Rockbox 主界面；gpio-keys/msp430/corona-keys 按键能用；**触摸转盘** 接 `/dev/msp430` 协议（照 §4.4/§13.4：读 cmd 字 bit13/14 → `BUTTON_SCROLL_UP/DOWN`，bit12/11/10 → 点击，bit9 长按；发 initconfig/触摸使能/灵敏度命令）。
- **P3 音频（3–5 天）**：`pcm-oss` 出声（先 44.1k/48k 16bit stereo），播 MP3/FLAC 验证；音量 via /dev/mixer；再补 ReplayGain/EQ（Rockbox 软件 EQ）。
- **P4 电源/存储/USB（3–5 天）**：AXP173 电量显示、充电监测、关机/待机；TF 卡热插拔；USB 大容量存储模式；背光调节。
- **P5 打包/安装（2–3 天）**：loader + `x1ii_fwtool.py` 重打包 `X1II.fw` → 官方 Recovery 刷 mtd3 → 启动选择菜单；回退测试（原厂固件/恢复系统）。
- **P6 优化（持续）**：CPU 调频/省电、启动时间、滚轮手感（可用 §18 的 MCU 灵敏度三档做设置项）、中文字体、主题。

### 19.5 备选路线：裸机（native）Rockbox 移植（不建议）

- 可复用的只有 Rockbox `firmware/target/mips/ingenic_jz47xx/*-jz4760.c`（来自 xDuoo X3）：`kernel-jz4760.c`、`timer-jz4760.c`、`system-jz4760.c`、`i2c-jz4760.c`、`ata-sd-jz4760.c`、`ata-nand-jz4760.c`、`pcm-jz4760.c`、`usb-jz4760.c`。
- 但 X1 II 和 X3 的板级差异很大，全要新写：320×240 32bpp **JZ4760B 内建 LCDC**（X3 是 128×64 SSD1306 单色）；DAC 经 **SPI** 的 `dlv` 控制（X3 是 CS4398）；**AXP173** PMU（X3 是 MCP73863）；**MSP430 电容转盘/按键协议**（X3 直接 GPIO 按键）；NAND 布局/yaffs2 与 X3 的 NAND_CC FTL 不同；TF 卡/双 SD 差异；以及把 Rockbox 塞进 X-Boot 的 `bootm`（Linux uImage）流程需要自造“类内核”镜像或替换 SPL/X-Boot 的加载逻辑。
- 好处是 432MHz 上更省资源/启动更快、不依赖旧内核；但工作量约 3–6 人月，且极易变砖（要动 mtd0/mtd1），**不建议**；除非 hosted 路线被 OSS 音频或 glibc 2.6 卡死。

### 19.6 Rockbox 相对当前固件的提升（能带来什么）

> 对照对象：X1 II 原厂固件 1.7.2（`fifo-audio-app` 2.65 MB + MPlayer r32106 + 内核/驱动，§4 已详析）。Rockbox 为上游 master（4.0 代）一般能力；标注“需适配”的是 hosted 移植要补代码的。

| 方面 | 原厂 X1 II 固件 | Rockbox（移植后） | 结论 |
|---|---|---|---|
| 音频格式 | 列表支持 `.mp3 .wav .wma .ape .aif/.aiff .m4a .aac .ogg .flac`（MPlayer 解码；无 DSD 硬/软解） | MP3/FLAC/AAC/ALAC/WMA/WMA Lossless?/Vorbis/**Opus**/Musepack/**WavPack**/APE/AC-3/AIFF/WAV/AU/…（Rockbox 4.0 codec 集），同样无 DSD | Rockbox 略多（Opus/WavPack/Musepack 等）；两者都无 DSD |
| Gapless | 有（GAPLESS 配置、MPlayer 无缝） | 有（样本级无缝、编码延迟处理） | 持平 |
| ReplayGain | 有（REPLAYGAIN 0..2，track/album） | 有（track/album + pre-amp / 防削波） | 持平略优 |
| EQ/DSP | 8 段 EQ + 9 个预设（内核 `mcl_set_eq`）；无 crossfeed/压缩 | **10 段参数 EQ + 预设**、**Crossfeed**、**Stereo Width**、声道模式、**Dithering**、**Compressor/Limiter**（4.0）、软件音量 | **Rockbox 明显更强**（可玩性） |
| 播放设置 | 播放模式、断点记忆、跳目录、最大音量、开机音量、声道平衡 | 同级别更多：crossfade、replaygain、pitch?、快进/快退步长、书签、队列/插入播放、目录随机、last.fm? 等 | Rockbox 略多 |
| 界面 | 6 套固定主题、11 种语言、320×240 DirectFB+FreeType 抗锯齿中文（微软雅黑） | **完全可换的 WPS/主题引擎**（文本+位图、条件、进度条）、任意字体、快捷屏幕/热键、可定制菜单/状态栏、多语言（含简中，需中文字体） | **可定制性 Rockbox 大幅领先**；但原厂抗锯齿中文排版更精致（Rockbox 用点阵/自绘字体） |
| 媒体库 | SQLite 数据库 `database.db`（TagLib 解析、增量同步、专辑/艺术家/流派/搜索等） | TagCache（增量扫描、Unicode、支持更多标签/排序）、多种列表视图、播放列表（m3u/m3u8?）、书签、随机/最常播放等 | 各有千秋；Rockbox 可配置性高 |
| 歌词/CUE/m3u8 | 支持 `.lrc` 歌词显示、`.cue` 分轨、`.m3u/.m3u8`、封面 | Rockbox 原生**没有**滚动 LRC 歌词、无 CUE（需插件/后补）、播放列表支持；专辑封面支持 | **原厂占优（这几项要额外补）** |
| 蓝牙 | CSR8311 + BlueZ 4：蓝牙音频（A2DP）出/收、蓝牙遥控（HID） | **没有蓝牙协议栈，无法使用** | **原厂完胜/重大回退** |
| 触摸转盘/线控 | MCU 电容转盘 + 三档灵敏度（§18）+ 点击音（hummer）；线控支持 | 需托管到 MCU 协议（协议我们已解析，能实现）；灵敏度三档可做成 Rockbox 设置项（用 §18 的阈值）；线控/耳机模式看 MCU | 追平需工作量；做得好可更灵活 |
| USB | USB 大容量存储（g_file_storage.ko），可选 USB 串口（ttyGS） | USB 大容量存储（复现有 gadget）；Rockbox 4.0 还有 "USB HID"/USB 等（不关键） | 持平 |
| 电源/续航 | 原厂深度调优：AXP173 充放电管理、动态降频、省电/睡眠/定时关机、精准电量分档 | Rockbox 有省电/睡眠/背光超时/电量统计（需接 AXP173 + CPU 调频）；初版续航可能略差，调优后接近 | 初版可能回退，可优化 |
| 插件/扩展 | 无（工厂测试、蓝牙等内置） | **Rockbox 插件生态**：游戏（Rockboy Game Boy 模拟器、Chess、Sudoku…）、工具（时钟、计算器、绘图、文本/图片查看、metronome…）、主题/字体、语音等 | **Rockbox 大幅领先（可玩性）** |
| 开源/可改 | 闭源二进制；只能改主题资源/配置（+ 我们发现的安全注入） | GPL 开源，可审计、可改代码、可自己加功能（如把 MCU 灵敏度/滚轮步进/新主题/新 DSP 写进固件） | **Rockbox 胜** |
| 安全 | BlueZ 4 等旧组件多；ALPU 加密认证（防抄板） | 代码共享/可审计；没有 ALPU 依赖（但也就没有原厂认证约束） | 各有利弊 |
| 稳定性/成熟度 | 官方调优，稳定 | 新移植初版为 alpha；Rockbox 播放核心成熟 | 原厂胜（初期） |
| 启动/操作响应 | 原厂 app 启动 ~几秒 | hosted Rockbox 进程启动 + 加载 `.rockbox`（TF 卡）~几秒；可优化 | 接近 |

**一句话**：若只为“听歌更稳/蓝牙/歌词”，原厂固件已经不错，Rockbox 的净收益有限且会失去蓝牙；**Rockbox 的价值在可定制界面/主题、软件 DSP（参数 EQ/crossfeed/compressor）、插件玩法、开源可改**，以及把 X1 II 变成一台可长期折腾的现代 Rockbox 播放器。对喜欢折腾的用户值得做。

### 19.7 关键未知/需要真机确认的点

1. `/dev/fb0` 的 `FBIOGET_VSCREENINFO`：`bits_per_pixel`（32?）、`red/green/blue` 位偏移（XRGB8888/ARGB?）、`xres_virtual`/stride（是否等于 320×4）——决定 `lcd-linuxfb.c` 能否不改/微调直接用。
2. 背光：原厂 `SetBackLight2` 具体写的接口（`/sys/class/graphics/fb0/lcd_gpio_config`? AXP173? LCD PWM?）；BACKLEVEL 0..9 如何映射。
3. `/dev/dsp`：支持的 `AFMT_*`（S16_LE?）、采样率（44.1k/48k/96k?）、`SNDCTL_DSP_SETFRAGMENT` 行为；`/dev/mixer` 的可用 mixer 控件与 `jzdlv` ioctl 的启动/停止顺序（mplayer 用哪些 ioctl）。
4. 转盘事件的准确来源：`corona-keys`（input1）EV_KEY 键码 / `msp430`（input2）EV_KEY 0x60~0x66 / 或必须走 `/dev/msp430` ioctl 的 cmd 位（bit13/14 等）——用 P0 小工具抓取确认（§4.4 显示 app 是走 ioctl 的）。
5. 工具链：能否找到/搭建 MIPS glibc 2.6 兼容且支持 C99 的交叉 gcc；静态链接产物体积/启动时间。
6. `/dev/axp173` 电量读取/充电状态/关机在 2.6.31.3 下的具体 ioctl 值与行为（§4.13 已列出映射，需实测）。
7. 是否需要保留 ALPU-C 认证（Rockbox 不需要；但若其它组件/驱动依赖它需确认——目前看只有原厂 app 检查）。
8. 恢复兜底：X-Boot recovery（mtd2 内核 + mtd4 rootfs）与官方 `X1II.fw` 始终在 mtd1/mtd2/mtd4，改 mtd3 不会破坏恢复能力（§17.4 升级器只写 mtd1/mtd3；我们只改 mtd3 的 rootfs 时 mtd1/mtd4 原样）。

### 19.8 建议的下一步（按顺序）

1. 用现有 `.cue` 注入做 P0 真机探测（写一个几百字节的 mips 小工具，输出 fb/input/mixer/msp430/axp173 信息到卡）——不动 flash，零风险。
2. 搭交叉工具链，验证静态 ELF + `/dev/fb0` 画图 / `/dev/dsp` 放音 两个最小硬件点亮程序。
3. fork Rockbox，建 `fiiox1ii` hosted target：先 LCD + button(devinput) + pcm-oss；在模拟器/真机双轨调。
4. MCU 转盘协议移植（已有 §4.4 / §13.4 / §18 的完整位定义）+ 音量/电源/存储/USB。
5. loader + `x1ii_fwtool.py` 重打包 `X1II.fw` 的 rootfs 做正式安装；保留切回原厂。
6. 向 Rockbox 上游提交 target（像 DX50/X3ii 那样），并把 §18 的灵敏度三档做进 Rockbox 设置。

### 19.9 参考链接（2026-12-23 抓取，快照在 `work/rockbox_research/`）

- Rockbox 首页（目标列表：FiiO 仅 M3K；xDuoo X3/X3ii/X20；iBasso DX50/DX90；…）: https://www.rockbox.org/
- Rockbox Wiki：`TargetStatus`, `FiioX1`, `FiioX1Port`, `XDuooX3`, `XDuooX3ii`, `IBassoDXPort`, `IngenicJz47xx`
- GitHub `Rockbox/rockbox`：
  - `firmware/target/mips/ingenic_jz47xx/`（`*-jz4760.c`、`xduoo_x3/`）
  - `firmware/target/hosted/`（`lcd-linuxfb.c`、`button-devinput.c`、`pcm-alsa.c`、`ibasso/`、`xduoo/`、`hiby/`）
  - `firmware/export/config/`：`xduoox3.h`（JZ4760B 裸机 target）、`xduoox3ii.h`、`xduoox20.h`、`ibassodx50.h`、`ibassodx90.h`、`hibylinux.h`（LCD_INGENIC_LINUX 32bpp / XRGB8888）、`fiiom3k.h`
  - `utils/jz4740_tools/jz4740_usbtool.c`、`utils/hwstub/`（JZ4760 USB recovery 工具）
---

## 20. “辅助按键开启后禁用滑动”补丁 与 隐藏功能盘点（2026-12-23）

### 20.1 先把“滑动”和“辅助按键”的线路彻底分开

结合 app 反编译 + 内核 input 驱动 + MSP430 固件，X1 II 的触摸转盘实际上有两条独立通道（§4.4/§13.4 里把 MCU 命令字位号混在一起，这里以 app 的 32 位 cmd 掩码为准重新对齐）：

| 通道 | 硬件/内核 → app | app 里的键值 | 用途 |
|---|---|---|---|
| **滑动（转盘旋转）** | `/dev/input/event1`（内核驱动名 **corona-keys**，两个 GPIO 方向的“key” 3/4，带 `hummer_ctrl` 提示音属性）→ app 线程 `get_key_onboard1`（0x4b5090，读 event1）→ 根据两次事件间隔决定键码：普通 → **1**（code 3）/ **2**（code 4）；快速连发 → **65**（3+10）/ **64**（4+10） | `1/2/65/64` | `SpecialKeyFilter` 放行；各界面按 **上/下** 用（`Setting()`/`fList_Menu` 里 1/2 = 上一项/下一项）；音量 OSD 打开时 `1/2/64/65` 被转成 71/70 调音量 |
| **辅助按键（点按轮盘/长按区域）** | MSP430 CapTIvate 触摸 → `/dev/msp430` 命令字**低 16 位**（RAM 0x2134 = `D3BC(2162)`：2162=DC90 位置分区 0..3，200F=是否长按）→ `DealMcuCommand`（0x413bec）里**仅当 `dotpresskey != 0 && screen_flag == 0 && countdown_flag == 0`** 才处理 | 0x8000→1/2/70（按播放状态等）、0x4000→71/1/2、0x2000→57（上一曲）、0x1000→58（下一曲）、0x0800→82/65/64、0x0400→83/65/64、0x0200→59（快退）、0x0100→60（快进） | **辅助按键 = `Config.ini [OTHERS] DOTPRESSKEY=1`（系统设置→辅助按键，文字 188 / 英文 "Scroll wheel press function"）**；关闭时这组低位事件全部丢弃 |
| MCU 命令字**高 16 位**（RAM 0x2136，即 32 位 cmd 的 0x40000000… 位） | MSP430 的 `C6C6` 状态机（需 `2013 && 2012 && msp430_status.bit26(耳机检测)`；`0x2012` 由主机 cmd 25/24 开关；app 在切输出/线控/车载时发 24/25）→ `DealMcuCommand` 不受 dotpresskey 门控 | 0x40000000→70、0x20000000→71、0x10000000→93、0x08000000→95、0x04000000→94、0x01000000→82/96、0x00800000→83/97、0x00200000→91、0x00100000→92（0x02000000 未处理，0x00400000/0x00080000 只清 cmd） | 音量/播放/上下曲/快进快退这一组“媒体键”；对应 `Adjustvol`（70/71/82/83）与 `SpecialKeyFilter`（93/94/95/91/92）。**不是转盘滑动**（是耳机/线控侧的 C6C6 通道） |

> 关键结论：**“滑动”= input1 corona-keys 线程产生的 app 键 1/2/64/65**；**“辅助按键”= /dev/msp430 低位命令 + `dotpresskey` 门控**。两者在 app 里完全独立，所以“开启辅助按键后禁用滑动”只需要在 `get_key_onboard1` 里把 input1 事件按 `dotpresskey` 拦掉，不必动 MCU，也不影响辅助按键本身。

### 20.2 补丁方案（已做本地验证；未真机实测）

`tools/step87_dotpresskey_noslide.py`（纯 Python 标准库）把 `fifo-audio-app`（原 MD5 `e3ab7cf0558c23bb136479697f314026`）打 2 处修改：

- 在死函数 `CheckUpdate`（0x47a5b4，IDA 交叉引用 = 0，192 字节正好做代码洞）写入 36 字节跳板：
  ```
  47a5b4: lui  v0, 0x5d
  47a5b8: lbu  v0, -0x22ff(v0)   ; v0 = dotpresskey (0x5cdd01)
  47a5bc: bne  v0, zero, +16     ; dotpresskey!=0 -> 直接 return 0
  47a5c0: nop
  47a5c4: lhu  v1, 0x20(sp)      ; 原指令（复制自 0x4b50e4）
  47a5c8: j    0x4b50e8          ; 继续原流程
  47a5cc: nop
  47a5d0: j    0x4b50f4          ; v0=0; 恢复 ra/s1/s0/sp; return
  47a5d4: nop
  ```
- 把 `get_key_onboard1` 里 read() 之后的第一条指令 `0x4b50e4: lhu $v1, 0x20($sp)`（原字 `0x97a30020`）改成 `j 0x47a5b4`（字 `0x0811e96d`）。

效果：
- `DOTPRESSKEY=0`（默认）：走跳板里复制的原 `lhu` 再跳回 `0x4b50e8`，与未打补丁完全一致。
- `DOTPRESSKEY=1`（菜单里开启“辅助按键”）：input1 线程照常 `read()` 排空事件（防止关闭辅助按键后旧事件突发），但 `get_key_onboard1` 直接返回 0 → **转盘滑动（列表滚动 / 音量 OSD 下转盘调音量）全部失效**；`DealMcuCommand` 里 `dotpresskey` 门控的 MSP430 低位“辅助按键”键值不受影响。
- 全局 `dotpresskey` 在菜单切换时立即更新，所以开关“辅助按键”**无需重启**即可切换滑动是否生效；但补丁本身要刷入 app 并重启一次。

**验证**：
- 补丁工具自检原文件大小/MD5/两处原始字，写出后 `--verify` 校验字节；用 capstone 反汇编确认跳转目标/延迟槽正确（`0x47a5bc bnez → 0x47a5d0`，`0x4b50e4 j → 0x47a5b4`，`0x4b50e8` 原指令仍在，`0x4b50f4 move v0,zero; lw ra...; jr ra` 收尾）。
- 打了补丁的 app：`work/analysis/fifo-audio-app.noslide`，MD5 `2b5ddee7f42691e76ec65a438780b18c`，SHA256 `80acd478b186a9e1dfb1f8cb70383a23518f7451dad961918b9b7c4154eda046`。
- **尚未真机验证**（需刷入后实测：开辅助按键 → 滑动应无反应、点按轮盘各分区仍触发辅助键；关辅助按键 → 滑动恢复）。

**落地卡**（沿用 §14 `.cue` 注入，不改 flash 分区结构）：
- `dist/X1II_dotpress_noslide_payload.zip`（998,458 B，SHA256 `4e020a65394a818a70bbe67182601b5e931815f6949eeffe61bcca6ac55f5439`）
- 解压到 TF 卡根目录 → 触发（进入卡根目录 / 更新媒体库）→ 设备脚本备份原 app 到卡上 `x1ii_noslide/backup/fifo-audio-app.orig`，校验源 MD5 → 覆盖 `/usr/pv-project/fifo-audio-app` → `sync` → 写 `x1ii_noslide/verify.txt`、`DONE` → 重启生效。
- **恢复原厂（分层兜底，见下面 4 条）**：
  1. **最简单（不用刷任何东西）**：补丁只在 `DOTPRESSKEY=1` 时拦滑动，而物理键（上翻/下翻 57/58、OK 4、返回 22）完全没动 → 进 系统设置→辅助按键 关掉即可立刻恢复滑动；或跑恢复卡（`dist/X1II_dotpress_noslide_restore_payload.zip`）把原 app 换回。
  2. **恢复卡**：解压到 TF 卡根 → 触发 → 把 zip 里自带的原版 `fifo-audio-app`（md5 `e3ab7cf0558c23bb136479697f314026`）覆盖回去 → `sync` → `x1ii_noslide_restore/DONE` → 重启；`dist/X1II_dotpress_noslide_restore_payload.zip`（998,343 B，SHA256 `9a6ed595b106b6284bbcbd710e8232a29dc58969adbb799e7aa39fdf0c971bad`）。
  3. **app 完全跑不起来/黑屏**：走官方 X-Boot Recovery —— FAT32 TF 卡根放原版 `X1II.fw`，关机后按住“快捷键”再按“电源/锁屏”开机 → 出现 TF 卡升级对话框 → 官方 mtd4 升级器重写 mtd1 内核 + mtd3 rootfs（含原版 app）。本补丁只改了 mtd3 里的一个文件，mtd0/mtd1/mtd2/mtd4/mtd5 与分区结构没动，所以这条恢复路径始终可用。
  4. **串口兜底**：接 ttyS1（57600 8N1）有 root shell，可直接 `cp /mnt/mmc/.../fifo-audio-app.orig /usr/pv-project/fifo-audio-app && sync && reboot`。
- 也可自行生成补丁：`python tools/step87_dotpresskey_noslide.py --in <原 app> --out <输出>`（原 app 从 `work/rootfs/usr/pv-project/fifo-audio-app` 或 `rootfs.tar` 取）。

> 如果以后想“只禁用列表滚动、保留转盘在音量 OSD 里调音量”，可以把跳板判断改成“仅当 `dotpresskey!=0 && vol_flag==0` 丢弃”，不过 `vol_flag` 在另一处（系统模块）导出，需额外引用；当前按“全禁用滑动”实现。

### 20.3 隐藏功能盘点（固件里存在、但正常 UI 不暴露/默认关闭的东西）

按“可否被普通用户触达”分类：

1. **工厂测试模式（默认锁死，可补丁解锁）**
   - 入口在 `main()`：ALPU 认证通过后检查 `dword_5CCB1C`（实际是 `Input` 对象 +4 字段，0x5CCB1C）是否 == 1；是则再要求 `/mnt/mmc/x1ii.bin` 存在且 MD5 == `29738475434e12f867276168d30d6f62`，二者同时满足才进入 `factoryTesting()`（打印 "Enter factory Testing"）。
   - 但该内存位置在 `input_module::init_module()` 中被清 0、main 里只有一次写 -1，**零售版没有任何路径能把它写成 1**（§4.12 已记录）；`/mnt/mmc/x1ii.bin` 是产线配发的密钥文件（内容未知，仅 MD5 固定）。
   - 工厂测试内容（`factoryTesting` 0x420f18 → `showFactoryTest_Step2/3/4/5`）：
     - Step2：按播放/暂停（key 4）在 5 张图间切换：红/绿/蓝/白/黑/圆形图案（`Image/factory_testing/` 18 张 PNG）——屏幕/坏点检查；
     - 同时按 **70/71** 把背光切到 10/1 档（亮度测试）；每 100ms 触发 hummer；按 4/57/58/102/251 等进入下一步；
     - Step3：按键/图标逐项测试（green/red/yellow_enter/vol 等图，检测各物理键与触摸）；
     - Step4：音频测试——把音量写 100、PlayMode=4，扫描 `/mnt/mmc/sd_music` 并播放第一首歌；
     - Step5：若蓝牙未开则开蓝牙（含 GPIO 163/170 上电时序）→ 进入正常 `Setting()`（工厂模式下设置菜单从第 3 项开始）。
   - 想解锁：补丁 app 两处即可：`0x428134` 的 `beq $s0,$v0,0x429094` → `j 0x429094`（原字改 `0x0810a425`），`0x42911c` 的 `bnez $v0,0x42813c` → `nop`（跳过 x1ii.bin 的 MD5 校验）——未做成工具/未实测，属“实验项”。

2. **旧版 `x1.fw` / `update-script` 升级通道（死代码，但机制仍在）**
   - `tools_module::fw_update("/mnt/mmc/x1.fw", ...)`（0x4bc1d0）与 `update_file()` 完整保留：在 TF 卡放 `/mnt/mmc/x1.fw`（gzip tar，含 `update-script`）→ 解析 `hardware_version=`、`software_version=`、`type_version=`、`md5_check=`、**`command_execute=`（root `system_d()` 直接执行）** → 通过后解 `update-files.tar.gz` 到 `/mnt/mmc/update/update/`，`update_file()` 再 `cp ... / -rf`。
   - 唯一调用者 `CheckUpdate()`（0x47a5b4）在零售版**零引用（死代码）**（§4.11/§13.3）；我们把它当跳板洞用掉了（见 20.2）！所以这个通道现在只具历史/研究价值（若要恢复，可另找洞或改调用）。注意：**`X1II.fw` 的官方开机恢复升级（mtd4）与此无关，不受影响**。

3. **USB 串口产线烧录模式（SN/MAC）**
   - **拔掉 TF 卡**再 USB 连电脑：`check_ppcpu` 线程发现无卡 → 卸载 `g_file_storage`、加载 `g_serial`、出现 `/dev/ttyGS0` 后启动 `RunWriteSnFun`。
   - 隐藏协议（115200/原串口设置，按行文本）：发 `GET` → 回 128 字节 `X1II-<SN>-<MAC>`；发 `X1II-<sn>` 写 `/mnt/mtdblock7/sncode.ini`；发 `MAC-<mac>` 写 `blemac.ini`；发 `X1II-<sn>-<mac>` 写两者；成功后删 `/bluez.psr` 让蓝牙 MAC 重生成，并回 `X1II-success`/`X1II-fail`。
   - 插卡时同一 USB 口则是普通 U 盘模式（`g_file_storage.ko file=/dev/mmcblk0p1 removable`）。

4. **串口 root shell（隐藏调试口）**
   - 内核 cmdline `console=ttyS1,57600n8`；`/etc/inittab` 有 `::respawn:-/bin/sh`，`/etc/passwd` root 无密码 → 只要接出 ttyS1（UART1 测试点/焊盘）就能在 57600 8N1 上直接拿 **无密码 root shell**（上电就有内核日志 + shell）。零售外壳无接口，但 PCB 上通常有测试点。另外 `/etc/inetd.conf` 配了 telnetd 但 rcS 不启动 inetd，且无网络。

5. **system-daemon 的 FIFO 命令通道**
   - `/tmp/sysdaemon_a`（权限 0602）+ `/tmp/sysdaemon_d`：写 `{system-command\xxx}` 就由 root 常驻进程 `system("xxx")` 执行（§5/§14）。这是官方 app 自己用的“系统命令总线”，也是 `.cue` 注入的执行端；设备上任意本地进程可写，属隐藏但危险的本地面。

6. **MCU 侧的“预留”功能位**
   - 主机命令 bit13/12 在 MCU 固件里是空操作（跳转表里直接 `clr`/return）；可作以后自定义 MCU 功能（如“辅助按键模式下让 MCU 侧也停止旋转脉冲”）的挂点。
   - `MSP430BSL_massErase` 函数存在但正常升级流程不调用（靠“错口令→触发 ROM BSL mass erase”实现擦除，§13.4.4）；ROM BSL 无敌对锁定，刷坏 MCU 仍可重刷。
   - `/dev/msp430` 的 ioctl 2 返回 32 位 status（bit23 切换中/bit24 输出异常/bit26 耳机/bit27 play_prepare/bit28 po_lo/bit29 mcuwork/bit30 dock/低 4 位版本 0x0B）——调试/自动化时可直接读。

7. **工程/调试残留**
   - `CheckUpdate`（已用作代码洞）、`fw_update`/`update_file`、`tools_module::des_encode_string`/`des_decode_file`（固定密钥 `i4&3*fp9` 的 DES 加解密、无调用者）、`GetStringValue`/`MSP430BSL_ReadData` 等调试函数全在、未 strip（符号表 2,688 项）。
   - 主线 `调试信息`：app 仍打印 `X1Fiio 20171117-1517`、`Get key=%d`、`get onboard key...` 等到串口 console；内核保留完整 kallsyms（`/proc/kallsyms` 可读）。
   - `Config.ini` 里还有几个不是所有 UI 都直接写的键：`MCUUPDATE=1`（下次开机强刷 MCU）、`BOOTRESET`（缺失则删 database.db 重置媒体库）、`LOADCOUNT`、`BLUEADDR_*`/`BLUETYPE_*`/`BLUECOUNT`；以及 `CARMODE/CARCHARGE`（由“USB模式/USB充电”菜单项写）等。
   - 工程菜单 28 项（0..27）全部在 UI 中可达，没有发现额外隐藏的“第 29 项”之类；`ShowSettingFace` 固定每页 7 项 × 4 页。

8. **其他小发现**
   - `/sys/class/input/input1/device/hummer_ctrl`（写 1/0 开关转盘提示音，MCU 的 `set_hummer` 也读它）；`/sys/class/graphics/fb0/lcd_gpio_config`（写 1/0 控制 LCD 配置）；`/proc/jz/gpio/pin`、`/proc/jz/gpio/status`（app 用它给蓝牙上电脉冲 163/170）。
   - 蓝牙栈：CSR8311 的 PSKEY 可由 `/bluez.psr` 覆盖（删掉就自动生成新 MAC），配对 PIN `0000`；支持 HID 遥控（hidd）与 A2DP/Headset（BlueZ AudioSink/Headset D-Bus）；蓝牙"无线播放品质"设置（音质/流畅）在菜单里。
   - 车载/底座模式：`CARMODE=1`（USB 模式菜单设“车载”）时 app 自动进入车载 UI（文字 374 “已启用车载模式”）、`IntoDockFun` 底座模式（文字 247）等，都是正常可配但不太显眼的模式。

---

*报告生成：基于静态分析（Python + pyelftools + capstone + vmlinux-to-elf + IDA MCP），所有原始二进制与中间产物均在 `E:\Projects\X1II\work\` 下可复查。网络检索补充见 §12（检索时间 2026-12-22）。第二阶段（§13）同日完成：IDA 9 MSP430/MIPS 反编译、TI MSP430 头文件全量匹配、X1 一代 X-Boot SPL 与 packtools 反编译、`x1ii_fwtool.py` 重打包器及其三层校验。第三阶段（§14）：`.cue` 文件名命令注入漏洞与不拆机 dump 方案 `x1ii_trojan_card.py`。第四阶段（§15）：JZ4760B 数据手册/设计指南/内核源码/X-Boot 源码汇总与 USB boot 评估。第五阶段（§16）：真机验证注入、真实分区表、`/dev/mtdblockN`（FTL）全 0xFF 与 MTD ABI 不匹配两个坑；`--backup` 卡真机跑通（data.img + tars，无 OOB）；自制 `oobread` 静态 MIPS 工具 + `--oob` 卡 + `oob_merge` 补齐 OOB 方案。第六阶段（§17）：真机归档里 mtd0 SPL XOR 解密+8 KiB 复原、X-Boot（U-Boot 1.1.6 + 双默认环境）与恢复模式判定、mtd4 恢复 rootfs 及 24 KB 升级器（官方 X1II.fw 刷写流程）完整还原、mtd4/mtd3 YAFFS2 逐对象对比。第七阶段（§18）：触摸转盘三档灵敏度的 app/MCU 实现、`--mcu-sens` 换档卡与本地/真机验证；第八阶段（§19）：Rockbox 移植可行性（hosted 路线）与相对原厂固件的收益/回退分析。第九阶段（§20）：辅助按键开启后禁用滑动的 app 补丁（step87 + 卡）与隐藏功能盘点（工厂测试/旧升级通道/USB 产线协议/串口 shell/MCU 预留位等）。*
