# X1II_toolkit

FiiO X1 II（X1II / JZ4760B / 固件 FW1.7.2）的实用工具集，纯 Python 3 标准库脚本 + 少量设备端二进制，**全部通过 TF 卡 `.cue` 文件名命令注入实现，无需拆机、无需刷机、无需改引导**。

包含三块功能：

1. **固件备份**：整机 NAND（mtd0–mtd5）数据 + OOB + 文件系统/配置归档
2. **转盘灵敏度自定义**：修改 MSP430（MCU）固件里的三档阈值，用 app 自带的 MCU 升级流程刷入
3. **开启“辅助按键”后禁用转盘滑动**：给 `fifo-audio-app` 打一个条件跳板补丁（含恢复卡）

> 仅适用于 X1 II FW1.7.2（`fifo-audio-app` md5 `e3ab7cf0558c23bb136479697f314026`）。
> 使用前请先做一次完整备份。风险自负。

详细原理见 [REPORT.md](REPORT.md)（§16 备份、§17 引导/升级、§18 转盘灵敏度、§20 辅助按键禁用滑动）。

---

## 工作原理（为什么一张卡就能做到）

app 的 `LoadCue()` 会把 `.cue` 文件的完整路径直接拼进 `iconv` 的 shell 命令并交给 `system-daemon` 以 root 执行。把文件名写成

```
a$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh).cue
```

并配一个同名 `.flac`，在文件浏览器进入该目录（或“更新媒体库”）时就会以 root 执行卡根目录的 `x1ii_dump.sh`。UI 会在脚本运行期间冻结（`system_d()` 阻塞等待），完成后继续；这是正常现象，**不要拔卡/断电**，等卡上出现 `DONE`（或 `FAILED`）标记后再操作。

脚本只依赖设备自带的 busybox（sh / md5sum / cp / mv / sync 等）。

---

## 目录结构

```
tools/
  x1ii_trojan_card.py          生成 TF 卡 payload（备份 / 灵敏度 / 小工具）
  x1ii_oob_merge.py            PC 端：data.img + oob.img -> full.oob.img
  x1ii_backup_verify.py        PC 端：校验备份完整性 / 已知魔数
  step76_build_oobread.py      重新编译静态 MIPS 工具 oobread（需 keystone-engine）
  step77_emu_oobread.py        oobread 本地模拟器
  step84_mcu_sens_patch.py     单独修改 mcusoft.bin / mcusoft.txt 的灵敏度常量
  step85_mcusens_verify.py     离线解析/差异/分帧/Config.ini 断言
  step85_mcusens_localtest.sh  灵敏度卡脚本的本地仿真测试
  step87_dotpresskey_noslide.py 生成/校验打过“辅助按键禁用滑动”补丁的 app
  make_noslide_cards.py        用原版 app 生成 安装卡 + 恢复卡 zip
work/
  mcu/mcusoft.bin, mcuother.bin   原版 MSP430 固件（灵敏度补丁基准）
  mips_tools/oobread              预编译好的静态 MIPS OOB 读取工具
  web/ingenic/debian_mtd/...      备份脚本用到的 Debian mipsel mtd-utils
  rootfs/.../Config.ini           默认 Config.ini 模板（测试用）
x1ii_full/                       测试夹具（mcusoft.txt / mcuother.txt / Config.ini）
```

---

## 一、固件备份

### 1.1 一键完整备份（推荐）

```bash
python tools/x1ii_trojan_card.py make /path/to/fat32_card --full
```

把生成的卡内容（`x1ii_dump.sh`、`x1ii_tools/` 和触发 `.cue/.flac`）放到 FAT32 TF 卡根目录，插卡后在文件浏览器进入卡根目录（或菜单“更新媒体库”）触发。脚本会写 `x1ii_full/`：

- `mtd0..mtd5.data.img`：`/dev/mtdN` 字符设备 dd 读出的数据（ECC 已纠正）
- `oob/mtd0..5.oob.img` + `oob/mtdN.badblocks.bin`：`oobread` 读出的 64 字节 OOB / 坏块表
- `rootfs.tar`、`conf.tar`、`etc_live.tar`、`tmp.tar`
- 散文件（Config.ini、sncode.ini、blemac.ini、blueconfig.ini、playlast、mcusoft.txt、mcuother.txt）
- 系统快照（`/proc`、dmesg、mount、ps、sysfs 等）、`md5sum.txt`、`DONE`

设备端约 10–12 分钟（NAND 读速 ~0.6 MB/s，卡上约占 220 MB），期间 UI 冻结。完成后把 `x1ii_full/` 拷回 PC，在 PC 上合并并校验：

```bash
python tools/x1ii_oob_merge.py  <card>/x1ii_full     # 生成 mtdN.full.oob.img
python tools/x1ii_backup_verify.py <card>/x1ii_full  # 检查 md5 / 大小 / 魔数
```

### 1.2 分步备份（老方案）

```bash
python tools/x1ii_trojan_card.py make /path/to/card --backup   # 数据 + tar，~7 分钟
python tools/x1ii_trojan_card.py make /path/to/card --oob      # 仅 OOB，~3-4 分钟
python tools/x1ii_oob_merge.py <card>/x1ii_backup
```

说明：
- 设备上 `/dev/mtdblockN` 是 Ingenic FTL 驱动，在该 NAND 上直接读全返回 0xFF;脚本用的是 `/dev/mtdN` 字符设备，不需要手动改。
- Debian 的 `nanddump` 因内核 MTD ABI 不匹配会失败并自动回退到 dd（不产出 OOB）；OOB 用自带的静态 `oobread` 读取。若需重新编译 `oobread`：
  ```bash
  pip install keystone-engine
  python tools/step76_build_oobread.py
  ```
- 只想先做个无风险探测：`python tools/x1ii_trojan_card.py make <card> --info-only`。

---

## 二、转盘灵敏度自定义

### 2.1 原理

系统设置→转盘灵敏度（`Config.ini [OTHERS] SENSITIVITY=1/2/3`，1=低 2=中 3=高）在菜单切换时由 app 发 MCU 主机命令 bit15/14/13。MSP430 固件（`work/mcu/mcusoft.bin`）里写死了三组预设：

| 档位 | 阈值（0x2058，word） | 4 个元素字节（0x207C/0x2094/0x20AC/0x20C4） |
|---|---:|---:|
| 低（1） | 0x10E (270) | 5 |
| 中（2） | 0xC8 (200) | 3 |
| 高（3） | 0x82 (130) | 1 |

阈值越大越不灵敏（实测 0x180 几乎无感，0x800 滚轮完全不动；阈值 > 0x400 可能永远不触发）。本工具只改这 5×3 个常量，其余字节不变，再借 app 自带的 MCU 升级流程（`MCUUPDATE=1` → ROM BSL，无签名）刷入。

### 2.2 生成换档卡

```bash
# 例：把“低”档改成 threshold=0x2C0(704) / count=11，刷完自动切到低档生效（N1 档）
python tools/x1ii_trojan_card.py make /path/to/card \
    --mcu-sens --low 0x2C0,11 --target low
```

参数：
- `--low THR[,CNT]` / `--mid THR[,CNT]` / `--high THR`（高档的 count 固定编码在指令里，只能改阈值）
- `--target low|mid|high`：刷完要生效的档位。脚本会把 `SENSITIVITY` 设成循环里的“前一档”，重启后到 系统设置→转盘灵敏度 按一下就会切到目标档并下发命令。
- 不带 `--low/--mid/--high` 生成 = 原厂 MCU 值（用于恢复）。

实测/留档档位（只改“低”档）：
- N1：`--low 0x2C0,11`（留档）
- N2：`--low 0x280,10`（留档）
- 原厂低：`0x10E,5`；中 `0xC8,3`；高 `0x82`。

步骤：
1. 把生成的卡内容放到 FAT32 TF 卡根目录，插卡触发。
2. 卡上出现 `x1ii_mcusens/DONE` 后拔卡，重启设备：屏幕“正在更新程序”→“程序更新成功”→自动重启（MCU 升级）。
3. 进 系统设置→转盘灵敏度，按一下切到目标档即生效。
4. 想恢复原厂 MCU：不带参数再生成一次卡刷回（或从 `x1ii_mcusens/backup/` 恢复）。

卡上 `x1ii_mcusens/backup/` 会保存原 `mcusoft.txt` 与 `Config.ini`，并写 `verify.txt`、`log.txt`；升级失败会出现 `FAILED`（删掉它再触发一次）。

### 2.3 离线工具

```bash
# 只生成/查看修改后的 mcusoft 文本（默认路径相对仓库根）
python tools/step84_mcu_sens_patch.py --low 0x2C0,11 --out-txt work/mtd0_analysis/mcusoft.sens.txt
python tools/step85_mcusens_verify.py frames work/mtd0_analysis/mcusoft.sens.txt
python tools/step85_mcusens_verify.py diff work/mcu/mcusoft.bin work/mtd0_analysis/mcusoft.sens.txt \
       --expect 0x23e=0xb,0x244=0xb,0x24a=0xb,0x250=0xb,0x256=0xc0,0x257=0x2

# 本地仿真测试（Git Bash / Linux，全流程断言）
bash tools/step85_mcusens_localtest.sh
```

---

## 三、开启“辅助按键”后禁用转盘滑动

### 3.1 原理

- 转盘**滑动**来自 `/dev/input/event1`（内核 `corona-keys`）；app 线程 `input_module::get_key_onboard1()`（0x4b5090）把它映射成键值 `1/2`（快速连发为 `65/64`），界面用作上/下。
- **辅助按键**（系统设置→辅助按键，`Config.ini [OTHERS] DOTPRESSKEY=1`，英文 “Scroll wheel press function”）来自 MSP430 通过 `/dev/msp430` 命令字低 16 位的事件，由 `DealMcuCommand` 里 `dotpresskey` 门控处理，和 input1 完全独立。

补丁在死函数 `CheckUpdate`（0x47a5b4，零引用）放 36 字节跳板，把 `get_key_onboard1` 里 read() 后的 `lhu` 改成 `j 0x47a5b4`：当 `dotpresskey != 0` 时排空 input1 事件并返回 0（滑动失效），否则执行原指令继续。

- `DOTPRESSKEY=0`：行为与原厂完全一致（滑动/滚轮调节都正常）。
- `DOTPRESSKEY=1`：转盘滑动无反应；辅助按键（点按轮盘各分区）仍正常。
- 开关“辅助按键”**无需重启**即切换滑动是否有效；刷补丁本身需要重启一次。

### 3.2 构建安装卡 / 恢复卡

仓库不包含 FiiO 的 `fifo-audio-app` 文件。请从自己的备份里取原版 app（`rootfs.tar` 内 `usr/pv-project/fifo-audio-app`，或解包 `X1II.fw` 的 rootfs），其 md5 必须为 `e3ab7cf0558c23bb136479697f314026`：

```bash
python tools/make_noslide_cards.py --app /path/to/fifo-audio-app --outdir dist
```

输出（zip 内容直接在根级，解压到 TF 卡根目录即可看到 `a$(...).cue`、`x1ii_dump.sh`、`x1ii_tools/`）：

- `dist/X1II_dotpress_noslide_payload.zip` — **安装卡**：备份原 app 到卡上 `x1ii_noslide/backup/fifo-audio-app.orig`，用打过补丁的 app（md5 `2b5ddee7f42691e76ec65a438780b18c`）覆盖 `/usr/pv-project/fifo-audio-app`，`sync`，写 `x1ii_noslide/DONE` → 拔出重启。
- `dist/X1II_dotpress_noslide_restore_payload.zip` — **恢复卡**：把 zip 自带的原版 app 覆盖回去并校验 md5 → 出现 `x1ii_noslide_restore/DONE` → 重启。

手动检查补丁：

```bash
python tools/step87_dotpresskey_noslide.py --in fifo-audio-app --out fifo-audio-app.noslide
python tools/step87_dotpresskey_noslide.py --verify fifo-audio-app.noslide
```

### 3.3 恢复原厂（分层兜底）

1. **最简单（无需刷写）**：实体键不受补丁影响（上翻/下翻 57/58、OK 4、返回 22 等）。用实体键进 系统设置→辅助按键 关掉，滑动立即恢复；或在 系统设置→转盘灵敏度 切换也行。
2. **恢复卡**：按 3.2 生成并触发 `X1II_dotpress_noslide_restore_payload.zip`。
3. **app 完全跑不起来/黑屏**：本补丁只改 mtd3 rootfs 内的一个文件，mtd0 引导 / mtd1、mtd2 内核 / mtd4 恢复 rootfs / mtd5 配置都没动。FAT32 TF 卡根放原版 `X1II.fw`，关机后按住“快捷键”再按“电源/锁屏”开机 → TF 卡升级对话框 → 官方 mtd4 升级器重写 mtd1 + mtd3 → 自动重启，完全恢复原厂。
4. **串口**：ttyS1（57600 8N1）有 root shell，可手动 `cp /mnt/mmc/... /usr/pv-project/fifo-audio-app && sync && reboot`。

> 如果打补丁后滑动无效但还有“嘀”声，是内核/ MCU 侧的转盘提示音；可在菜单关“转盘提示音”（`TURNTABLEVOICE=0`）。

---

## 测试

```bash
# 灵敏度卡：本地仿真（需要 bash + python，在仓库根目录运行）
bash tools/step85_mcusens_localtest.sh

# oobread 模拟器（可选）
python tools/step77_emu_oobread.py
```

## 致谢 / 说明

- mtd-utils 二进制来自 Debian mipsel `mtd-utils 20080508`（GPL，仅用于与设备 glibc 2.6.1 / 2.6.31 内核兼容的备份脚本）。
- `work/mcu/mcusoft.bin` 提取自 X1II FW1.7.2 设备固件，仅作补丁基准与恢复用。
- 本工具集与 FiiO 官方无关；修改固件/ MCU 有风险，请先完整备份。
