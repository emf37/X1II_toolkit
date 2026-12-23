#!/usr/bin/env python3
"""Patch the three touch-wheel sensitivity presets inside the MSP430FR2633 firmware.

The app's "system settings -> wheel sensitivity" (Config.ini [OTHERS] SENSITIVITY=1/2/3)
sends MCU host-command bit 15/14/13.  The MCU handler at 0xC63C / 0xC65C / 0xC67C sets:

    level 1 (UI 低, cmd bit 15): 0x2058 = 0x10E (270), 0x207C/94/AC/C4 = 5
    level 2 (UI 中, cmd bit 14): 0x2058 = 0x0C8 (200), 0x207C/94/AC/C4 = 3
    level 3 (UI 高, cmd bit 13): 0x2058 = 0x082 (130), 0x207C/94/AC/C4 = 1

0x2058 is the word compared against the CapTIvate measurement (bigger = less sensitive).
The four bytes at 0x207C/0x2094/0x20AC/0x20C4 move together (1/3/5).

This tool rebuilds mcusoft.bin / mcusoft.txt with chosen values (no other bytes change).
Flash it with the app's own MCU-update path: put the new mcusoft.txt at
/usr/pv-project/mcusoft.txt and set MCUUPDATE=1 in /mnt/mtdblock7/Config.ini, then reboot.

usage:
  python tools/step84_mcu_sens_patch.py --low 0x180,8 --mid 0x120,4 --high 0x60 \
        [--in work/mcu/mcusoft.bin] --out-txt work/mtd0_analysis/mcusoft.sens.txt
"""
import argparse
import os
import struct
import sys

BASE = 0xC400
# (block start, threshold instruction address, count immediate addresses [byte], threshold scale)
PRESETS = {
    1: dict(name='low',  block=0xC63C, thr_at=0xC656, cnt_at=(0xC63E, 0xC644, 0xC64A, 0xC650), thr=0x10E, cnt=5),
    2: dict(name='mid',  block=0xC65C, thr_at=0xC676, cnt_at=(0xC65E, 0xC664, 0xC66A, 0xC670), thr=0xC8,  cnt=3),
    3: dict(name='high', block=0xC67C, thr_at=0xC68E, cnt_at=None, thr=0x82, cnt=1),
}


def parse_mcusoft_txt(path):
    data = bytearray()
    addr = None
    for line in open(path, 'rb').read().decode('ascii').splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith('@'):
            addr = int(line[1:], 16)
            continue
        for tok in line.split():
            data.append(int(tok, 16))
    return bytes(data)


def make_mcusoft_txt(data):
    out = ['@%04x' % BASE]
    for i in range(0, len(data), 16):
        out.append(' '.join('%02X' % b for b in data[i:i + 16]) + ' ')
    return ('\r\n'.join(out)).encode('ascii')


_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--in', dest='inp', default=os.path.join(_ROOT, 'work', 'mcu', 'mcusoft.bin'))
    ap.add_argument('--low', help='threshold[,count] for UI 低 (default 0x10E,5)')
    ap.add_argument('--mid', help='threshold[,count] for UI 中 (default 0xC8,3)')
    ap.add_argument('--high', help='threshold[,count] for UI 高 (default 0x82,1; count must stay 1)')
    ap.add_argument('--out-bin', default='')
    ap.add_argument('--out-txt', default=os.path.join(_ROOT, 'work', 'mtd0_analysis', 'mcusoft.sens.txt'))
    a = ap.parse_args()

    data = bytearray(open(a.inp, 'rb').read())
    assert len(data) == 0x249A, len(data)

    # sanity-check original bytes
    for lvl, p in PRESETS.items():
        thr = struct.unpack_from('<H', data, p['thr_at'] - BASE)[0]
        if thr != p['thr']:
            sys.exit('unexpected threshold at 0x%x: 0x%x != 0x%x' % (p['thr_at'], thr, p['thr']))
        if p['cnt_at']:
            for ca in p['cnt_at']:
                v = data[ca - BASE]
                if v != p['cnt']:
                    sys.exit('unexpected count at 0x%x: %d != %d' % (ca, v, p['cnt']))
        else:
            if struct.unpack_from('<H', data, p['block'] - BASE)[0] != 0x43D2:
                sys.exit('unexpected high-level block encoding at 0x%x' % p['block'])

    for opt, lvl in (('low', 1), ('mid', 2), ('high', 3)):
        val = getattr(a, opt)
        if not val:
            continue
        parts = val.split(',')
        thr = int(parts[0], 0)
        cnt = int(parts[1], 0) if len(parts) > 1 else None
        if not (0 < thr <= 0xFFFF):
            sys.exit('threshold out of range: %s' % val)
        p = PRESETS[lvl]
        struct.pack_into('<H', data, p['thr_at'] - BASE, thr)
        print('%s: threshold 0x%x -> 0x%x (%d -> %d)' % (p['name'], p['thr'], thr, p['thr'], thr))
        if cnt is not None:
            if p['cnt_at'] is None:
                if cnt != 1:
                    print('  note: UI 高 block encodes the "1" in the instruction opcode; count NOT patched')
            else:
                if not (0 < cnt <= 255):
                    sys.exit('count out of range: %s' % val)
                for ca in p['cnt_at']:
                    data[ca - BASE] = cnt
                print('  counts %d -> %d (4 bytes)' % (p['cnt'], cnt))

    if a.out_bin:
        os.makedirs(os.path.dirname(os.path.abspath(a.out_bin)), exist_ok=True)
        open(a.out_bin, 'wb').write(data)
        print('wrote', a.out_bin, len(data), 'bytes')
    txt = make_mcusoft_txt(data)
    os.makedirs(os.path.dirname(os.path.abspath(a.out_txt)), exist_ok=True)
    open(a.out_txt, 'wb').write(txt)
    print('wrote', a.out_txt, len(txt), 'bytes')


if __name__ == '__main__':
    main()
