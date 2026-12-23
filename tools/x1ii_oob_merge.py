#!/usr/bin/env python3
"""x1ii_oob_merge.py - combine an OOB-only dump with the data-only images into nanddump-style
full images.

Input (inside one x1ii_backup directory):
  mtdN.data.img                 from x1ii_trojan_card.py --backup   (2048 bytes per page)
  oob/mtdN.oob.img              from x1ii_trojan_card.py --oob      (64 raw OOB bytes per page)
  oob/mtdN.badblocks.bin        u64 LE block offsets found bad (MEMGETBADBLOCK)
Output:
  mtdN.full.oob.img             data + OOB interleaved: 2112 bytes per page
                                (same layout nanddump writes: 2048 data then 64 OOB)

usage: python tools/x1ii_oob_merge.py <x1ii_backup dir>
"""
import hashlib
import os
import re
import struct
import sys

PAGE = 2048
OOB = 64
FULL = PAGE + OOB


def parse_sysfs(d):
    info = {}
    p = os.path.join(d, 'sys_class_mtd_values.txt')
    if not os.path.isfile(p):
        return info
    with open(p, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            m = re.search(r'mtd(\d+)/(size|erasesize|writesize|oobsize) = (\d+)', line)
            if m:
                info.setdefault(int(m.group(1)), {})[m.group(2)] = int(m.group(3))
    return info


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    d = sys.argv[1]
    oobdir = os.path.join(d, 'oob')
    if not os.path.isdir(oobdir):
        sys.exit('missing OOB directory: %s' % oobdir)
    info = parse_sysfs(d)
    bad_any = False
    for i in range(6):
        data_p = os.path.join(d, 'mtd%d.data.img' % i)
        oob_p = os.path.join(oobdir, 'mtd%d.oob.img' % i)
        if not (os.path.isfile(data_p) and os.path.isfile(oob_p)):
            print('mtd%d: data.img or oob.img missing -> skipped' % i)
            continue
        dsz = os.path.getsize(data_p)
        osz = os.path.getsize(oob_p)
        ok = True
        if dsz % PAGE:
            print('mtd%d: FAIL data.img size %d not a multiple of %d' % (i, dsz, PAGE))
            ok = False
        pages = dsz // PAGE
        if osz != pages * OOB:
            print('mtd%d: FAIL oob.img size %d != pages %d * %d = %d' % (
                i, osz, pages, OOB, pages * OOB))
            ok = False
        pi = info.get(i, {})
        if 'size' in pi and pi['size'] != dsz:
            print('mtd%d: WARNING data.img %d != sysfs size %d' % (i, dsz, pi['size']))
        if 'writesize' in pi and pi['writesize'] != PAGE:
            print('mtd%d: WARNING sysfs writesize %d' % (i, pi['writesize']))
        if 'oobsize' in pi and pi['oobsize'] != OOB:
            print('mtd%d: WARNING sysfs oobsize %d' % (i, pi['oobsize']))
        bads = []
        bb_p = os.path.join(oobdir, 'mtd%d.badblocks.bin' % i)
        if os.path.isfile(bb_p):
            raw = open(bb_p, 'rb').read()
            if len(raw) % 8:
                print('mtd%d: FAIL badblocks.bin size %d not multiple of 8' % (i, len(raw)))
                ok = False
            else:
                bads = list(struct.unpack('<%dQ' % (len(raw) // 8), raw))
        # validate bad block offsets and that their OOB bytes are 0xFF
        er = pi.get('erasesize', 131072)
        with open(oob_p, 'rb') as fo:
            for off in bads:
                if off % er or off >= dsz:
                    print('mtd%d: FAIL bad block offset 0x%x (erasesize %d, size %d)' % (
                        i, off, er, dsz))
                    ok = False
                    continue
                fo.seek((off // PAGE) * OOB)
                if fo.read(OOB) != b'\xff' * OOB:
                    print('mtd%d: WARNING bad block at 0x%x: OOB not all 0xFF' % (i, off))
        if not ok:
            print('mtd%d: skipped due to errors' % i)
            bad_any = True
            continue
        out_p = os.path.join(d, 'mtd%d.full.oob.img' % i)
        h = hashlib.md5()
        chunks = 256
        with open(data_p, 'rb') as fd, open(oob_p, 'rb') as fo, open(out_p, 'wb') as fw:
            done = 0
            while done < pages:
                n = min(chunks, pages - done)
                db = fd.read(n * PAGE)
                ob = fo.read(n * OOB)
                if len(db) != n * PAGE or len(ob) != n * OOB:
                    print('mtd%d: FAIL short read at page %d' % (i, done))
                    ok = False
                    break
                buf = bytearray(n * FULL)
                for k in range(n):
                    buf[k * FULL:k * FULL + PAGE] = db[k * PAGE:(k + 1) * PAGE]
                    buf[k * FULL + PAGE:(k + 1) * FULL] = ob[k * OOB:(k + 1) * OOB]
                fw.write(buf)
                h.update(buf)
                done += n
        if ok:
            print('mtd%d: OK pages=%d full.oob=%d bytes md5=%s badblocks=%d%s' % (
                i, pages, pages * FULL, h.hexdigest(), len(bads),
                (' ' + ','.join('0x%x' % b for b in bads[:8]) + ('...' if len(bads) > 8 else ''))
                if bads else ''))
    return 1 if bad_any else 0


if __name__ == '__main__':
    sys.exit(main())
