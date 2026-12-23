#!/usr/bin/env python3
"""x1ii_backup_verify.py - PC-side sanity check for a dump made by
`x1ii_trojan_card.py make <card> --backup` (the device's x1ii_backup/ directory).

usage: python x1ii_backup_verify.py <x1ii_backup_dir>

Checks (read-only):
  * md5sum.txt lines against the files on disk
  * mtdN.full.oob.img size == partition_size/writesize * (writesize + oobsize)
  * mtdN.data.img size      == partition_size
  * mtd3/mtd5 logical.oob   == multiple of (writesize + oobsize); good-block count
  * all-0xFF blocks (erased or bad) per partition; trade-off vs logical size
  * known magics: X-Boot 'X-BOOT!!' anywhere in mtd0 (page index reported),
    uImage 0x27051956 at the start of mtd1 / mtd2
  * first-page OOB of mtd3.logical / mtd5.logical (YAFFS2 tags region) printed as hex
Exit code 1 on size / md5 mismatches, 0 otherwise.
"""
import hashlib, os, re, sys


def read_text(p):
    try:
        with open(p, 'r', encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return ''


def parse_mtd_info(d):
    """partition sizes & geometry from sys_class_mtd_values.txt / proc_mtd.txt"""
    info = {}
    for line in read_text(os.path.join(d, 'sys_class_mtd_values.txt')).splitlines():
        m = re.search(r'mtd(\d+)/(name|size|offset|erasesize|writesize|oobsize|flags) = (.*)$', line)
        if m:
            i = int(m.group(1))
            k, v = m.group(2), m.group(3).strip()
            info.setdefault(i, {})
            if k in ('size', 'offset', 'erasesize', 'writesize', 'oobsize'):
                try:
                    info[i][k] = int(v, 0)
                except ValueError:
                    pass
            else:
                info[i][k] = v
    for line in read_text(os.path.join(d, 'proc_mtd.txt')).splitlines():
        m = re.match(r'\s*mtd(\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"(.*)"', line)
        if m:
            i = int(m.group(1))
            info.setdefault(i, {})
            info[i].setdefault('size', int(m.group(2), 16))
            info[i].setdefault('erasesize', int(m.group(3), 16))
            info[i].setdefault('name', m.group(4))
    for i in info:
        info[i].setdefault('writesize', 2048)
        info[i].setdefault('oobsize', 64)
        info[i].setdefault('erasesize', 131072)
        info[i].setdefault('name', '')
    return info


def md5_file(p):
    h = hashlib.md5()
    with open(p, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    d = sys.argv[1]
    if not os.path.isdir(d):
        sys.exit('not a directory: %s' % d)
    bad = 0
    info = parse_mtd_info(d)
    print('== MD5 ==')
    md5list = read_text(os.path.join(d, 'md5sum.txt')).splitlines()
    nok = nmis = nmiss = 0
    for line in md5list:
        m = re.match(r'^([0-9a-fA-F]{32})\s+\*?(.+?)\s*$', line)
        if not m:
            continue
        h, name = m.group(1).lower(), m.group(2)
        p = os.path.join(d, name)
        if not os.path.isfile(p):
            print('  MISSING %s' % name)
            nmiss += 1
            bad = 1
            continue
        got = md5_file(p)
        if got != h:
            print('  MISMATCH %s (expected %s got %s)' % (name, h, got))
            nmis += 1
            bad = 1
        else:
            nok += 1
    print('  %d ok, %d mismatch, %d missing' % (nok, nmis, nmiss))
    if not md5list:
        print('  WARNING: no md5sum.txt')

    print('== raw images ==')
    for i in sorted(info):
        pi = info[i]
        ws, oo, es, size = pi['writesize'], pi['oobsize'], pi['erasesize'], pi.get('size', 0)
        print('mtd%d "%s" size=%d writesize=%d oobsize=%d erasesize=%d' % (i, pi.get('name', ''), size, ws, oo, es))
        full = os.path.join(d, 'mtd%d.full.oob.img' % i)
        if os.path.isfile(full):
            exp = (size // ws) * (ws + oo) if ws else 0
            got = os.path.getsize(full)
            st = 'OK' if got == exp else 'FAIL'
            print('  full.oob.img  %12d bytes  expected %12d  %s' % (got, exp, st))
            if got != exp:
                bad = 1
            if got and got % (ws + oo) == 0:
                pages = got // (ws + oo)
                ppb = es // ws if ws else 0
                ff = b'\xff' * (ws + oo)
                ffblk = []
                with open(full, 'rb') as f:
                    for b in range(pages // ppb if ppb else 0):
                        blk = f.read(ppb * (ws + oo))
                        if len(blk) == ppb * (ws + oo) and blk == ff * ppb:
                            ffblk.append(b)
                print('  blocks all 0xFF: %d %s' % (len(ffblk), ffblk[:32]))
        else:
            print('  full.oob.img  missing')
        data = os.path.join(d, 'mtd%d.data.img' % i)
        if os.path.isfile(data):
            got = os.path.getsize(data)
            st = 'OK' if got == size else 'FAIL'
            print('  data.img      %12d bytes  expected %12d  %s' % (got, size, st))
            if got != size:
                bad = 1
        logical = os.path.join(d, 'mtd%d.logical.oob.img' % i)
        if os.path.isfile(logical):
            got = os.path.getsize(logical)
            ppb = es // ws if ws else 0
            blkbytes = ppb * (ws + oo)
            gb = got // blkbytes if blkbytes else 0
            rem = got % blkbytes if blkbytes else 0
            print('  logical.oob   %12d bytes  = %d good blocks%s' % (
                got, gb, '' if rem == 0 else ' (+%d stray bytes!)' % rem))
            if rem:
                bad = 1
            # YAFFS2 tags of the first page: first bytes of the 64-byte OOB
            if got >= ws + oo:
                with open(logical, 'rb') as f:
                    f.seek(ws)
                    print('  first page OOB: %s' % f.read(oo).hex())

    print('== magics ==')
    m0 = os.path.join(d, 'mtd0.full.oob.img')
    if os.path.isfile(m0):
        ws, oo = 2048, 64
        if 0 in info:
            ws, oo = info[0]['writesize'], info[0]['oobsize']
        stride = ws + oo
        with open(m0, 'rb') as f:
            blob = f.read()
        off = blob.find(b'X-BOOT!!')
        if off < 0:
            print('  mtd0: X-BOOT!! NOT FOUND')
        else:
            print('  mtd0: X-BOOT!! at file offset 0x%x = page %d (flash 0x%x), data offset 0x%x' % (
                off, off // stride, off // stride * ws, off % stride))
    for i in (1, 2):
        p = os.path.join(d, 'mtd%d.full.oob.img' % i)
        if os.path.isfile(p):
            with open(p, 'rb') as f:
                head = f.read(64)
            ok = head[:4] in (b'\x27\x05\x19\x56', b'\x56\x19\x05\x27')
            print('  mtd%d: first 16 bytes %s  uImage magic: %s' % (i, head[:16].hex(), 'YES' if ok else 'no'))
    print('RESULT:', 'FAIL' if bad else 'OK')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
