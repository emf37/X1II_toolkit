#!/usr/bin/env python3
"""Emulate work/mips_tools/oobread (MIPS32 LE, raw syscalls) against a fake MTD device to
verify the logic before running it on the real device. Only the instruction subset used by
the assembled tool is implemented (lw/sw/sb/addiu/addu/subu/and/nor/sltu/lui/ori/beq/bne/
syscall + delay slots)."""
import struct, sys

BLOB = open(sys.argv[1] if len(sys.argv) > 1 else 'work/mips_tools/oobread', 'rb').read()
VADDR = 0x400000
CODE_OFF = 96
N = 0x400000

MEMGETINFO = 0x40284d01
MEMREADOOB = 0xc00c4d04
MEMGETBADBLOCK = 0x80084d0b

BLK = 131072
WS = 2048
OOB = 64
SIZE = BLK * 3
BADBLOCKS = {1: True} if '--nobad' not in sys.argv else {}


class Mem:
    def __init__(self):
        self.p = {}

    def _page(self, a):
        a &= 0xffffffff
        pg = a >> 12
        if pg not in self.p:
            self.p[pg] = bytearray(4096)
        return self.p[pg], a & 0xfff

    def rb(self, a):
        pg, o = self._page(a)
        return pg[o]

    def wb(self, a, v):
        pg, o = self._page(a)
        pg[o] = v & 0xff

    def r32(self, a):
        return struct.unpack('<I', bytes(self.rb(a + i) for i in range(4)))[0]

    def w32(self, a, v):
        for i in range(4):
            self.wb(a + i, (v >> (8 * i)) & 0xff)

    def w64(self, a, v):
        for i in range(8):
            self.wb(a + i, (v >> (8 * i)) & 0xff)

    def rstr(self, a):
        b = bytearray()
        while True:
            c = self.rb(a)
            if c == 0:
                break
            b.append(c)
            a += 1
        return b.decode('latin1')


def run(argv, fail_getinfo=False):
    m = Mem()
    for i, b in enumerate(BLOB):
        m.wb(VADDR + i, b)
    # strings
    stra = 0x10000000
    ptrs = []
    for s in argv:
        ptrs.append(stra)
        for ch in s.encode() + b'\x00':
            m.wb(stra, ch)
            stra += 1
    sp = 0x7fff0000
    m.w32(sp, len(argv))
    for i, p in enumerate(ptrs):
        m.w32(sp + 4 + 4 * i, p)
    regs = {i: 0 for i in range(32)}
    regs[29] = sp  # sp
    regs[28] = 0x7ff00000  # gp (not used)
    for i in range(1, 32):
        pass
    # register names indexes
    ZERO, AT, V0, V1, A0, A1, A2, A3, T0, T1, T2, T3, T4, T5, T6, T7, S0, S1, S2, S3, S4, S5, S6, S7, T8, T9, K0, K1, GP, SP, FP, RA = range(32)
    pc = VADDR + CODE_OFF
    delay_target = None
    fds = {}
    out_files = {}
    ioctl_stats = {'getinfo': 0, 'readoob': 0, 'badblock': 0}
    steps = 0
    while True:
        steps += 1
        if steps > 5_000_000:
            return 'timeout', None, None
        w = m.r32(pc)
        cur_pc = pc
        pc += 4
        op = w >> 26
        rs = (w >> 21) & 31
        rt = (w >> 16) & 31
        rd = (w >> 11) & 31
        imm = w & 0xffff
        simm = imm - 0x10000 if imm & 0x8000 else imm
        if op == 0:
            funct = w & 0x3f
            if funct == 0x00:  # sll (nop)
                pass
            elif funct == 0x21:  # addu
                regs[rd] = (regs[rs] + regs[rt]) & 0xffffffff
            elif funct == 0x23:  # subu
                regs[rd] = (regs[rs] - regs[rt]) & 0xffffffff
            elif funct == 0x24:  # and
                regs[rd] = regs[rs] & regs[rt]
            elif funct == 0x25:  # or
                regs[rd] = regs[rs] | regs[rt]
            elif funct == 0x27:  # nor
                regs[rd] = (~(regs[rs] | regs[rt])) & 0xffffffff
            elif funct == 0x2b:  # sltu
                regs[rd] = 1 if (regs[rs] & 0xffffffff) < (regs[rt] & 0xffffffff) else 0
            elif funct == 0x0c:  # syscall
                num = regs[V0]
                a0, a1, a2 = regs[A0], regs[A1], regs[A2]
                err = 0
                res = 0
                if num == 4001:  # exit
                    return ('exit', a0, (out_files, ioctl_stats))
                elif num == 4005:  # open(path, flags, mode)
                    path = m.rstr(a0)
                    fl, md = regs[A1], regs[A2]
                    # MIPS open flags: O_WRONLY=1, O_CREAT=0x100, O_TRUNC=0x200
                    if path == argv[1] and 'dev' not in fds.values():
                        if fl & 3:  # must be O_RDONLY
                            err, res = 1, 22
                        else:
                            fd = 3
                            fds[fd] = 'dev'
                            res = fd
                    elif path == argv[2]:
                        # creating a new file requires O_CREAT|O_WRONLY|O_TRUNC (MIPS values!)
                        if (fl & 0x100) and (fl & 3) == 1 and (fl & 0x200):
                            fd = 4
                            fds[fd] = 'out'
                            out_files[4] = bytearray()
                            res = fd
                        else:
                            err, res = 1, 2  # ENOENT: no O_CREAT -> file does not exist
                    elif path == argv[3]:
                        if (fl & 0x100) and (fl & 3) == 1 and (fl & 0x200):
                            fd = 5
                            fds[fd] = 'bad'
                            out_files[5] = bytearray()
                            res = fd
                        else:
                            err, res = 1, 2
                    else:
                        err = 1
                        res = 2  # ENOENT
                elif num == 4004:  # write
                    if a0 in out_files:
                        data = bytes(m.rb(a1 + i) for i in range(a2))
                        out_files[a0] += data
                        res = a2
                    else:
                        err = 1
                        res = 9
                elif num == 4054:  # ioctl
                    if a0 != 3:
                        err = 1
                        res = 25  # ENOTTY
                    elif a1 == MEMGETINFO:
                        ioctl_stats['getinfo'] += 1
                        if fail_getinfo:
                            err = 1
                            res = 25
                        else:
                            m.w8 = None
                            for i in range(40):
                                m.wb(a2 + i, 0)
                            m.wb(a2 + 0, 4)
                            m.w32(a2 + 4, 0x400)
                            m.w64(a2 + 8, SIZE)
                            m.w32(a2 + 16, BLK)
                            m.w32(a2 + 20, WS)
                            m.w32(a2 + 24, OOB)
                            res = 0
                    elif a1 == MEMGETBADBLOCK:
                        ioctl_stats['badblock'] += 1
                        lo = m.r32(a2)
                        hi = m.r32(a2 + 4)
                        off = lo | (hi << 32)
                        res = 1 if BADBLOCKS.get(off // BLK) else 0
                    elif a1 == MEMREADOOB:
                        ioctl_stats['readoob'] += 1
                        start = m.r32(a2)
                        length = m.r32(a2 + 4)
                        ptr = m.r32(a2 + 8)
                        if length != OOB or (start % WS) != 0:
                            err = 1
                            res = 22
                        else:
                            p = start // WS
                            pat = bytes([(p >> 0) & 0xff, (p >> 8) & 0xff, 0xA5, 0x5A]) + bytes([(p * 7 + i) & 0xff for i in range(OOB - 4)])
                            for i in range(OOB):
                                m.wb(ptr + i, pat[i])
                            m.w32(a2, OOB)  # kernel writes retlen back into start
                            res = 0
                    else:
                        err = 1
                        res = 25
                elif num == 4006:  # close
                    res = 0
                elif num == 4019:  # lseek
                    res = 0
                else:
                    err = 1
                    res = 38
                regs[V0] = res & 0xffffffff
                regs[A3] = 1 if err else 0
            else:
                return ('bad_funct_%x_at_%x' % (funct, cur_pc), None, None)
        elif op == 0x02:  # j
            pc = ((cur_pc + 4) & 0xf0000000) | ((w & 0x3ffffff) << 2)
        elif op == 0x04:  # beq
            if regs[rs] == regs[rt]:
                pc = (cur_pc + 4 + (simm << 2)) & 0xffffffff
        elif op == 0x05:  # bne
            if regs[rs] != regs[rt]:
                pc = (cur_pc + 4 + (simm << 2)) & 0xffffffff
        elif op == 0x09:  # addiu
            regs[rt] = (regs[rs] + simm) & 0xffffffff
        elif op == 0x0c:  # andi
            regs[rt] = regs[rs] & imm
        elif op == 0x0d:  # ori
            regs[rt] = regs[rs] | imm
        elif op == 0x0f:  # lui
            regs[rt] = (imm << 16) & 0xffffffff
        elif op == 0x23:  # lw
            regs[rt] = m.r32((regs[rs] + simm) & 0xffffffff)
        elif op == 0x28:  # sb
            m.wb((regs[rs] + simm) & 0xffffffff, regs[rt])
        elif op == 0x2b:  # sw
            m.w32((regs[rs] + simm) & 0xffffffff, regs[rt])
        else:
            return ('bad_op_%02x_at_%x' % (op, cur_pc), None, None)
        regs[ZERO] = 0


def pattern(p):
    return bytes([(p >> 0) & 0xff, (p >> 8) & 0xff, 0xA5, 0x5A]) + bytes([(p * 7 + i) & 0xff for i in range(OOB - 4)])


def check(tag, argv, nobad=False, fail_getinfo=False):
    global BADBLOCKS
    if nobad:
        BADBLOCKS = {}
    else:
        BADBLOCKS = {1: True}
    r = run(argv, fail_getinfo=fail_getinfo)
    return r


if __name__ == '__main__':
    argv = ['oobread', '/dev/mtd9', '/tmp/x.oob', '/tmp/x.bad']
    # normal case: block 1 is bad
    st, code, (files, stats) = check('normal', argv)
    print('exit', st, code, 'stats', stats)
    assert st == 'exit'
    ok = True
    if code != 0:
        print('FAIL exit code', code)
        ok = False
    out = files[4]
    bad = files[5]
    pages = SIZE // WS
    print('oob bytes', len(out), 'expected', pages * OOB, 'badlist bytes', len(bad))
    if len(out) != pages * OOB:
        print('FAIL oob size')
        ok = False
    else:
        for p in range(pages):
            blk = p // (BLK // WS)
            got = bytes(out[p * OOB:(p + 1) * OOB])
            if blk == 1:
                if got != b'\xff' * OOB:
                    print('FAIL bad block page', p)
                    ok = False
                    break
            else:
                if got != pattern(p):
                    print('FAIL good page', p, got[:8].hex(), pattern(p)[:8].hex())
                    ok = False
                    break
    if bytes(bad) != struct.pack('<Q', BLK * 1):
        print('FAIL badlist', bytes(bad).hex())
        ok = False
    if stats['readoob'] != pages - (BLK // WS):
        print('FAIL readoob count', stats['readoob'])
        ok = False
    if stats['badblock'] != 3:
        print('FAIL badblock count', stats['badblock'])
        ok = False

    # no bad blocks
    st, code, (files, stats) = check('nobad', argv, nobad=True)
    out = files[4]
    if code != 0 or len(out) != pages * OOB or bytes(files[5]) != b'':
        print('FAIL nobad', st, code, len(out), len(files[5]))
        ok = False
    else:
        badp = [p for p in range(pages) if bytes(out[p * OOB:(p + 1) * OOB]) != pattern(p)]
        if badp:
            print('FAIL nobad pattern at', badp[:5])
            ok = False

    # MEMGETINFO fails -> exit 2
    st, code, _ = check('failinfo', argv, fail_getinfo=True)
    if not (st == 'exit' and code == 2):
        print('FAIL failinfo', st, code)
        ok = False

    # wrong argc -> exit 10
    st, code, _ = check('argc', ['oobread'])
    if not (st == 'exit' and code == 10):
        print('FAIL argc', st, code)
        ok = False

    print('EMU TEST', 'PASSED' if ok else 'FAILED')
    sys.exit(0 if ok else 1)
