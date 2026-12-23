#!/usr/bin/env python3
"""Build work/mips_tools/oobread - minimal static MIPS32 LE ELF for the X1II.

Why this exists: the Ingenic kernel (2.6.31.3-svn850) uses a custom MTD userspace ABI
(include/mtd/mtd-abi.h in the vendor tree):
  struct mtd_info_user { u8 type; u32 flags; u64 size; u32 erasesize; u32 writesize;
                         u32 oobsize; u32 ecctype; u32 eccsize; }   -> 40 bytes
  struct erase_info_user { u64 start; u64 length; }                -> 16 bytes
  MEMGETINFO = _IOR('M',1,40) = 0x40284d01   (mainline/Debian 32-byte struct: 0x40204d01)
  MEMERASE   = _IOW('M',2,16) = 0x80104d02   (mainline 8-byte struct: 0x80084d02)
MEMREADOOB (0xc00c4d04) and MEMGETBADBLOCK (0x80084d0b) happen to match mainline.
Debian mipsel mtd-utils call the mainline MEMGETINFO first -> ENOTTY on this kernel
(that is why the nanddump smoke test failed on the device).

oobread only needs three ioctls and no libc; it is assembled with keystone and wrapped
in a hand-built static ELF (ET_EXEC, EM_MIPS, e_flags 0x1007, one PT_LOAD at 0x400000).

usage (on the device): oobread <mtdchar dev> <oob_out> <badblock_list_out>
  - queries MEMGETINFO for size/erasesize/writesize/oobsize
  - for every page: MEMREADOOB(start=ofs, length=oobsize) -> writes oobsize bytes
    (exactly the raw 64-byte OOB dump nanddump would put after the 2048 data bytes)
  - at every erase block: MEMGETBADBLOCK(ofs); if bad, writes oobsize bytes 0xFF per
    page for the whole block (like nanddump default) and appends the u64 offset to
    badblock_list_out
exit codes: 0 ok, 1 open/argv error, 2 ioctl/read/write error, 10 bad argc
"""
import os
import struct
import sys

from keystone import Ks, KS_ARCH_MIPS, KS_MODE_MIPS32, KS_MODE_LITTLE_ENDIAN

ASM = r"""
    lw    $t0, 0($sp)
    li    $t1, 4
    beq   $t0, $t1, args_ok
    nop
    li    $a0, 10
    li    $v0, 4001
    syscall
args_ok:
    lw    $a0, 8($sp)
    move  $a1, $zero
    move  $a2, $zero
    li    $v0, 4005
    syscall
    bne   $a3, $zero, fail1
    nop
    move  $s0, $v0
    lw    $a0, 12($sp)
    li    $a1, 0x301   # MIPS: O_WRONLY|O_CREAT|O_TRUNC (O_CREAT=0x100, not 0x40!)
    li    $a2, 0x1a4
    li    $v0, 4005
    syscall
    bne   $a3, $zero, fail1
    nop
    move  $s1, $v0
    lw    $a0, 16($sp)
    li    $a1, 0x301   # MIPS: O_WRONLY|O_CREAT|O_TRUNC (O_CREAT=0x100, not 0x40!)
    li    $a2, 0x1a4
    li    $v0, 4005
    syscall
    bne   $a3, $zero, fail1
    nop
    move  $s6, $v0
    addiu $sp, $sp, -256
    move  $a0, $s0
    li    $a1, 0x40284d01
    addiu $a2, $sp, 64
    li    $v0, 4054
    syscall
    bne   $a3, $zero, fail2
    nop
    lw    $s3, 72($sp)
    lw    $t0, 76($sp)
    bne   $t0, $zero, fail2
    nop
    lw    $s7, 80($sp)
    lw    $s4, 84($sp)
    lw    $s5, 88($sp)
    addiu $t0, $sp, 144
    li    $t1, 0xff
    move  $t2, $s5
fill_ff:
    beq   $t2, $zero, fill_done
    nop
    sb    $t1, 0($t0)
    addiu $t0, $t0, 1
    addiu $t2, $t2, -1
    beq   $zero, $zero, fill_ff
    nop
fill_done:
    move  $s2, $zero
page_loop:
    sltu  $t0, $s2, $s3
    beq   $t0, $zero, all_done
    nop
    addiu $t0, $s7, -1
    and   $t1, $s2, $t0
    bne   $t1, $zero, do_page
    nop
    sw    $s2, 128($sp)
    sw    $zero, 132($sp)
    move  $a0, $s0
    li    $a1, 0x80084d0b
    addiu $a2, $sp, 128
    li    $v0, 4054
    syscall
    bne   $a3, $zero, do_page
    nop
    beq   $v0, $zero, do_page
    nop
    sw    $s2, 128($sp)
    sw    $zero, 132($sp)
    move  $a0, $s6
    addiu $a1, $sp, 128
    li    $a2, 8
    li    $v0, 4004
    syscall
    addiu $t0, $s7, -1
    nor   $t1, $zero, $t0
    and   $t2, $s2, $t1
    addu  $t2, $t2, $s7
    sw    $t2, 216($sp)
bad_loop:
    lw    $t2, 216($sp)
    sltu  $t0, $s2, $t2
    beq   $t0, $zero, page_loop
    nop
    move  $a0, $s1
    addiu $a1, $sp, 144
    move  $a2, $s5
    li    $v0, 4004
    syscall
    bne   $a3, $zero, fail2
    nop
    addu  $s2, $s2, $s4
    beq   $zero, $zero, bad_loop
    nop
do_page:
    sw    $s2, 112($sp)
    sw    $s5, 116($sp)
    sw    $sp, 120($sp)
    move  $a0, $s0
    li    $a1, 0xc00c4d04
    addiu $a2, $sp, 112
    li    $v0, 4054
    syscall
    bne   $a3, $zero, fail2
    nop
    sw    $zero, 208($sp)
wr_oob:
    lw    $t0, 208($sp)
    beq   $t0, $s5, wr_done
    nop
    addu  $a0, $s1, $zero
    addu  $a1, $sp, $t0
    subu  $a2, $s5, $t0
    li    $v0, 4004
    syscall
    bne   $a3, $zero, fail2
    nop
    lw    $t0, 208($sp)
    addu  $t0, $t0, $v0
    sw    $t0, 208($sp)
    beq   $zero, $zero, wr_oob
    nop
wr_done:
    addu  $s2, $s2, $s4
    beq   $zero, $zero, page_loop
    nop
all_done:
    move  $a0, $s1
    li    $v0, 4006
    syscall
    move  $a0, $s6
    li    $v0, 4006
    syscall
    move  $a0, $s0
    li    $v0, 4006
    syscall
    move  $a0, $zero
    li    $v0, 4001
    syscall
fail2:
    li    $a0, 2
    li    $v0, 4001
    syscall
fail1:
    li    $a0, 1
    li    $v0, 4001
    syscall
"""

VADDR = 0x00400000
CODE_OFF = 96
ENTRY = VADDR + CODE_OFF


def build(out_path):
    ks = Ks(KS_ARCH_MIPS, KS_MODE_MIPS32 + KS_MODE_LITTLE_ENDIAN)
    code, cnt = ks.asm(ASM, addr=ENTRY)
    code = bytes(code)
    print('assembled %d instructions, %d bytes at 0x%x' % (cnt, len(code), ENTRY))

    total = CODE_OFF + len(code)
    ehdr = b'\x7fELF\x01\x01\x01' + b'\x00' * 9
    ehdr += struct.pack('<HHIIIIIHHHHHH',
                        2, 8, 1, ENTRY, 52, 0, 0x1007,
                        52, 32, 1, 0, 0, 0)
    phdr = struct.pack('<IIIIIIII', 1, 0, VADDR, VADDR, total, total, 5, 0x1000)
    assert len(ehdr) == 52 and len(phdr) == 32
    blob = ehdr + phdr + b'\x00' * (CODE_OFF - 52 - 32) + code
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, 'wb') as f:
        f.write(blob)
    print('wrote %s (%d bytes)' % (out_path, len(blob)))


if __name__ == '__main__':
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, 'work', 'mips_tools', 'oobread')
    build(out)
