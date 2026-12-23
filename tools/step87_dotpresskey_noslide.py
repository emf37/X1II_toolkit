#!/usr/bin/env python3
"""Patch FiiO X1 II `fifo-audio-app` so that when 辅助按键 (Config.ini
[OTHERS] DOTPRESSKEY=1) is enabled, the touch-wheel slide events from
/dev/input/event1 (corona-keys, app keys 1/2/64/65) are ignored.

How it works
------------
* input_module::get_key_onboard1() (0x4b5090) is the reader thread for
  /dev/input/event1 (corona-keys = the touch-wheel rotation encoder).
  It maps linux key codes 3/4/13/14 to app keys 1/2/65/64, which the UI
  uses to scroll lists (and to change volume when the volume OSD is up).
* We patch the instruction right after the blocking read() (0x4b50e4,
  `lhu $v1, 0x20($sp)`) to jump to a trampoline placed in the dead
  function CheckUpdate (0x47a5b4, zero xrefs in the binary):
      if (dotpresskey != 0) return 0;   // drain the event, drop the key
      else execute the original lhu and continue.
* MCU /dev/msp430 low-word commands (the actual 辅助按键 press events,
  handled in DealMcuCommand's dotpresskey-gated block) are NOT touched.

Only Python 3 stdlib is needed.

usage:
  python tools/step87_dotpresskey_noslide.py --in <orig fifo-audio-app> --out <patched>
  python tools/step87_dotpresskey_noslide.py --verify <patched>
"""
import argparse
import hashlib
import os
import struct
import sys

# ELF is a fixed-address ET_EXEC (base 0x400000); file_off = vaddr - 0x400000
ELF_BASE = 0x400000
CAVE_VADDR = 0x47A5B4          # CheckUpdate (dead function, 192 bytes, 0 xrefs)
SITE_VADDR = 0x4B50E4          # lhu $v1, 0x20($sp) after read() in get_key_onboard1
CHECK_VADDR = 0x4B50E4 + 4     # original nop after the patched instruction
CONT_VADDR = 0x4B50E8          # li $v0, 1 (original next instruction)
ZERO_RET_VADDR = 0x4B50F4      # move $v0, zero; epilogue
DOTPRESSKEY_ADDR = 0x5CDD01

ORIG_APP_MD5 = 'e3ab7cf0558c23bb136479697f314026'
ORIG_APP_SHA256 = 'f5e926a0488e897a0ad14927ef9ed0cdf090c4349f56614e156d1abd4d8485c4'
ORIG_APP_SIZE = 2652914

# original words
SITE_ORIG = 0x97A30020         # lhu $v1, 0x20($sp)
CAVE_ORIG_PREFIX = bytes.fromhex('16001c3c8c8d9c2721e09903b8ffbd27')

# trampoline (little-endian words), see comments in docstring
TRAMP_WORDS = [
    0x3C02005D,  # lui   $v0, 0x5d
    0x9042DD01,  # lbu   $v0, -0x22ff($v0)     ; v0 = dotpresskey (0x5cdd01)
    0x14400004,  # bne   $v0, $zero, +16      ; -> ZERO_RET (index 7)
    0x00000000,  # nop
    0x97A30020,  # lhu   $v1, 0x20($sp)       ; original instruction
    0x0812D43A,  # j     0x4b50e8             ; continue normally
    0x00000000,  # nop
    0x0812D43D,  # j     0x4b50f4             ; v0=0, restore regs, return
    0x00000000,  # nop
]
SITE_PATCH = 0x0811E96D        # j 0x47a5b4


def foff(va):
    return va - ELF_BASE


def patch(data):
    if len(data) != ORIG_APP_SIZE:
        raise SystemExit('unexpected file size %d (expected %d)' % (len(data), ORIG_APP_SIZE))
    md5 = hashlib.md5(data).hexdigest()
    if md5 != ORIG_APP_MD5:
        raise SystemExit('unexpected md5 %s (expected %s) - already patched or different app?' % (md5, ORIG_APP_MD5))
    b = bytearray(data)
    off_site = foff(SITE_VADDR)
    if struct.unpack_from('<I', b, off_site)[0] != SITE_ORIG:
        raise SystemExit('site instruction mismatch at %#x' % SITE_VADDR)
    off_cave = foff(CAVE_VADDR)
    if b[off_cave:off_cave + len(CAVE_ORIG_PREFIX)] != CAVE_ORIG_PREFIX[:]:
        raise SystemExit('cave is not the expected CheckUpdate code')
    struct.pack_into('<I', b, off_site, SITE_PATCH)
    for i, w in enumerate(TRAMP_WORDS):
        struct.pack_into('<I', b, off_cave + 4 * i, w)
    return bytes(b)


def verify(data):
    ok = True
    off_site = foff(SITE_VADDR)
    off_cave = foff(CAVE_VADDR)
    w = struct.unpack_from('<I', data, off_site)[0]
    if w != SITE_PATCH:
        print('site: %08x != expected %08x' % (w, SITE_PATCH)); ok = False
    for i, exp in enumerate(TRAMP_WORDS):
        w = struct.unpack_from('<I', data, off_cave + 4 * i)[0]
        if w != exp:
            print('cave+%d: %08x != expected %08x' % (4 * i, w, exp)); ok = False
    # sanity: original bytes around site intact
    if struct.unpack_from('<I', data, off_site + 4)[0] != 0x24020001:
        print('next instruction changed unexpectedly'); ok = False
    if struct.unpack_from('<I', data, off_site + 8)[0] != 0x24020001:
        pass
    print('md5:', hashlib.md5(data).hexdigest())
    print('sha256:', hashlib.sha256(data).hexdigest())
    print('verify:', 'OK' if ok else 'FAILED')
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--in', dest='inp')
    ap.add_argument('--out', dest='out')
    ap.add_argument('--verify', dest='verify')
    a = ap.parse_args()
    if a.verify:
        data = open(a.verify, 'rb').read()
        sys.exit(0 if verify(data) else 1)
    if not a.inp or not a.out:
        ap.error('need --in and --out (or --verify)')
    data = open(a.inp, 'rb').read()
    out = patch(data)
    with open(a.out, 'wb') as f:
        f.write(out)
    print('patched:', a.out, len(out), 'bytes')
    print('verify patched:')
    verify(out)


if __name__ == '__main__':
    main()
