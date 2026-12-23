#!/usr/bin/env python3
"""Offline verification helpers for the --mcu-sens card (no device needed).

Sub-commands:
  parse   <mcusoft.txt>                       parse like the app's MSP430BSL_SendData and dump stats
  diff    <orig.bin> <new.txt> --expect ...   verify the txt parses to orig.bin with only the
                                              listed byte changes  (--expect 0x23e=0x8,...)
  frames  <mcusoft.txt>                       simulate the app's 128-byte BSL frame chunking
  cfg     <orig.ini> <new.ini> --mcuupdate N --sensitivity N
                                              verify Config.ini rewrite: only [OTHERS]
                                              MCUUPDATE / SENSITIVITY changed (or inserted);
                                              everything else identical
"""
import sys


def parse_txt(path):
    """Replicates mcu_module::MSP430BSL_SendData's text parser:
    lines of hex byte tokens; a line starting with @ sets the current address."""
    addr = None
    start = None
    out = bytearray()
    counts = []
    for raw in open(path, 'rb').read().decode('ascii').splitlines():
        line = raw.strip()
        if not line:
            continue
        if line[0] == '@':
            addr = int(line[1:], 16)
            if start is None:
                start = addr
            continue
        toks = line.split()
        counts.append(len(toks))
        for t in toks:
            out.append(int(t, 16))
    return start, bytes(out), counts


def cmd_parse(args):
    start, data, counts = parse_txt(args[0])
    print('start=0x%04x  bytes=%d  lines=%d  tokens/line: %s' % (
        start, len(data), len(counts), sorted(set(counts))))
    return 0


def cmd_diff(args):
    orig = open(args[0], 'rb').read()
    start, data, _ = parse_txt(args[1])
    if start != 0xC400:
        print('FAIL start address 0x%x != 0xC400' % start)
        return 1
    if len(data) != len(orig):
        print('FAIL length %d != %d' % (len(data), len(orig)))
        return 1
    diffs = {}
    for i, (a, b) in enumerate(zip(orig, data)):
        if a != b:
            diffs[i] = (a, b)
    exp = {}
    if '--expect' in args:
        s = args[args.index('--expect') + 1]
        for item in s.split(','):
            if not item.strip():
                continue
            k, v = item.split('=')
            exp[int(k, 0)] = int(v, 0)
    ok = True
    if len(diffs) != len(exp):
        print('FAIL diff count %d != expected %d' % (len(diffs), len(exp)))
        ok = False
    for k, v in sorted(exp.items()):
        if k not in diffs:
            print('FAIL expected change at 0x%x missing' % k)
            ok = False
        elif diffs[k][1] != v:
            print('FAIL at 0x%x: got 0x%02x expected 0x%02x' % (k, diffs[k][1], v))
            ok = False
    print('diff bytes (%d): %s' % (len(diffs), ' '.join('0x%x:0x%02x->0x%02x' % (k, a, b)
                                                        for k, (a, b) in sorted(diffs.items()))))
    print('DIFF OK' if ok else 'DIFF FAILED')
    return 0 if ok else 1


def cmd_frames(args):
    start, data, counts = parse_txt(args[0])
    v10 = 0
    pos = 0
    frames = []
    # The app reads a line of <=63 chars per fgets(): each line here is 16 tokens (48 chars)
    for n in counts:
        v10 += n
        if v10 >= 128:
            frames.append((pos, v10))
            pos += v10
            v10 = 0
    if v10 > 0:
        frames.append((pos, v10))
        pos += v10
    print('start=0x%04x total=%d frames=%d last_frame_bytes=%d' % (
        start, pos, len(frames), frames[-1][1]))
    print('every frame <= 128 bytes:', all(l <= 128 for _, l in frames))
    ok = (pos == len(data) and all(l <= 128 for _, l in frames))
    print('FRAMES OK' if ok else 'FRAMES FAILED')
    return 0 if ok else 1


def parse_ini(path):
    secs = {}
    order = []
    cur = None
    for raw in open(path, 'r', encoding='utf-8', errors='replace').read().splitlines():
        line = raw.rstrip('\r')
        st = line.strip()
        if st.startswith('[') and st.endswith(']'):
            cur = st[1:-1]
            if cur not in secs:
                secs[cur] = {}
                order.append(cur)
            continue
        if '=' in line and cur is not None:
            k, v = line.split('=', 1)
            secs[cur][k.strip()] = v.strip()
    return secs, order


def cmd_cfg(args):
    a = parse_ini(args[0])
    b = parse_ini(args[1])
    exp_u = None
    exp_s = None
    if '--mcuupdate' in args:
        exp_u = args[args.index('--mcuupdate') + 1]
    if '--sensitivity' in args:
        exp_s = args[args.index('--sensitivity') + 1]
    ok = True
    if a[1] != b[1]:
        print('sections order changed:', a[1], b[1])
        ok = False
    for sec in a[0]:
        for k, v in a[0][sec].items():
            nv = b[0].get(sec, {}).get(k)
            if sec == 'OTHERS' and k == 'MCUUPDATE' and exp_u is not None:
                if nv != exp_u:
                    print('FAIL OTHERS MCUUPDATE=%r expected %r' % (nv, exp_u)); ok = False
            elif sec == 'OTHERS' and k == 'SENSITIVITY' and exp_s is not None:
                if nv != exp_s:
                    print('FAIL OTHERS SENSITIVITY=%r expected %r' % (nv, exp_s)); ok = False
            elif nv != v:
                print('FAIL other key changed: [%s] %s: %r -> %r' % (sec, k, v, nv)); ok = False
    for k in b[0].get('OTHERS', {}):
        if k not in a[0].get('OTHERS', {}):
            print('note: inserted [OTHERS] %s=%r' % (k, b[0]['OTHERS'][k]))
    if exp_u is not None and b[0].get('OTHERS', {}).get('MCUUPDATE') != exp_u:
        print('FAIL final OTHERS MCUUPDATE=%r' % b[0].get('OTHERS', {}).get('MCUUPDATE')); ok = False
    if exp_s is not None and b[0].get('OTHERS', {}).get('SENSITIVITY') != exp_s:
        print('FAIL final OTHERS SENSITIVITY=%r' % b[0].get('OTHERS', {}).get('SENSITIVITY')); ok = False
    print('CFG OK' if ok else 'CFG FAILED')
    return 0 if ok else 1


def main():
    cmds = {'parse': cmd_parse, 'diff': cmd_diff, 'frames': cmd_frames, 'cfg': cmd_cfg}
    if len(sys.argv) < 3 or sys.argv[1] not in cmds:
        sys.exit(__doc__)
    sys.exit(cmds[sys.argv[1]](sys.argv[2:]))


if __name__ == '__main__':
    main()
