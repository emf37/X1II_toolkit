#!/usr/bin/env bash
# Local simulation of the --mcu-sens card script (no device needed).
# Uses the real device files (x1ii_full/mcusoft.txt, x1ii_full/Config.ini) in a fake root,
# generates the card, rewrites the absolute paths in x1ii_dump.sh, runs it with bash and
# asserts: backups, mcusoft copy/md5, Config.ini rewrite (only MCUUPDATE/SENSITIVITY),
# DONE/verify.txt, re-run guard, insert-into-[OTHERS] edge case, and failure path.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ROOTW="$(cd "$ROOT" && pwd -W 2>/dev/null || echo "$ROOT")"
SIM="$ROOT/work/mcusens_sim"
SIMW="$ROOTW/work/mcusens_sim"
rm -rf "$SIM"; mkdir -p "$SIM"
PY="python"
VER="$ROOT/tools/step85_mcusens_verify.py"

fail=0
ck() { if [ "$2" = "$3" ]; then echo "ok   $1 = $3"; else echo "FAIL $1: expected [$2] got [$3]"; fail=1; fi; }
sz() { wc -c < "$1" | tr -d ' '; }
md5() { md5sum "$1" | { read h _; echo "$h"; }; }

cp "$ROOT/x1ii_full/mcusoft.txt" "$SIM/mcusoft.orig.txt"
cp "$ROOT/x1ii_full/Config.ini" "$SIM/Config.ini.orig"
"$PY" -I -c "
import sys
d=open(r'$SIMW/mcusoft.orig.txt','rb').read()
print('fixture mcusoft.txt', len(d), 'bytes')
"

# fixture: original MCU binary from the txt (same parser as the app)
"$PY" -I -c "
import sys
sys.path.insert(0, r'$ROOTW/tools')
import step85_mcusens_verify as v
s,b,c = v.parse_txt(r'$SIMW/mcusoft.orig.txt')
open(r'$SIMW/mcusoft.orig.bin','wb').write(b)
print('parsed orig bin: start=0x%04x bytes=%d' % (s,len(b)))
"

build_root() {  # $1 = root dir, $2 = Config.ini fixture
  rm -rf "$1"; mkdir -p "$1/usr/pv-project" "$1/mnt/mtdblock7" "$1/tmp"
  cp "$SIM/mcusoft.orig.txt" "$1/usr/pv-project/mcusoft.txt"
  cp "$ROOT/x1ii_full/mcuother.txt" "$1/usr/pv-project/mcuother.txt"
  cp "$2" "$1/mnt/mtdblock7/Config.ini"
}

rewrite_paths() {  # $1 = root, $2 = script in, $3 = script out
  R="$1" IN="$2" OUT="$3" "$PY" -I -c "
import os
s=open(os.environ['IN'],encoding='utf-8').read()
R=os.environ['R']
s=s.replace('/usr/pv-project', R+'/usr/pv-project')
s=s.replace('/mnt/mtdblock7', R+'/mnt/mtdblock7')
s=s.replace('/tmp/x1ii_Config.ini.new', R+'/tmp/x1ii_Config.ini.new')
open(os.environ['OUT'],'w',encoding='utf-8',newline='\n').write(s)
"
}

gen_card() {  # $1 = card dir, rest = extra args
  local c="$1"; shift
  "$PY" -I "$ROOT/tools/x1ii_trojan_card.py" make "$c" --mcu-sens "$@" > "$SIM/gen_$(basename "$c").log" 2>&1 || {
    echo "FAIL card gen $c"; cat "$SIM/gen_$(basename "$c").log"; fail=1; return 1; }
}

# ---------------------------------------------------------------------------------------
echo "== scenario 1: real device Config.ini (SENSITIVITY=1, MCUUPDATE=0), patch low=0x180,8 =="
C1="$SIM/card1"; gen_card "$C1" --low 0x180,8 --target low || exit 1
ck "card sens txt size" 29287 "$(sz "$C1/x1ii_tools/mcusoft.sens.txt")"
ck "card shell syntax" 0 "$(bash -n "$C1/x1ii_dump.sh"; echo $?)"
R1="$SIM/root1"; build_root "$R1" "$SIM/Config.ini.orig"
rewrite_paths "$R1" "$C1/x1ii_dump.sh" "$C1/x1ii_dump.sh.sim"; mv "$C1/x1ii_dump.sh.sim" "$C1/x1ii_dump.sh"
( cd "$C1" && bash ./x1ii_dump.sh ); RC=$?
ck "script exit" 0 "$RC"
ck "DONE" yes "$([ -f "$C1/x1ii_mcusens/DONE" ] && echo yes || echo no)"
ck "no FAILED" no "$([ -f "$C1/x1ii_mcusens/FAILED" ] && echo yes || echo no)"
ck "backup mcusoft = orig" 0 "$(cmp -s "$C1/x1ii_mcusens/backup/mcusoft.orig.txt" "$SIM/mcusoft.orig.txt"; echo $?)"
ck "backup Config.ini = orig" 0 "$(cmp -s "$C1/x1ii_mcusens/backup/Config.ini.orig" "$SIM/Config.ini.orig"; echo $?)"
ck "device mcusoft = card sens txt" 0 "$(cmp -s "$R1/usr/pv-project/mcusoft.txt" "$C1/x1ii_tools/mcusoft.sens.txt"; echo $?)"
ck "device mcusoft md5 = info md5" "$("$PY" -I -c "import re;print([l.split(': ')[1] for l in open(r'$SIMW/card1/x1ii_tools/mcusoft.sens.info.txt') if 'patched mcusoft.txt' in l][0].strip())")" "$(md5 "$R1/usr/pv-project/mcusoft.txt")"
"$PY" -I "$VER" diff "$SIM/mcusoft.orig.bin" "$R1/usr/pv-project/mcusoft.txt" \
    --expect "0x23e=0x8,0x244=0x8,0x24a=0x8,0x250=0x8,0x256=0x80" > "$SIM/diff1.txt" 2>&1
ck "diff only 5 expected bytes" 0 "$?"
"$PY" -I -c "
import struct
b=open(r'$SIMW/root1/usr/pv-project/mcusoft.txt','rb').read()
b=bytes(int(t,16) for ln in b.decode('ascii').splitlines() if not ln.startswith('@') for t in ln.split())
w=struct.unpack_from('<H',b,0x256)[0]
print('patched low threshold word @0x256 = 0x%x (%d)' % (w,w))
raise SystemExit(0 if w==0x180 else 1)
"
ck "patched low threshold == 0x180" 0 "$?"
cat "$SIM/diff1.txt"
"$PY" -I "$VER" frames "$R1/usr/pv-project/mcusoft.txt" > "$SIM/frames1.txt" 2>&1
ck "BSL frames" 0 "$?"
cat "$SIM/frames1.txt"
"$PY" -I "$VER" cfg "$SIM/Config.ini.orig" "$R1/mnt/mtdblock7/Config.ini" --mcuupdate 1 --sensitivity 2 > "$SIM/cfg1.txt" 2>&1
ck "Config.ini only MCUUPDATE/SENSITIVITY changed" 0 "$?"
cat "$SIM/cfg1.txt"
ck "Config.ini lines unchanged" "$(wc -l < "$SIM/Config.ini.orig")" "$(wc -l < "$R1/mnt/mtdblock7/Config.ini")"
ck "verify.txt MCUUPDATE=1" 1 "$(grep -c '^MCUUPDATE=1$' "$C1/x1ii_mcusens/verify.txt")"
ck "verify.txt SENSITIVITY=2" 1 "$(grep -c '^SENSITIVITY=2$' "$C1/x1ii_mcusens/verify.txt")"
ck "backup md5sum.txt has 2 lines" 2 "$(wc -l < "$C1/x1ii_mcusens/backup/md5sum.txt")"

echo "== scenario 1b: re-run must be a no-op (DONE guard) =="
H1="$(md5 "$R1/mnt/mtdblock7/Config.ini")"; H2="$(md5 "$R1/usr/pv-project/mcusoft.txt")"; H3="$(md5 "$C1/x1ii_mcusens/log.txt")"
( cd "$C1" && bash ./x1ii_dump.sh ); RC=$?
ck "re-run exit" 0 "$RC"
ck "re-run Config unchanged" "$H1" "$(md5 "$R1/mnt/mtdblock7/Config.ini")"
ck "re-run mcusoft unchanged" "$H2" "$(md5 "$R1/usr/pv-project/mcusoft.txt")"
ck "re-run log unchanged" "$H3" "$(md5 "$C1/x1ii_mcusens/log.txt")"

# ---------------------------------------------------------------------------------------
echo "== scenario 2: Config.ini without SENSITIVITY + extra section after [OTHERS]; target=mid (pre=3) =="
CFG2="$SIM/Config2.ini"
"$PY" -I -c "
s=open(r'$ROOTW/work/rootfs/usr/pv-project/320x240-Resource/Config/Config.ini',encoding='utf-8').read()
open(r'$SIMW/Config2.ini','w',encoding='utf-8',newline='\n').write(s+'[EXTRA]\nFOO=1\n')
"
C2="$SIM/card2"; gen_card "$C2" --target mid || exit 1
R2="$SIM/root2"; build_root "$R2" "$CFG2"
rewrite_paths "$R2" "$C2/x1ii_dump.sh" "$C2/x1ii_dump.sh.sim"; mv "$C2/x1ii_dump.sh.sim" "$C2/x1ii_dump.sh"
( cd "$C2" && bash ./x1ii_dump.sh ); RC=$?
ck "scenario2 exit" 0 "$RC"
ck "scenario2 DONE" yes "$([ -f "$C2/x1ii_mcusens/DONE" ] && echo yes || echo no)"
"$PY" -I "$VER" cfg "$CFG2" "$R2/mnt/mtdblock7/Config.ini" --mcuupdate 1 --sensitivity 3 > "$SIM/cfg2.txt" 2>&1
ck "scenario2 inserted SENSITIVITY=3 into [OTHERS]" 0 "$?"
cat "$SIM/cfg2.txt"
"$PY" -I -c "
# verify the inserted SENSITIVITY line is physically inside [OTHERS] (before [EXTRA])
sec=None; where=None
for i,l in enumerate(open(r'$SIMW/root2/mnt/mtdblock7/Config.ini')):
    l=l.strip()
    if l.startswith('['): sec=l
    if l=='SENSITIVITY=3': where=sec
print('SENSITIVITY=3 section:', where)
raise SystemExit(0 if where=='[OTHERS]' else 1)
"
ck "scenario2 SENSITIVITY inside [OTHERS] section" 0 "$?"
ck "scenario2 mcusoft unchanged (no patch opts)" 0 "$(cmp -s "$R2/usr/pv-project/mcusoft.txt" "$SIM/mcusoft.orig.txt"; echo $?)"

# ---------------------------------------------------------------------------------------
echo "== scenario 3: missing card payload -> FAILED, device untouched =="
C3="$SIM/card3"; gen_card "$C3" --low 0x180,8 --target low || exit 1
rm -f "$C3/x1ii_tools/mcusoft.sens.txt"
R3="$SIM/root3"; build_root "$R3" "$SIM/Config.ini.orig"
rewrite_paths "$R3" "$C3/x1ii_dump.sh" "$C3/x1ii_dump.sh.sim"; mv "$C3/x1ii_dump.sh.sim" "$C3/x1ii_dump.sh"
( cd "$C3" && bash ./x1ii_dump.sh >/dev/null 2>&1 ); RC=$?
ck "scenario3 non-zero exit" 1 "$([ "$RC" != 0 ] && echo 1 || echo 0)"
ck "scenario3 FAILED marker" yes "$([ -f "$C3/x1ii_mcusens/FAILED" ] && echo yes || echo no)"
ck "scenario3 no DONE" no "$([ -f "$C3/x1ii_mcusens/DONE" ] && echo yes || echo no)"
ck "scenario3 device mcusoft untouched" 0 "$(cmp -s "$R3/usr/pv-project/mcusoft.txt" "$SIM/mcusoft.orig.txt"; echo $?)"
ck "scenario3 Config untouched" 0 "$(cmp -s "$R3/mnt/mtdblock7/Config.ini" "$SIM/Config.ini.orig"; echo $?)"

echo
if [ "$fail" = 0 ]; then echo "MCUSENS LOCAL TESTS PASSED"; else echo "MCUSENS LOCAL TESTS FAILED"; exit 1; fi
