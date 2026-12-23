#!/usr/bin/env python3
"""Build the two TF-card payloads for the "aux-key disables wheel slide" tweak.

Requires the original fifo-audio-app (FW 1.7.2, md5 e3ab7cf0558c23bb136479697f314026),
e.g. extracted from a backup rootfs.tar:
    usr/pv-project/fifo-audio-app
or from the X1II.fw YAFFS2 rootfs image.

Outputs (files are at the ZIP ROOT, so extract directly into the TF card root):
  X1II_dotpress_noslide_payload.zip          install patched app (md5 2b5ddee7...)
  X1II_dotpress_noslide_restore_payload.zip  restore the original app

usage:
  python tools/make_noslide_cards.py --app /path/to/fifo-audio-app [--outdir dist]
"""
import argparse
import hashlib
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import x1ii_trojan_card as tc          # noqa: E402
import step87_dotpresskey_noslide as sp  # noqa: E402

ORIG_MD5 = sp.ORIG_APP_MD5
NEW_MD5 = '2b5ddee7f42691e76ec65a438780b18c'

INSTALL_SCRIPT = r'''#!/bin/sh
# Install patched fifo-audio-app: when DOTPRESSKEY(辅助按键)=1, ignore
# touch-wheel slide events (input1 corona-keys -> keys 1/2/64/65).
D=$(pwd)/x1ii_noslide
if [ -f "$D/DONE" ]; then exit 0; fi
mkdir -p "$D/backup" || exit 1
exec > "$D/log.txt" 2>&1
echo "== X1II noslide install: $(date) =="
gethash() { md5sum "$1" | { read h _; echo "$h"; }; }
SRC=$(pwd)/x1ii_tools/fifo-audio-app.noslide
APP=/usr/pv-project/fifo-audio-app
md5sum "$SRC" "$APP" 2>&1
if [ ! -f "$D/backup/fifo-audio-app.orig" ]; then
  cp "$APP" "$D/backup/fifo-audio-app.orig" || { echo FAIL backup; { echo "FAILED $(date)"; } > "$D/FAILED"; sync; exit 1; }
fi
sync
BM=$(gethash "$D/backup/fifo-audio-app.orig")
SM=$(gethash "$SRC")
AM=$(gethash "$APP")
echo "backup=$BM src=$SM app=$AM"
if [ "$SM" != "__NEW_MD5__" ]; then
  echo "bad source md5"; { echo "FAILED $(date) source md5 $SM"; } > "$D/FAILED"; sync; exit 1
fi
if [ "$AM" = "__NEW_MD5__" ]; then
  echo "already patched"
else
  cp "$SRC" "$APP.noslide.tmp" || { echo FAIL cp; { echo "FAILED $(date)"; } > "$D/FAILED"; sync; exit 1; }
  chmod 755 "$APP.noslide.tmp"
  sync
  mv -f "$APP.noslide.tmp" "$APP" || { echo FAIL mv; { echo "FAILED $(date)"; } > "$D/FAILED"; sync; exit 1; }
  sync
fi
NM=$(gethash "$APP")
echo "new=$NM"
{
  echo "orig_md5=$BM"
  echo "new_md5=$NM"
  echo "expected=__NEW_MD5__"
  date
} > "$D/verify.txt"
if [ "$NM" != "__NEW_MD5__" ]; then
  echo "install verify failed"; { echo "FAILED $(date)"; } > "$D/FAILED"; sync; exit 1
fi
echo "OK - reboot to take effect (restore: cp $D/backup/fifo-audio-app.orig $APP; sync; reboot)"
{ echo "DONE $(date)"; ls -la "$D"; } > "$D/DONE"
sync
'''

RESTORE_SCRIPT = r'''#!/bin/sh
# Restore the original /usr/pv-project/fifo-audio-app (md5 __ORIG_MD5__).
D=$(pwd)/x1ii_noslide_restore
if [ -f "$D/DONE" ]; then exit 0; fi
mkdir -p "$D" || exit 1
exec > "$D/log.txt" 2>&1
echo "== X1II noslide restore: $(date) =="
gethash() { md5sum "$1" | { read h _; echo "$h"; }; }
SRC=$(pwd)/x1ii_tools/fifo-audio-app.orig
APP=/usr/pv-project/fifo-audio-app
SM=$(gethash "$SRC")
AM=$(gethash "$APP")
echo "src=$SM app=$AM"
if [ "$SM" != "__ORIG_MD5__" ]; then
  echo "bad restore source"; { echo "FAILED $(date) source md5 $SM"; } > "$D/FAILED"; sync; exit 1
fi
if [ "$AM" = "__ORIG_MD5__" ]; then
  echo "already original"
else
  cp "$SRC" "$APP.restore.tmp" || { echo FAIL cp; { echo "FAILED $(date)"; } > "$D/FAILED"; sync; exit 1; }
  chmod 755 "$APP.restore.tmp"
  sync
  mv -f "$APP.restore.tmp" "$APP" || { echo FAIL mv; { echo "FAILED $(date)"; } > "$D/FAILED"; sync; exit 1; }
  sync
fi
NM=$(gethash "$APP")
echo "new=$NM"
{
  echo "src_md5=$SM"
  echo "app_md5=$NM"
  echo "expected=__ORIG_MD5__"
  date
} > "$D/verify.txt"
if [ "$NM" != "__ORIG_MD5__" ]; then
  echo "restore verify failed"; { echo "FAILED $(date)"; } > "$D/FAILED"; sync; exit 1
fi
echo "OK - original app restored, reboot required"
{ echo "DONE $(date)"; ls -la "$D"; } > "$D/DONE"
sync
'''


def add_file(z, name, data):
    if isinstance(data, str):
        data = data.encode('utf-8')
    zi = zipfile.ZipInfo(name, date_time=(2026, 12, 23, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    z.writestr(zi, data)


def write_payload(path, app_bytes, app_name, script):
    names = [
        tc.TRIGGER + '.cue',
        tc.TRIGGER + '.flac',
        'x1ii_dump.sh',
        'x1ii_tools/' + app_name,
    ]
    files = [
        b'\xff\xfe' + ('REM X1II noslide\n'.encode('utf-16-le')),
        tc.minimal_flac(),
        script,
        app_bytes,
    ]
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for n, d in zip(names, files):
            add_file(z, n, d)
    h = hashlib.sha256(open(path, 'rb').read()).hexdigest()
    print('wrote %s (%d bytes)' % (path, os.path.getsize(path)))
    print('sha256 %s' % h)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--app', required=True, help='original fifo-audio-app (1.7.2)')
    ap.add_argument('--outdir', default=os.path.join(os.path.dirname(HERE), 'dist'))
    a = ap.parse_args()
    data = open(a.app, 'rb').read()
    md5 = hashlib.md5(data).hexdigest()
    if md5 != ORIG_MD5:
        sys.exit('unexpected app md5 %s (want %s)' % (md5, ORIG_MD5))
    patched = sp.patch(data)
    if hashlib.md5(patched).hexdigest() != NEW_MD5:
        sys.exit('internal error: patched md5 mismatch')
    os.makedirs(a.outdir, exist_ok=True)
    write_payload(os.path.join(a.outdir, 'X1II_dotpress_noslide_payload.zip'),
                  patched, 'fifo-audio-app.noslide',
                  INSTALL_SCRIPT.replace('__NEW_MD5__', NEW_MD5))
    write_payload(os.path.join(a.outdir, 'X1II_dotpress_noslide_restore_payload.zip'),
                  data, 'fifo-audio-app.orig',
                  RESTORE_SCRIPT.replace('__ORIG_MD5__', ORIG_MD5))


if __name__ == '__main__':
    main()
