#!/bin/bash
# SPDX-License-Identifier: LGPL-2.1-or-later
# Copyright (C) 2026 Hugo Hurskainen
#
# test_tape_ew.sh — hardware Early-Warning / tape-full test for the 2.0 writer seal.
#
# Shrinks the cartridge with SCSI SET CAPACITY (issued on the -sg node — SG_IO on the
# -nst node needs CAP_SYS_RAWIO) so Early Warning fires quickly, then fills through the
# FUSE mount with 4 GiB incompressible files until ENOSPC and verifies the seal:
#   * the fill stops with a clean ENOSPC
#   * a further write also returns ENOSPC (synchronous seal, not a silent async failure)
#   * every committed file survives unmount+remount — i.e. the MANIFEST was written even
#     though the tape is full (the whole point of the seal)
#   * NO SILENT LOSS: committed - indexed == the number of dropped-file log lines
#   * the first committed file reads back correctly, and tfsck passes on the sealed tape
# Restores full native capacity on exit (SET CAPACITY 0xFFFF).
#
# Files are 4 GiB (shrunk if /tmp cannot hold source + staging within ~80% of free
# space). One shared source file is reused across drives so parallel runs fit in tmpfs.
#
# SKIP (exit 77) unless TAPIR_TEST_DEVICE is a scratch -nst tape, sg_raw/sg_logs/dd/flock
# exist, a -sg node can be derived, and the drive actually reduces capacity via SET
# CAPACITY (a full end-of-tape fill would take hours — too long for make check). Note:
# real drives FLOOR the scaled capacity (observed: LTO-3 ~30 GB, LTO-1 ~8 GB), so the
# fill writes that much — this test can take ~10-15 min.
#
# WARNING: reformats AND rescales the cartridge — SCRATCH cartridges only.

set -u
TT_NAME=ew
. "${TAPIR_TEST_SRCDIR:-.}/test_tape_lib.sh"
tt_require_device
tt_require_tools sg_raw sg_logs dd flock

SGDEV="${DEV/-nst/-sg}"   # SG_IO goes on the -sg node (the -nst node needs CAP_SYS_RAWIO)
[ "$SGDEV" != "$DEV" ] || tt_skip "cannot derive a -sg node from $DEV (use a scsi-*-nst by-id path)"
[ -e "$SGDEV" ] || tt_skip "$SGDEV not present — need the drive's -sg node for SET CAPACITY"

# 4 GiB files, shrunk so source + one staging copy stay within ~80% of free /tmp.
FREE_MIB=$(df -Pm "${TMPDIR:-/tmp}" 2>/dev/null | awk 'NR==2{print $4}')
[ -n "$FREE_MIB" ] || FREE_MIB=0
FILE_MIB=$(( FREE_MIB * 80 / 100 / 2 )); [ "$FILE_MIB" -gt 4096 ] && FILE_MIB=4096
[ "$FILE_MIB" -ge 256 ] || tt_skip "only ${FREE_MIB} MiB free in ${TMPDIR:-/tmp} — too little for the EW fill"

# ── SET CAPACITY helpers (6-byte CDB 0Bh; proportion = value/65535 of native) ──
set_cap(){ local v=$1 hh ll; hh=$(printf '%02x' $(((v>>8)&0xff))); ll=$(printf '%02x' $((v&0xff)))
  mt -f "$DEV" rewind 2>/dev/null                        # SET CAPACITY operates from BOT
  sg_raw -t 900000 "$SGDEV" 0b 00 00 "$hh" "$ll" 00 >/dev/null 2>&1; }
cap_max(){ sg_logs -p 0x31 "$SGDEV" 2>/dev/null | sed -n 's/.*aximum capacity[^0-9]*\([0-9][0-9]*\).*/\1/p' | head -1; }
# Poll the capacity page until it settles (it reads empty for a few seconds after a scale).
cap_settle(){ local m=""; for w in 3 3 4 5 5; do sleep "$w"; m=$(cap_max); [ -n "$m" ] && [ "$m" -gt 0 ] 2>/dev/null && break; done; echo "${m:-0}"; }

CAP_SCALED=0
SRC_SHARED=""
ew_cleanup(){   # unmount, restore full capacity, drop the shared source if last, then lib cleanup
  [ -n "${MNT:-}" ] && mountpoint -q "$MNT" 2>/dev/null && fusermount3 -u "$MNT" 2>/dev/null
  [ -n "$TAPIR_PID" ] && kill -0 "$TAPIR_PID" 2>/dev/null && { sleep 2; kill -9 "$TAPIR_PID" 2>/dev/null; }
  [ "$CAP_SCALED" = 1 ] && { set_cap 65535 && say "restored full capacity"; }
  # Release our shared lock; a non-blocking exclusive lock then succeeds only if no other
  # EW run still holds it — i.e. we are the last, so the shared source can go.
  if [ -n "$SRC_SHARED" ]; then
    flock -u 8 2>/dev/null; exec 8>&- 2>/dev/null
    flock -n -x "$SRC_LOCK" -c "rm -f '$SRC_SHARED' '$SRC_LOCK'" 2>/dev/null
  fi
  tt_cleanup
}

tt_init
trap ew_cleanup EXIT
say "=== test_tape_ew on $DEV (sg=$SGDEV, bf=$BF, ${FILE_MIB}MiB files) ==="

# ── scale down so EW fires quickly; SKIP if the drive won't reduce capacity ──
set_cap 65535 >/dev/null 2>&1                             # start from full to read TRUE native
native=$(cap_settle)
set_cap 1 || tt_skip "drive does not accept SET CAPACITY — skipping (a full fill is too slow for make check)"
CAP_SCALED=1                                             # value=1 = drive minimum (drives floor above it)
scaled=$(cap_settle)
[ "$scaled" -gt 0 ] 2>/dev/null || tt_skip "capacity log page unreadable after SET CAPACITY"
[ "$native" -eq 0 ] || [ "$scaled" -lt "$native" ] || tt_skip "SET CAPACITY did not reduce capacity (${scaled} >= ${native} MiB)"
[ "$scaled" -le 65536 ] || tt_skip "scaled capacity ${scaled} MiB too large for a make-check EW fill"
say "scaled to ${scaled} MiB (~$((scaled/1024)) GB) from native ~$((native/1024)) GB"
res 0 "capacity_scaled" "EW fires near ${scaled} MiB"

# ── one shared incompressible source (reused across parallel drive runs) ──
# fd 8 is a reference-count lock: generate once under an exclusive lock, then hold a
# SHARED lock for the whole run. Cleanup removes the source only when a non-blocking
# EXCLUSIVE lock succeeds — i.e. no other EW run still holds the shared lock.
SRC_SHARED="${TMPDIR:-/tmp}/tapir-ew-src-${FILE_MIB}m.bin"
SRC_LOCK="${TMPDIR:-/tmp}/tapir-ew-src.lock"
exec 8>"$SRC_LOCK"
flock -x 8
want=$((FILE_MIB*1024*1024))
[ -s "$SRC_SHARED" ] && [ "$(stat -c%s "$SRC_SHARED" 2>/dev/null)" = "$want" ] || head -c "$want" /dev/urandom > "$SRC_SHARED"
flock -u 8; flock -s 8            # downgrade to shared for the rest of the run
SRCSHA=$(shaof "$SRC_SHARED")

# ── fresh tape + mount ──
"$BIN/mktapir" "$DEV" --force -m "$BF" >>"$WORK/mktapir.log" 2>&1; res $? "init_force"
mnt_up || { bad "mount" "tapir failed to mount"; tt_finish; }

# ── fill with 4 GiB files until ENOSPC (conv=fsync drains each file, bounding tmpfs) ──
n=0; enospc=0
while : ; do
  if dd if="$SRC_SHARED" of="$MNT/f$(printf %05d "$n")" bs=1M conv=fsync status=none 2>"$WORK/dd.err"; then
    n=$((n+1))
  else
    if grep -qiE 'no space|ENOSPC' "$WORK/dd.err"; then enospc=1
    else say "  unexpected dd error on f$(printf %05d "$n"):"; sed 's/^/    /' "$WORK/dd.err"; fi
    break
  fi
done
res $((1-enospc)) "fill_stops_with_enospc" "$n file(s) (~$((n*FILE_MIB))MiB) committed before ENOSPC"

# ── a further write must also fail synchronously with ENOSPC ──
if dd if="$SRC_SHARED" of="$MNT/after_full" bs=1M count=1 conv=fsync status=none 2>"$WORK/dd2.err"; then pf=1
else grep -qiE 'no space|ENOSPC' "$WORK/dd2.err" && pf=0 || pf=1; fi
res $pf "post_full_write_enospc" "writes after the seal are rejected synchronously"

mnt_down || say "  (writer drain was slow)"
say "committed $n file(s); seal path:"; grep -iE "Early Warning|tape full|sealing|FAILED to write|not written" "$WORK/tapir.log" | tail -5 | sed 's/^/    /'

# ── remount: the manifest must have been written, and the index must be honest ──
mnt_up || { bad "remount" "tapir failed to remount the sealed tape"; tt_finish; }
indexed=$(ls -1 "$MNT" 2>/dev/null | grep -c '^f[0-9]')
drops=$(grep -cE "dropping from index|was not written to tape" "$WORK/tapir.log" 2>/dev/null)
say "remount: committed=$n indexed=$indexed logged-drops=$drops"
# No silent loss: every committed-but-unindexed file must be logged as a drop. drops may
# ALSO count a file dd failed on mid-write (created, partially written, then dropped at
# release) — that's an extra drop, not a committed loss — so the invariant is <=, not ==.
lost=$((n - indexed))
{ [ "$lost" -ge 0 ] && [ "$lost" -le "$drops" ]; } && slr=0 || slr=1
res "$slr" "no_silent_loss" "committed=$n indexed=$indexed: $lost unindexed, all within $drops logged drop(s)"
if [ "$indexed" -gt 0 ]; then
  res $(y "$(shaof "$MNT/f00000")" "$SRCSHA") "committed_content_matches" "f00000 reads back from tape intact"
fi
mnt_down || true

# ── tfsck the sealed tape ──
"$BIN/tfsck" "$DEV" -b "$BF" -m "$BF" >>"$WORK/tfsck.log" 2>&1; res $? "tfsck_sealed_tape"

tt_finish
