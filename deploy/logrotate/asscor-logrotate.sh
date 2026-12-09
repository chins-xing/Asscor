#!/bin/sh
# ASSCOR kernel 鏃ュ織杞浆锛?026-12-10锛屽叧闂?O-5锛?#
# 涓轰粈涔堜笉鐢?logrotate锛歏M910 涓婃病鏈夎鍖咃紝涓旇 VM 鏃犲缃戞棤娉曞畨瑁呫€?# kernel 鐢?systemd 浠?StandardOutput=append:/var/log/asscor-kernel.log 鍚姩锛?# 杩涚▼濮嬬粓鎸佹湁璇ユ枃浠跺彞鏌勶紝鎵€浠ヨ疆杞繀椤?鍏堝鍒躲€佸氨鍦版埅鏂?锛坈opytruncate 璇箟锛夛紝
# 涓嶈兘鐢ㄩ噸鍛藉悕鈥斺€旈噸鍛藉悕鍚庤繘绋嬩細缁х画鍐欐棫 inode銆?#
# 鐢?asscor-logrotate.timer 姣忓皬鏃惰Е鍙戜竴娆★紱瓒呰繃闃堝€兼墠鍔ㄦ墜銆?set -eu

LOG=/var/log/asscor-kernel.log
THRESHOLD=${THRESHOLD:-268435456}   # 256 MiB
KEEP=${KEEP:-5}

[ -f "$LOG" ] || exit 0
size=$(stat -c%s "$LOG" 2>/dev/null || echo 0)
[ "$size" -lt "$THRESHOLD" ] && exit 0

# 鏃х紪鍙锋暣浣撳悗绉?i=$KEEP
while [ "$i" -gt 1 ]; do
  prev=$((i - 1))
  [ -f "$LOG.$prev.gz" ] && mv -f "$LOG.$prev.gz" "$LOG.$i.gz"
  i=$prev
done

cp -f "$LOG" "$LOG.1"
: > "$LOG"                 # 鍘熷湴鎴柇锛屼繚鎸?append 鍙ユ焺鏈夋晥
gzip -f "$LOG.1"

logger -t asscor-logrotate "rotated $LOG (was $size bytes)"
