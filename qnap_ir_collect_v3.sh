#!/bin/sh
# =============================================================================
#  QNAP FORENSIC COLLECTION  v3  --  TSV Group DFIR (https://tsvgroup.co)
#  Read-only, one-shot, self-contained. Modeled on the Windows-2008 collector:
#  organized subdirs + SHA256 chain-of-custody manifest + VERIFY step.
# =============================================================================
#  READ-ONLY. Does NOT delete/modify/scan/reboot. Safe on the live NAS.
#  Does NOT read the .vbk CONTENT (only stat/metadata) so backup access-times
#  are preserved as evidence. Only small text/config/log files are read.
#
#  v3 ADDS over v2, driven by real ransomware cases:
#    * /Backup ACCESS-TIME timeline  -> did anyone READ the .vbk during the
#      attack? (stat atime/mtime/ctime of every .vbk/.vib/.vbm) + mount-option
#      (noatime/relatime) check so we know if atime is trustworthy
#    * Samba: smb.conf + smbstatus (LIVE sessions & locked files) + per-client
#      access logs (log.smbd / log.<ip>) = the SMB file-access record
#    * USB / external-device attach history (backup copies to USB) via dmesg
#      + event.log + block devices
#    * FTP/AFP/NFS/WebDAV/rsync/HBS3 service logs (alternate access/exfil paths)
#    * SSH authorized_keys + sshd + auth logs (wtmp/lastlog) = remote-access
#    * QuLog conn/event DB (raw + dump attempt) ; ClamAV/Malware-Remover logs
#    * CONTENT of any files you name in FLAG_NAMES (small text files only),
#      plus a listing of @Recycle (deleted-backup evidence)
#    * exfil-tooling hunt (rclone/cloudflared/chisel/nc/curl/wget + configs)
#    * SHA256 manifest of every collected file + the final .tgz hash
#
#  HOW TO RUN
#    1. SSH to the QNAP as 'admin'. At "Console Management" press Q then Enter.
#    2. Confirm shell:  id   (uid=0/admin)
#    3. sh qnap_ir_collect_v3.sh
#    4. Watch the "== VERIFY ==" line -> NON-EMPTY files MUST be > 0.
#    5. Download the printed .tgz + its .sha256 from File Station and send to your IR team.
#  Do NOT reboot / run Malware Remover / delete HBS jobs.
# =============================================================================

# ---- pick the biggest /share data volume for output (NOT /tmp = small ramdisk)
OUTBASE=/share/Public
[ -d /share/Public ] || OUTBASE=$(ls -d /share/CACHEDEV*_DATA 2>/dev/null | head -1)
[ -d "$OUTBASE" ] || OUTBASE=$(ls -d /share/*/ 2>/dev/null | head -1)
[ -d "$OUTBASE" ] || OUTBASE=/tmp
TS=$(date +%Y%m%d_%H%M%S)
HN=$(hostname 2>/dev/null)
W="$OUTBASE/qnap_ir_${HN}_${TS}"
OUT="$W.tgz"
mkdir -p "$W"
for d in system users network processes persistence samba services logs qulog filesystem flagged tooling hashes; do mkdir -p "$W/$d"; done
LOG="$W/_collection.log"

# ---- portable SHA256 (QTS may have sha256sum, openssl, or only md5sum) -------
SHA() { sha256sum "$1" 2>/dev/null || openssl dgst -sha256 "$1" 2>/dev/null || md5sum "$1" 2>/dev/null; }

echo "[*] TSV QNAP collector v3  host=$HN  out=$W" | tee "$LOG"
echo "[*] SANITY -----------------------------------------------------------"
{ echo "## id"; id; echo "## df (need room on $OUTBASE)"; df -h "$OUTBASE" /tmp 2>/dev/null
  echo "## /etc/passwd byte count (must be >0)"; wc -c < /etc/passwd; } 2>&1 | tee -a "$LOG"
echo "----------------------------------------------------------------------"

# ============ SYSTEM ============
echo "[*] system..." | tee -a "$LOG"
{ echo "## uname"; uname -a
  echo "## firmware/version"; cat /etc/version /etc/model.conf 2>/dev/null
  echo "## getsysinfo"; getsysinfo 2>/dev/null
  echo "## date / timezone (for log correlation)"; date; cat /etc/TZ 2>/dev/null; getcfg system "Time Zone" 2>/dev/null
  echo "## uptime"; uptime; } > "$W/system/sysinfo.txt" 2>&1
cat /proc/mounts > "$W/system/proc_mounts.txt" 2>&1
mount            > "$W/system/mount.txt" 2>&1
df -h            > "$W/system/df.txt" 2>&1
blkid            > "$W/system/blkid.txt" 2>&1
# ★ mount-option check: is the data volume noatime/relatime? (does atime work?)
grep -iE 'CACHEDEV|/share|md[0-9]' /proc/mounts > "$W/system/DATA_VOLUME_mount_options.txt" 2>&1
# snapshots (pre-attack state may be preserved)
{ echo "## snapshots"; /sbin/snapshot list 2>/dev/null; getcfg -f /etc/config/snapshot.conf "" 2>/dev/null; ls -la /share/*/.snapshot 2>/dev/null; } > "$W/system/snapshots.txt" 2>&1

# ============ USERS / AUTH ============
echo "[*] users/auth..." | tee -a "$LOG"
cat /etc/passwd > "$W/users/passwd.txt" 2>/dev/null
cat /etc/group  > "$W/users/group.txt"  2>/dev/null
cat /etc/shadow > "$W/users/shadow.txt" 2>/dev/null
cat /etc/config/uLinux.conf > "$W/users/uLinux.conf" 2>/dev/null   # QNAP users/shares
{ echo "## last (login history)"; last -a 2>/dev/null
  echo "## lastlog"; lastlog 2>/dev/null
  echo "## who / w"; who 2>/dev/null; w 2>/dev/null; } > "$W/users/logins.txt" 2>&1
cp /var/log/wtmp "$W/users/wtmp" 2>/dev/null
# SSH keys = remote-access persistence
find / -name authorized_keys 2>/dev/null -exec sh -c 'echo "### $1"; cat "$1"' _ {} \; > "$W/users/ssh_authorized_keys.txt" 2>/dev/null
cat /etc/ssh/sshd_config /etc/config/ssh/sshd_config 2>/dev/null > "$W/users/sshd_config.txt" 2>&1
cat /root/.bash_history > "$W/users/root_bash_history.txt" 2>/dev/null
for h in /share/homes/*/.bash_history /root/.ash_history; do echo "== $h =="; cat "$h" 2>/dev/null; done > "$W/users/user_bash_histories.txt" 2>&1

# ============ NETWORK ============
echo "[*] network..." | tee -a "$LOG"
{ echo "## ifconfig"; ifconfig 2>/dev/null
  echo "## ip addr"; ip addr 2>/dev/null
  echo "## route"; route -n 2>/dev/null; ip route 2>/dev/null
  echo "## arp"; arp -an 2>/dev/null
  echo "## resolv.conf"; cat /etc/resolv.conf 2>/dev/null
  echo "## hosts"; cat /etc/hosts 2>/dev/null; } > "$W/network/config.txt" 2>&1
{ echo "## netstat -anp (all connections + PIDs)"; netstat -anp 2>/dev/null
  echo "## netstat -tlnp (listening)"; netstat -tlnp 2>/dev/null
  echo "## ss -anp"; ss -anp 2>/dev/null
  echo "## lsof -i (network files)"; lsof -i 2>/dev/null; } > "$W/network/connections.txt" 2>&1
{ echo "## iptables-save"; iptables-save 2>/dev/null; iptables -L -n -v 2>/dev/null
  echo "## QuFirewall"; cat /etc/config/qufirewall/*.conf 2>/dev/null; } > "$W/network/firewall.txt" 2>&1

# ============ PROCESSES ============
echo "[*] processes..." | tee -a "$LOG"
{ ps -ef 2>/dev/null || ps -w 2>/dev/null; } > "$W/processes/ps.txt" 2>&1
lsof 2>/dev/null > "$W/processes/lsof_all.txt"
lsof 2>/dev/null | grep -i deleted > "$W/processes/lsof_deleted.txt"   # running-but-deleted binaries
lsmod 2>/dev/null > "$W/processes/lsmod.txt"
ls -la /proc/*/exe 2>/dev/null > "$W/processes/proc_exe_links.txt"

# ============ PERSISTENCE / AUTOSTART ============
echo "[*] persistence..." | tee -a "$LOG"
{ echo "## /etc/config/crontab"; cat /etc/config/crontab 2>/dev/null
  echo "## /etc/crontab"; cat /etc/crontab 2>/dev/null
  echo "## per-user crontabs"; for c in /var/spool/cron/crontabs/*; do echo "== $c =="; cat "$c" 2>/dev/null; done
  echo "## autorun.sh"; cat /tmp/config/autorun.sh /mnt/HDA_ROOT/autorun.sh 2>/dev/null
  echo "## init.d"; ls -la /etc/init.d /etc/rcS.d 2>/dev/null
  echo "## qpkg.conf (installed apps + enable/paths)"; cat /etc/config/qpkg.conf 2>/dev/null; } > "$W/persistence/autostart.txt" 2>&1

# ============ SAMBA / SMB (file-access record) ============
echo "[*] samba (config + LIVE sessions + access logs)..." | tee -a "$LOG"
cat /etc/config/smb.conf /etc/smb.conf 2>/dev/null > "$W/samba/smb.conf" 2>&1
{ echo "## smbstatus -b (sessions)"; smbstatus -b 2>/dev/null
  echo "## smbstatus -L (locked/open files NOW)"; smbstatus -L 2>/dev/null
  echo "## smbstatus -p (smbd processes)"; smbstatus -p 2>/dev/null; } > "$W/samba/smbstatus_LIVE.txt" 2>&1
# per-client + smbd samba logs = who accessed which share/file
for L in /var/log/samba /var/log/samba_audit* /etc/logs/samba* /mnt/HDA_ROOT/.logs/samba*; do
  [ -e "$L" ] && tar cf - "$L" 2>/dev/null | tar xf - -C "$W/samba/" 2>/dev/null
done
cp /var/log/log.smbd /var/log/samba/log.smbd 2>/dev/null "$W/samba/" 2>/dev/null

# ============ SERVICE LOGS (FTP/AFP/NFS/WebDAV/rsync/HBS/AV) ============
echo "[*] service logs..." | tee -a "$LOG"
for L in /var/log/proftpd* /var/log/vsftpd* /var/log/ftp* /etc/logs/ftp* \
         /var/log/afp* /var/log/netatalk* /var/log/nfs* /var/log/webdav* \
         /var/log/rsync* /etc/logs/rsync* /var/log/clamav* /var/log/antivirus* \
         /var/log/malware* /var/log/QcloudSSLCertificate* ; do
  [ -e "$L" ] && cp -a "$L" "$W/services/" 2>/dev/null
done
# HBS3 / Hybrid Backup Sync (the OneDrive/cloud connector + job logs)
HBS=$(find /share -maxdepth 6 -iname '*HybridBackup*' -type d 2>/dev/null | head -30)
for d in $HBS; do tar cf - "$d" 2>/dev/null | tar xf - -C "$W/services/" 2>/dev/null; done
find / -ipath '*CloudConnector*' -name '*.log' 2>/dev/null -exec cp {} "$W/services/" \; 2>/dev/null

# ============ QuLog (connection + event DB = the access record) ============
echo "[*] QuLog (conn/event DB)..." | tee -a "$LOG"
for d in /etc/logs /mnt/HDA_ROOT/.logs /mnt/HDA_ROOT/.config/qulog; do
  [ -e "$d" ] && tar cf - "$d" 2>/dev/null | tar xf - -C "$W/qulog/" 2>/dev/null
done
# ★ the per-file ACCESS DBs (local_access/local_event) are SYMLINKS to
#   /share/<vol>/.qulog -- follow them (tar -h) or they come back 0-byte.
#   This is the SMB/AFP/FTP per-file access record (who read which file).
for d in /share/*/.qulog /share/CACHEDEV*_DATA/.qulog; do
  [ -e "$d" ] && tar cfh - "$d" 2>/dev/null | tar xf - -C "$W/qulog/access_db/" 2>/dev/null
done
mkdir -p "$W/qulog/access_db" 2>/dev/null
for d in /share/*/.qulog /share/CACHEDEV*_DATA/.qulog; do
  [ -e "$d" ] && cp -aL "$d"/*.MYD "$d"/*.MYI "$d"/*.frm "$W/qulog/access_db/" 2>/dev/null
done
# attempt readable dumps if the CLI tools exist (best-effort, read-only)
/usr/sbin/qulog_util --dump 2>/dev/null > "$W/qulog/_qulog_dump.txt" 2>&1
mysql -e "SELECT * FROM qulog.local_conn;" 2>/dev/null > "$W/qulog/_conn_dump.txt" 2>&1

# ============ SYSLOG + KERNEL + USB/DEVICE HISTORY ============
echo "[*] syslog + dmesg + USB/device history..." | tee -a "$LOG"
dmesg > "$W/logs/dmesg.txt" 2>&1                 # USB attach + device events
for L in /var/log/messages* /var/log/syslog* /var/log/kern* /var/log/K_* ; do [ -e "$L" ] && cp -a "$L" "$W/logs/" 2>/dev/null; done
{ echo "## block devices"; ls -la /dev/sd* /dev/disk/by-id 2>/dev/null
  echo "## USB events from dmesg"; dmesg 2>/dev/null | grep -iE 'usb|sd[a-z]|scsi|removable'; } > "$W/logs/usb_device_history.txt" 2>&1

# ============ ★ /Backup ACCESS-TIME TIMELINE (the exfil lever) ============
echo "[*] Backup timeline (metadata only; .vbk content NOT read)..." | tee -a "$LOG"
BK=$(find /share -maxdepth 3 -type d -iname 'Backup' 2>/dev/null | head -5)
echo "Backup dirs: $BK" > "$W/filesystem/_backup_dirs.txt"
for b in $BK; do
  echo "===== $b =====" >> "$W/filesystem/backup_listing.txt"
  ls -laR "$b" >> "$W/filesystem/backup_listing.txt" 2>&1
  # stat each Veeam file: atime shows if it was READ; mtime/ctime when written
  find "$b" -type f \( -iname '*.vbk' -o -iname '*.vib' -o -iname '*.vbm' -o -iname '*.vlb' \) \
      -exec stat -c '%n | size=%s | atime=%x | mtime=%y | ctime=%z' {} \; >> "$W/filesystem/backup_vbk_MACtimes.txt" 2>&1
done
# @Recycle (deleted-backup evidence) - listing only
find /share -maxdepth 4 -iname '@Recycle' -exec ls -laR {} \; 2>/dev/null > "$W/filesystem/recycle_listing.txt"
# PST/OST + recent-change hunt (metadata only)
find /share -type f \( -iname '*.pst' -o -iname '*.ost' \) -exec ls -la {} \; 2>/dev/null > "$W/filesystem/pst_ost_files.txt"
find /share -type f -mtime -14 2>/dev/null | head -30000 > "$W/filesystem/recent_files_14d.txt"

# ============ FLAGGED FILE CONTENTS (small known files) ============
echo "[*] flagged files (content)..." | tee -a "$LOG"
# Name suspicious files here (one name per line, wildcards allowed), e.g. a
# ransom note or a text file the attacker left. Content of matches under 1 MB is copied.
FLAG_NAMES="${FLAG_NAMES:-}"
if [ -n "$FLAG_NAMES" ]; then
  echo "$FLAG_NAMES" | while IFS= read -r fn; do
    [ -n "$fn" ] || continue
    find /share -maxdepth 6 -iname "$fn" -type f -size -1M -exec sh -c 'echo "### $1"; cat "$1"; echo' _ {} \; >> "$W/flagged/flagged_files.txt" 2>/dev/null
  done
else
  echo "FLAG_NAMES empty - no file contents copied (deliberate skip, not a clean result)" > "$W/flagged/flagged_files.txt"
fi

# ============ EXFIL-TOOLING HUNT ============
echo "[*] tooling hunt (rclone/cloudflared/chisel/...)..." | tee -a "$LOG"
find / -type f \( -iname 'rclone*' -o -iname 'cloudflared*' -o -iname 'chisel*' -o -iname 'ngrok*' -o -iname 'mega*' -o -iname 'winscp*' \) 2>/dev/null > "$W/tooling/tool_binaries.txt"
find / -name 'rclone.conf' -exec sh -c 'echo "### $1"; cat "$1"; echo' _ {} \; > "$W/tooling/rclone_confs.txt" 2>/dev/null
for r in $(grep -v '^#' "$W/tooling/tool_binaries.txt" 2>/dev/null); do SHA "$r"; done > "$W/tooling/tool_hashes.txt" 2>/dev/null

echo "Finished collection $(date)" >> "$LOG"

# ============ SHA256 MANIFEST (chain of custody) ============
echo "[*] SHA256 manifest..." | tee -a "$LOG"
( cd "$W" && find . -type f ! -name 'SHA256_manifest.txt' | while read f; do SHA "$f"; done ) > "$W/hashes/SHA256_manifest.txt" 2>/dev/null

# ============ ARCHIVE + VERIFY + QUICK LOOK ============
echo "[*] archiving..." | tee -a "$LOG"
tar czf "$OUT" -C "$OUTBASE" "$(basename "$W")" 2>/dev/null
SHA "$OUT" > "$OUT.sha256" 2>/dev/null

echo ""
echo "== VERIFY ============================================================"
ls -la "$OUT" "$OUT.sha256" 2>/dev/null
TOTAL=$(tar tzf "$OUT" 2>/dev/null | wc -l)
NONEMPTY=$(tar tzvf "$OUT" 2>/dev/null | awk '$3+0>0{c++} END{print c+0}')
echo "files in archive : $TOTAL"
echo "NON-EMPTY files  : $NONEMPTY   <-- MUST be > 0"
echo "SHA256 of tgz    : $(cat "$OUT.sha256" 2>/dev/null)"
echo "====================================================================="
echo ""
echo "== QUICK LOOK (relay to your IR team) =="
echo "--- data-volume mount options (atime usable?) ---"; cat "$W/system/DATA_VOLUME_mount_options.txt" 2>/dev/null
echo "--- LIVE SMB sessions / locked files ---"; cat "$W/samba/smbstatus_LIVE.txt" 2>/dev/null | head -40
echo "--- external (non-10/192/127) connections NOW ---"; grep -iE 'ESTAB|SYN' "$W/network/connections.txt" 2>/dev/null | grep -vE '10\.|192\.168\.|127\.0\.0\.1|::1|0\.0\.0\.0'
echo "--- exfil-tool binaries found ---"; cat "$W/tooling/tool_binaries.txt" 2>/dev/null
echo "--- flagged files ---"; head -c 4000 "$W/flagged/flagged_files.txt" 2>/dev/null
echo ""
echo "DONE: $OUT   (+ $OUT.sha256)"
echo "Download both from File Station -> $(basename "$OUTBASE")  and send to your IR team."
echo "(You may delete the $W folder after the .tgz + .sha256 are sent.)"
