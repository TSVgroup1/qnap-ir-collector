# QNAP NAS incident response collector

A free, read-only script that collects forensic evidence from a QNAP NAS after ransomware or data theft, including the questions that matter most for a NAS that holds backups: did anyone read or delete the backups, and who accessed which share.

Built by the [TSV Group](https://tsvgroup.co) incident response team from a real ransomware case. Not affiliated with or endorsed by QNAP Systems.

| | |
|---|---|
| Script | `qnap_ir_collect_v3.sh` |
| Version | 3 |
| SHA-256 | `ae531a94d91a283f029776d62280072c31dc4e8d23a8ef4f49b76f4fcc992f5e` |
| Runs on | QNAP QTS and QuTS hero, as `admin` over SSH |

## What it collects

- System, users, network, processes and persistence (autorun, cron, init).
- **Backup access timeline:** atime, mtime and ctime of every Veeam backup file (`.vbk`, `.vib`, `.vbm`, `.vlb`), plus the data volume mount options, so you know whether atime can be trusted. Backup content is **not** read, so access times are preserved.
- **Samba:** `smb.conf`, live sessions and locked files, and the per-client SMB logs: who accessed which share and file.
- **USB and external devices:** attach history from `dmesg` and the event log.
- FTP, AFP, NFS, WebDAV, rsync and HBS 3 service logs (other ways in or out).
- SSH `authorized_keys`, `sshd` and authentication logs.
- The QuLog connection and event databases, and ClamAV / Malware Remover logs.
- An exfiltration tooling hunt: rclone, cloudflared, chisel, nc, curl, wget and their configs.
- A listing of `@Recycle` (deleted-backup evidence).
- Optional: the content of small files you name in `FLAG_NAMES`, such as a ransom note.
- A SHA-256 manifest of every collected file, plus the archive hash.

## Safety

- Read-only. It does not delete, modify, scan or reboot anything. Safe on a live NAS.
- Only small text, config and log files are read.
- Nothing is sent anywhere.

## How to run

1. SSH to the QNAP as `admin`. At the *Console Management* menu press `Q`, then Enter, to reach the shell.
2. Confirm you are admin: `id`
3. Check the hash and run:
   ```sh
   sha256sum qnap_ir_collect_v3.sh
   sh qnap_ir_collect_v3.sh
   ```
   To copy suspicious files too:
   ```sh
   FLAG_NAMES='README_FOR_DECRYPT.txt
   *.ransomnote' sh qnap_ir_collect_v3.sh
   ```
4. Watch the `== VERIFY ==` line: the count of non-empty files must be above 0.
5. Download the printed `.tgz` and `.sha256` from File Station.

**Do not** reboot, run Malware Remover, or delete HBS jobs before collecting. Each destroys evidence.

## Need help?

If the output shows signs of compromise, or you want a second pair of eyes on it, the [TSV Group](https://tsvgroup.co) incident response team can help: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty. Test it on a non-production system first where you can, and follow your own change process.
