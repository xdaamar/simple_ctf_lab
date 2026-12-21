# Modul 5: Blue Team & Linux Hardening (LKS Kabupaten SMK)

Pada LKS Cyber Security tingkat Kabupaten, sesi **Hardening OS (Linux)** sering memiliki bobot nilai sangat besar. Kamu diminta mengamankan server Ubuntu/Debian yang sengaja dibuat tidak aman.

## 1. Latihan Audit Tanpa Docker (Langsung Jalan di Windows)
Jalankan simulator audit konfigurasi server Linux:
```bash
python 05_hardening/audit_sim.py
```
Periksa 5 file konfigurasi di `05_hardening/server_configs/` dan temukan seluruh celah keamanannya untuk mendapatkan flag **HRD-01 (200 pts)**.

## 2. Latihan Langsung di Container Ubuntu (Jika Docker Desktop Aktif)
```bash
cd 05_hardening
docker compose up -d
docker exec -it lks-hardening-lab bash
```

---

## Cheat Sheet Perintah Wajib Hardening Linux LKS
1. **Cek User & Hak Akses:**
   - Lihat daftar user dengan shell aktif: `grep -E "sh$" /etc/passwd`
   - Kunci akun tidak terpakai: `usermod -L <user>` atau hapus `userdel -r <user>`
   - Cek file sudoers berbahaya (`NOPASSWD: ALL`): `visudo` atau cek `/etc/sudoers.d/`
   - Cek izin file sensitif: `ls -l /etc/shadow /etc/passwd` (seharusnya `/etc/shadow` adalah `640` atau `600`, bukan `777`/`644`)
2. **Amankan SSH (`/etc/ssh/sshd_config`):**
   - `PermitRootLogin no`
   - `PasswordAuthentication no` (jika pakai SSH key) atau pastikan `PermitEmptyPasswords no`
   - `Port 2222` (jika diminta mengganti port default)
   - Restart SSH: `systemctl restart ssh`
3. **Firewall (`UFW`):**
   - `ufw default deny incoming`
   - `ufw default allow outgoing`
   - `ufw allow 22/tcp` (atau port SSH baru)
   - `ufw enable` & `ufw status verbose`
4. **Audit Service, Port & Cron Job:**
   - Cek port terbuka: `ss -tulnp` atau `netstat -tulnp`
   - Matikan service berbahaya (misal telnet/ftp): `systemctl disable --now <service>`
   - Cek cron job mencurigakan: `crontab -l`, `cat /etc/crontab`, `ls -la /etc/cron*`
5. **Log Monitoring:**
   - Cek login gagal SSH: `grep "Failed password" /var/log/auth.log`
