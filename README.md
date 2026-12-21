# Lab Latihan LKS Cyber Security Tingkat Kabupaten (SMK)

Selamat datang di **Lab Latihan LKS Cyber Security Tingkat Kabupaten**!  
Lab ini disusun khusus untuk siswa SMK berdasarkan riset *writeup*, *challenge dump*, dan kisi-kisi publik LKS Cyber Security tingkat Kabupaten/Kota di Indonesia (seperti Kab. Tulungagung, Jakarta Timur, Samarinda, Banjarnegara, dan Tasikmalaya).

## Ringkasan Riset Pola Soal LKS Kabupaten SMK
Berdasarkan PoC & *writeup* publik yang tersedia, lomba LKS Cyber Security tingkat Kabupaten umumnya berlangsung **4–6 jam** dan menguji dua aspek utama:
1. **Capture The Flag (CTF) - Jeopardy** (format flag `LKS{...}`):
   - **Web Exploitation:** SQL Injection (Login Bypass/Union), IDOR, Path Traversal / LFI, Weak Cookie/Session, File Upload.
   - **Digital Forensics:** Analisis metadata/strings gambar, *file carving* (ZIP di dalam PNG), analisis log & lalu lintas jaringan (HTTP/PCAP).
   - **Cryptography:** Encoding berlapis (Base64/Hex/ROT13), XOR sederhana, Hash Cracking (MD5/SHA1), dan RSA bilangan prima kecil.
   - **Reverse Engineering & Misc:** Analisis logika kode/binary (`strings`, membaca alur validasi).
2. **Hardening Operating System (Blue Team / SysAdmin):**
   - Mengamankan konfigurasi SSH (`/etc/ssh/sshd_config`), `sudoers`, hak akses file (`chmod`/`chown`), firewall (`ufw`/`iptables`), mematikan service berbahaya, dan mencari *cron job* mencurigakan.

---

## Cara Menjalankan Lab
Semua modul utama dibuat menggunakan **Python 3 standar** (tanpa perlu install library tambahan) agar bisa langsung dijalankan di Windows maupun Linux.

### 1. Buka Halaman Index Lab (Rekomendasi Utama!)
Jalankan **Lab Command Center** untuk mengakses semua brief, menyalakan/mematikan engine lab 1/1, download file soal, dan submit flag langsung dari browser:
```bash
python lab_dashboard.py
```
Lalu buka browser ke: `http://127.0.0.1:8000`

*(Opsional)* Jika ingin submit flag lewat terminal CLI:
```bash
python check_flag.py
```

### 2. Daftar Modul Latihan
| No | Modul | Folder | Cara Mulai |
|----|-------|--------|------------|
| 1 | **Web Exploitation** (4 Soal) | `01_web_exploitation/` | `python 01_web_exploitation/app.py` lalu buka `http://127.0.0.1:8080` |
| 2 | **Digital Forensics** (3 Soal) | `02_forensics/` | Buka file soal di `02_forensics/challenges/` |
| 3 | **Cryptography** (4 Soal) | `03_crypto/` | Baca `03_crypto/challenges.txt` |
| 4 | **Reverse Engineering & Misc** (2 Soal) | `04_re_misc/` | Analisis file di `04_re_misc/` |
| 5 | **Linux Hardening & Audit** (Simulator + Docker) | `05_hardening/` | `python 05_hardening/audit_sim.py` atau lihat `hardening_checklist.md` |

---

## Roadmap Persiapan Menuju Awal Januari
- **Hari 1–2:** Kuasai `03_crypto` & `04_re_misc` (target cepat: poin mudah di awal lomba!).
- **Hari 3–4:** Latihan `02_forensics` (biasakan pakai Python, `strings`, `exiftool`, `binwalk`, dan Wireshark).
- **Hari 5–7:** Latihan `01_web_exploitation` (pahami SQLi, IDOR, LFI, dan inspeksi Cookie/Network di DevTools Browser / Burp Suite).
- **Hari 8–10:** Kuasai `05_hardening` (hafalkan perintah `ufw`, `sshd_config`, `chmod`, `ps aux`, `crontab -l`, dan `/etc/passwd`).
- **Simulasi Lomba:** Coba selesaikan seluruh lab ini dalam waktu **3 jam** tanpa melihat petunjuk!
