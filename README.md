<div align="center">

# ⚡ SCL ARENA — Simple CTF Lab

**Zero-Dependency Portable CTF & Pentest Training Arena**  
*31 Hands-On Challenges • 6 Cyber Security Categories • Neo-Brutalism Dashboard • 12 Standalone Realistic Web Targets*

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-ZERO-34D399?style=for-the-badge)](https://github.com/xdaamar/simple_ctf_lab)
[![Challenges](https://img.shields.io/badge/Challenges-31_Labs-FFE600?style=for-the-badge&labelColor=111111)](https://github.com/xdaamar/simple_ctf_lab)
[![OWASP](https://img.shields.io/badge/Web-OWASP_Top_10-FF6B6B?style=for-the-badge)](https://owasp.org/www-project-top-ten/)
[![Platform](https://img.shields.io/badge/OS-Windows_%7C_Linux_%7C_Kali-38BDF8?style=for-the-badge)](https://github.com/xdaamar/simple_ctf_lab)

> 🚩 **Flag Format:** Semua tantangan menggunakan format **`SCL{...}`**

</div>

---

## ✨ Fitur Unggulan

- **🎨 Neo-Brutalism Command Center (`lab_dashboard.py`)**  
  Dashboard modern dengan kartu kategori ringkas, halaman khusus tiap kategori & detail misi bergaya CTF sungguhan, serta **Ice/Frozen Lock Overlay** (challenge terkunci di balik efek es buram sebelum engine lab dinyalakan).
- **🌐 12 Target Website Mandiri & Realistis**  
  Setiap tantangan Web Exploitation berdiri sebagai aplikasi web terpisah dengan identitas, layout, dan tema **Light & Dark Mode** yang berbeda (NovaBank, EduGrade, DocuVault, TechGear, NetPulse, VaultKey, WishBoard, CertiGen, LinkSnap, dll.) — **tanpa** navbar lintas-soal!
- **⚡ Pure Python 3 (Zero External Dependencies)**  
  Tidak perlu `pip install`, Docker wajib, atau konfigurasi rumit. Jalan instan di Windows, Linux, dan Kali Linux.
- **🔗 Multi-Engine Independent Networking**  
  Tiap kategori lab berjalan sebagai engine terpisah dengan port sendiri (`:8081`–`:8086`) dan default bind `0.0.0.0`, sehingga kamu bisa menjalankan lab di Host Windows dan menyerang langsung dari VM **Kali Linux**.
- **📚 Lengkap dengan 31 Catatan PoC Edukatif (`poc/`)**  
  Setiap soal disertai penjelasan singkat *kenapa teknik ini dipakai* dan *arti tiap command/flag*.

---

## 🖥️ Preview Tampilan

> *(Tips: Tambahkan screenshot dashboard Neo-Brutalism, Ice Lock, dan target web Anda di folder `assets/` lalu ganti link di bawah ini)*

| Neo-Brutalism Dashboard | Ice / Frozen Lab Lock | Standalone Web Targets |
| :---: | :---: | :---: |
| *Screenshot Home Dashboard* | *Screenshot Frozen Overlay* | *Screenshot NovaBank / VaultKey* |

---

## ⚡ 1-Click Quick Start (Windows & Linux)

### 🪟 Windows (1x Double-Click!)
1. Clone atau download ZIP repository ini:
   ```cmd
   git clone https://github.com/xdaamar/simple_ctf_lab.git
   cd simple_ctf_lab
   ```
2. **Double-click file [`setup_windows.bat`](setup_windows.bat)**  
   Script akan otomatis mengecek Python 3, men-generate aset Forensics & Crypto, menampilkan banner console berwarna, dan membuka browser ke **`http://127.0.0.1:8000`**.

### 🐧 Linux / Kali Linux (1 Perintah!)
```bash
git clone https://github.com/xdaamar/simple_ctf_lab.git
cd simple_ctf_lab
chmod +x setup_linux.sh && ./setup_linux.sh
```

### 🛠️ Menjalankan Manual (Opsional)
```bash
python3 lab_dashboard.py           # Jalankan Dashboard + buka browser otomatis
python3 lab_dashboard.py --no-browser  # Tanpa auto-open browser
python3 check_flag.py              # Mode scoreboard & submit flag via CLI
```

---

## 🎯 Daftar 31 Tantangan (6 Kategori)

| # | Kategori | Port | Jumlah | Materi & Kerentanan yang Dilatih |
| :-: | :--- | :-: | :-: | :--- |
| 1 | **Web Exploitation** (`01_web_exploitation/`) | `:8081` | **12** | SQLi Login Bypass, IDOR, Path Traversal, Weak Cookie Base64, Recon `/robots.txt`, UNION SQLi, OS Command Injection, JWT `alg=none` & Weak Secret, Reflected XSS, SSTI, SSRF, Broken Access Control |
| 2 | **Digital Forensics** (`02_forensics/`) | `:8082` | **6** | PNG Metadata (`tEXt`), File Carving ZIP-in-PNG (`binwalk`), HTTP Access Log Analysis, Corrupted PNG Magic Bytes, PCAP Wireshark/tshark, Raw USB Disk Carving |
| 3 | **Cryptography** (`03_crypto/`) | `:8083` | **7** | Base64 + ROT13, Single-Byte XOR Bruteforce, MD5 Wordlist Cracking, Mini RSA, RSA Small Exponent (`e=3`), RSA Fermat Factorization, RSA Unbalanced (Pollard's Rho) |
| 4 | **Reverse Engineering** (`04_re_misc/`) | `:8084` | **2** | Serial Key Constraint Analysis (`vault_check.py`), Reversing Multi-Step Encoder Logic (`decoder_mystery.py`) |
| 5 | **Linux Hardening** (`05_hardening/`) | `:8085` | **1** | Blue Team Server Audit 1/1 (`sshd_config`, `sudoers`, `crontab`, `ufw`, `/etc/passwd` UID 0) + Optional Docker Lab |
| 6 | **Binary Exploitation (PWN)** (`06_pwn/`) | `:8086` | **3** | Stack Buffer Overflow (Overwrite `is_admin`), 32-bit Integer Overflow, Format String Stack Leak (`%p`/`%s`) |

---

## 🐉 Menyerang dari VM Kali Linux (Host-Only / Bridged)

1. Jalankan **SCL Arena** di Host Windows/Linux Anda.
2. Lihat IP Host yang otomatis terdeteksi di console startup atau di Dashboard (contoh: `192.168.56.1`).
3. Masuk ke kategori lab di Dashboard lalu klik **▶ Start Lab** untuk mencairkan akses.
4. Dari terminal Kali Linux, langsung serang target sesuai port kategori:
   ```bash
   # Web Exploitation (:8081)
   curl -s http://192.168.56.1:8081/robots.txt
   ffuf -u "http://192.168.56.1:8081/profile?id=FUZZ" -w <(seq 1 120) -fr "Data tidak ditemukan"

   # Forensics Artifact (:8082)
   wget http://192.168.56.1:8082/capture_scl.pcap

   # Crypto (:8083), Hardening (:8085), PWN (:8086)
   nc 192.168.56.1 8083
   nc 192.168.56.1 8086
   ```

---

## 📂 Struktur Repository

```text
simple_ctf_lab/
├── lab_dashboard.py        # Neo-Brutalism Command Center + Multi-Engine Manager
├── check_flag.py           # Verifikasi SHA-256 Flag (Format: SCL{...})
├── setup_windows.bat       # 1-Click Setup & Launcher (Windows)
├── setup_linux.sh          # 1-Click Setup & Launcher (Linux/Kali)
├── 01_web_exploitation/    # 12 Standalone Realistic Web Targets (OWASP Top 10)
├── 02_forensics/           # Artifact Generator & HTTP Download Server
├── 03_crypto/              # Crypto Generator, Wordlist & TCP Server
├── 04_re_misc/             # Reverse Engineering Challenges & Server
├── 05_hardening/           # Server Configs, TCP Audit & Optional Docker Lab
├── 06_pwn/                 # C Source Reference & Interactive PWN TCP Server
└── poc/                    # 31 Catatan PoC Ringkas Terkelompok per Kategori
```

---

## ⚠️ Educational Disclaimer

Proyek ini dibuat **khusus untuk tujuan edukasi, latihan CTF, dan pembelajaran keamanan siber secara legal** di lingkungan lokal Anda sendiri. Jangan pernah menguji teknik eksploitasi pada sistem milik pihak lain tanpa izin tertulis.

---

<div align="center">
  Built with ⚡ by <a href="https://github.com/xdaamar"><b>@xdaamar</b></a>
</div>
