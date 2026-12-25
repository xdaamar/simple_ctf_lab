#!/usr/bin/env python3
"""
SCL Arena — Simple CTF Lab Command Center (Neo-Brutalism Edition)
Zero external dependencies (Pure Python 3).
Author: @xdaamar | https://github.com/xdaamar/simple_ctf_lab
"""

import argparse
import atexit
import html
import os
import socket
import socketserver
import subprocess
import sys
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import check_flag

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOST = "0.0.0.0"
PORT = 8000

AUDIT_QUESTIONS = [
    ("q1", "permitrootlogin", "1. [sshd_config] Setting apa yang harus diubah ke 'no' agar root tidak bisa login SSH langsung?"),
    ("q2", "magang", "2. [sudoers] Nama user yang memiliki akses berbahaya 'NOPASSWD: ALL'?"),
    ("q3", "hidden_backup.sh", "3. [crontab] Nama file script mencurigakan di /tmp yang jalan tiap menit?"),
    ("q4", "telnet", "4. [ufw_status.txt] Service plaintext berbahaya yang terbuka di port 23?"),
    ("q5", "backdoor_svc", "5. [passwd_info.txt] Nama user mencurigakan dengan UID 0 (setara root)?"),
]

AUDIT_STATE = {qkey: {"val": "", "ok": None} for qkey, _, _ in AUDIT_QUESTIONS}


def reset_audit_state():
    for qkey in AUDIT_STATE:
        AUDIT_STATE[qkey] = {"val": "", "ok": None}


MODULES = {
    "web": {
        "title": "Web Exploitation",
        "short": "OWASP Top 10 & Web Apps",
        "accent": "#FF6B6B",
        "icon": "fi-br-globe",
        "story": (
            "Tim Red Team menerima laporan bahwa 12 layanan web milik klien korporat memiliki "
            "berbagai celah keamanan kritis—mulai dari SQL Injection, IDOR, JWT bypass, hingga SSRF. "
            "Nyalakan Web Target Engine untuk meluncurkan ke-12 situs mandiri dan kumpulkan semua flag SCL{...}."
        ),
        "cids": ["WEB-01", "WEB-02", "WEB-03", "WEB-04", "WEB-05", "WEB-06", "WEB-07", "WEB-08", "WEB-09", "WEB-10", "WEB-11", "WEB-12"],
    },
    "forensics": {
        "title": "Digital Forensics",
        "short": "Metadata, PCAP & Carving",
        "accent": "#38BDF8",
        "icon": "fi-br-search",
        "story": (
            "Setelah insiden kebocoran data, tim Incident Response berhasil menyita 6 barang bukti digital: "
            "gambar PNG, file log server, rekaman paket PCAP, hingga raw disk image. "
            "Aktifkan Artifact Server untuk mengunduh barang bukti dan temukan jejak flag yang tersembunyi."
        ),
        "cids": ["FOR-01", "FOR-02", "FOR-03", "FOR-04", "FOR-05", "FOR-06"],
    },
    "crypto": {
        "title": "Cryptography",
        "short": "Encoding, XOR, MD5 & RSA",
        "accent": "#FFE600",
        "icon": "fi-br-key",
        "story": (
            "Kami mencegat 7 pesan terenkripsi yang dikirim oleh kelompok penyerang menggunakan "
            "encoding berlapis, XOR, hash MD5 lemah, dan implementasi RSA yang cacat (n kecil, e=3, Fermat, Pollard's Rho). "
            "Aktifkan Crypto TCP Service untuk mengambil soal via netcat atau langsung dari panel."
        ),
        "cids": ["CRY-01", "CRY-02", "CRY-03", "CRY-04", "CRY-05", "CRY-06", "CRY-07"],
    },
    "re": {
        "title": "Reverse Engineering",
        "short": "Logic & Obfuscation Analysis",
        "accent": "#C084FC",
        "icon": "fi-br-settings",
        "story": (
            "Dua program misterius ditemukan di workstation tersangka: sebuah validator serial key "
            "dan sebuah skrip encoder berantai. Nyalakan server untuk mengunduh file dan bongkar logika "
            "program dari belakang ke depan untuk memulihkan flag aslinya."
        ),
        "cids": ["REV-01", "REV-02"],
    },
    "hardening": {
        "title": "Linux Hardening",
        "short": "Blue Team & Server Audit",
        "accent": "#34D399",
        "icon": "fi-br-shield-check",
        "story": (
            "Sebuah server produksi Linux diduga memiliki miskonfigurasi fatal dan backdoor tersembunyi. "
            "Sebagai Blue Team Analyst, aktifkan Audit Service lalu periksa 5 file konfigurasi sistem "
            "untuk menemukan seluruh celah keamanan."
        ),
        "cids": ["HRD-01"],
    },
    "pwn": {
        "title": "Binary Exploitation",
        "short": "BOF, Int Overflow & Format String",
        "accent": "#FB923C",
        "icon": "fi-br-bug",
        "story": (
            "Tiga layanan legacy C masih berjalan di jaringan internal tanpa proteksi memori modern. "
            "Pelajari source code C yang bocor, nyalakan PWN TCP Service, lalu eksploitasi stack buffer, "
            "integer 32-bit, dan format string via netcat atau pwntools."
        ),
        "cids": ["PWN-01", "PWN-02", "PWN-03"],
    },
}

ENGINES = {
    "web": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "01_web_exploitation", "app.py"),
        "host": "0.0.0.0",
        "port": 8081,
        "proto": "http",
        "label": "Web Targets Engine",
        "kali_hint": "curl / sqlmap / browser -> http://{ip}:{port}",
    },
    "forensics": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "02_forensics", "server.py"),
        "host": "0.0.0.0",
        "port": 8082,
        "proto": "http",
        "label": "Forensics Artifact Server",
        "kali_hint": "wget http://{ip}:{port}/bukti_foto.png",
    },
    "crypto": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "03_crypto", "server.py"),
        "host": "0.0.0.0",
        "port": 8083,
        "proto": "tcp",
        "label": "Crypto TCP Service",
        "kali_hint": "nc {ip} {port}",
    },
    "re": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "04_re_misc", "server.py"),
        "host": "0.0.0.0",
        "port": 8084,
        "proto": "http",
        "label": "Reverse Artifact Server",
        "kali_hint": "wget http://{ip}:{port}/vault_check.py",
    },
    "hardening": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "05_hardening", "server.py"),
        "host": "0.0.0.0",
        "port": 8085,
        "proto": "tcp",
        "label": "Hardening Audit TCP Service",
        "kali_hint": "nc {ip} {port}",
    },
    "pwn": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "06_pwn", "server.py"),
        "host": "0.0.0.0",
        "port": 8086,
        "proto": "tcp",
        "label": "PWN Binary TCP Service",
        "kali_hint": "nc {ip} {port}",
    },
}

CHALLENGE_META = {
    "WEB-01": {
        "module": "web", "diff": "EASY", "path": "/login", "site": "NovaBank Corporate Portal",
        "teaser": "Bypass autentikasi admin pada portal perbankan korporat.",
        "story": "NovaBank masih menggunakan sistem login SQL legacy v1.4 untuk gerbang internalnya. Tanpa mengetahui password admin yang asli, bisakah kamu menerobos masuk menggunakan celah SQL Injection?",
    },
    "WEB-02": {
        "module": "web", "diff": "EASY", "path": "/profile?id=1", "site": "EduGrade Academic Cloud",
        "teaser": "Eksploitasi celah IDOR untuk menemukan profil rahasia staf.",
        "story": "Portal akademik EduGrade menampilkan data rapor siswa berdasarkan angka ID di URL (?id=1). Tidak ada pengecekan hak akses di server—temukan ID milik akun rahasia juri!",
    },
    "WEB-03": {
        "module": "web", "diff": "MEDIUM", "path": "/view?file=pengumuman.txt", "site": "DocuVault Cloud Drive",
        "teaser": "Keluar dari folder publik untuk membaca secret_flag.txt.",
        "story": "DocuVault menyediakan fitur preview file yang membaca dokumen dari folder public_docs/. Informasi intelijen menyebut file secret_flag.txt berada satu tingkat di atas folder tersebut.",
    },
    "WEB-04": {
        "module": "web", "diff": "MEDIUM", "path": "/panel", "site": "StaffOS Intranet Hub",
        "teaser": "Manipulasi session cookie Base64 untuk naik level ke admin.",
        "story": "Panel pengurus StaffOS menentukan hak akses hanya berdasarkan cookie 'role' di browser. Periksa cara encoding cookie tersebut dan ubah identitasmu menjadi admin.",
    },
    "WEB-05": {
        "module": "web", "diff": "EASY", "path": "/web05", "site": "PixelCraft Digital Studio",
        "teaser": "Recon konfigurasi crawler untuk menemukan file backup bocor.",
        "story": "Developer PixelCraft terburu-buru saat deploy situs agensi barunya dan lupa menghapus file catatan backup. Lakukan recon awal (cek source & /robots.txt) untuk menemukan lokasi file backup tersebut.",
    },
    "WEB-06": {
        "module": "web", "diff": "MEDIUM", "path": "/search?q=Mikrotik", "site": "TechGear Warehouse",
        "teaser": "Gunakan UNION SELECT untuk mengekstrak isi tabel secrets.",
        "story": "Fitur pencarian stok gudang TechGear meneruskan query pencarian langsung ke SQLite (3 kolom). Enumerasi tabel sistem sqlite_master dan tarik flag dari tabel rahasia.",
    },
    "WEB-07": {
        "module": "web", "diff": "MEDIUM", "path": "/ping?host=127.0.0.1", "site": "NetPulse NOC Monitor",
        "teaser": "Suntikkan perintah OS pada utilitas ping jaringan.",
        "story": "Tim NOC menggunakan NetPulse untuk mengecek latensi server. Sayangnya parameter ?host= diteruskan ke shell tanpa sanitasi operator (; , && , |). Baca file flag.txt di server!",
    },
    "WEB-08": {
        "module": "web", "diff": "HARD", "path": "/jwt", "site": "VaultKey API Gateway",
        "teaser": "Palsukan token JWT agar role berubah menjadi admin.",
        "story": "VaultKey menggunakan JSON Web Token (JWT) untuk autentikasi API. Analisa struktur token yang diberikan—uji kelemahan header alg='none' atau crack secret HS256-nya.",
    },
    "WEB-09": {
        "module": "web", "diff": "EASY", "path": "/xss?name=Siswa", "site": "WishBoard Greeting Studio",
        "teaser": "Eksekusi payload JavaScript melalui celah Reflected XSS.",
        "story": "Aplikasi pembuat kartu ucapan WishBoard menampilkan input nama langsung ke halaman HTML tanpa sanitasi. Suntikkan payload XSS yang valid agar Admin Bot Simulator merilis flag.",
    },
    "WEB-10": {
        "module": "web", "diff": "MEDIUM", "path": "/ssti?name=SCL", "site": "CertiGen Official Certificate",
        "teaser": "Manfaatkan Server-Side Template Injection untuk baca config.",
        "story": "Generator sertifikat CertiGen mengevaluasi input nama di dalam sintaks template {{ ... }}. Uji dengan ekspresi matematika lalu akses variabel konfigurasi server.",
    },
    "WEB-11": {
        "module": "web", "diff": "MEDIUM", "path": "/fetch?url=http://example.com", "site": "LinkSnap URL Previewer",
        "teaser": "Paksa server mengakses /internal_admin lewat celah SSRF.",
        "story": "Endpoint /internal_admin memblokir semua koneksi dari luar (403 Forbidden). Gunakan fitur URL previewer LinkSnap agar server melakukan request ke dirinya sendiri (127.0.0.1).",
    },
    "WEB-12": {
        "module": "web", "diff": "MEDIUM", "path": "/admin_api", "site": "CoreGate Edge API",
        "teaser": "Bypass 403 Forbidden via spoof header IP atau HTTP method.",
        "story": "CoreGate Edge Proxy memblokir request GET ke /admin_api dari IP publik. Uji apakah proxy mempercayai header X-Forwarded-For: 127.0.0.1 atau lupa membatasi method POST.",
    },
    "FOR-01": {
        "module": "forensics", "diff": "EASY", "download": "/download?file=02_forensics/challenges/banner_scl.png",
        "teaser": "Periksa metadata/chunk tEXt pada gambar banner_scl.png.",
        "story": "Sebuah gambar banner resmi disita dari server internal. Tampaknya normal saat dibuka, tetapi ada teks rahasia yang disisipkan pada metadata PNG. Gunakan strings atau exiftool!",
    },
    "FOR-02": {
        "module": "forensics", "diff": "MEDIUM", "download": "/download?file=02_forensics/challenges/bukti_foto.png",
        "teaser": "Ekstrak arsip ZIP yang ditempelkan di belakang PNG.",
        "story": "Ukuran file bukti_foto.png terasa janggal untuk gambar sekecil itu. Lakukan file carving menggunakan binwalk -e atau foremost untuk mengeluarkan arsip ZIP di dalamnya.",
    },
    "FOR-03": {
        "module": "forensics", "diff": "MEDIUM", "download": "/download?file=02_forensics/challenges/auth_traffic.log",
        "teaser": "Temukan kredensial & payload ter-encode di access log HTTP.",
        "story": "Server lama masih melayani trafik HTTP tanpa enkripsi TLS. Telusuri auth_traffic.log untuk menemukan request mencurigakan dan decode payload-nya.",
    },
    "FOR-04": {
        "module": "forensics", "diff": "MEDIUM", "download": "/download?file=02_forensics/challenges/broken_logo.png",
        "teaser": "Perbaiki magic bytes PNG yang sengaja dirusak (XXXX).",
        "story": "File broken_logo.png tidak bisa dibuka di image viewer karena 4 byte header pertamanya rusak. Periksa dengan xxd/strings atau perbaiki magic bytes-nya kembali ke 89 50 4E 47.",
    },
    "FOR-05": {
        "module": "forensics", "diff": "MEDIUM", "download": "/download?file=02_forensics/challenges/capture_scl.pcap",
        "teaser": "Analisis rekaman paket jaringan PCAP pakai Wireshark/tshark.",
        "story": "Sensor jaringan berhasil merekam satu sesi komunikasi HTTP plaintext dalam capture_scl.pcap. Buka dengan Wireshark atau tshark -r capture_scl.pcap -Y http untuk melihat flag.",
    },
    "FOR-06": {
        "module": "forensics", "diff": "HARD", "download": "/download?file=02_forensics/challenges/usb_image.raw",
        "teaser": "Lakukan file carving pada raw image flashdisk USB.",
        "story": "Tersangka menghapus file gambar dari flashdisk sebelum disita. Lakukan carving pada dump biner usb_image.raw menggunakan binwalk -e untuk menyelamatkan file PNG tersembunyi.",
    },
    "CRY-01": {
        "module": "crypto", "diff": "EASY",
        "teaser": "Decode pesan encoding berlapis Base64 dan ROT13.",
        "story": "Pesan pertama yang kami cegat menggunakan dua lapis encoding klasik (ROT13 lalu Base64). Balikkan urutannya untuk mendapatkan flag pemanasan.",
    },
    "CRY-02": {
        "module": "crypto", "diff": "EASY",
        "teaser": "Brute-force single-byte XOR (0..255) pada ciphertext hex.",
        "story": "Ciphertext hex ini dienkripsi dengan satu byte kunci XOR. Karena hanya ada 256 kemungkinan, tulis skrip singkat Python untuk mencari plaintext berawalan SCL{.",
    },
    "CRY-03": {
        "module": "crypto", "diff": "EASY", "download": "/download?file=03_crypto/wordlist.txt",
        "teaser": "Crack hash MD5 menggunakan wordlist.txt (dictionary attack).",
        "story": "Kami menemukan kebocoran hash MD5 milik akun admin. Cocokkan hash tersebut terhadap daftar password di wordlist.txt, lalu bungkus hasilnya dalam format SCL{password}.",
    },
    "CRY-04": {
        "module": "crypto", "diff": "MEDIUM",
        "teaser": "Faktorkan modulus n kecil (3233) pada Mini RSA.",
        "story": "Implementasi RSA pemula ini menggunakan modulus n = 3233 yang sangat kecil. Faktorkan n menjadi p dan q, hitung d = pow(e, -1, phi), lalu dekripsi array ciphertext-nya.",
    },
    "CRY-05": {
        "module": "crypto", "diff": "MEDIUM",
        "teaser": "Serang RSA 512-bit dengan public exponent kecil (e = 3).",
        "story": "Meskipun n berukuran 512-bit, pembuat kunci memilih e = 3 dan mengenkripsi pesan pendek tanpa padding sehingga m^3 < n. Tarik akar pangkat 3 persis tanpa perlu memfaktorkan n!",
    },
    "CRY-06": {
        "module": "crypto", "diff": "HARD",
        "teaser": "Pecahkan RSA dengan prima p & q berdekatan (Fermat).",
        "story": "Generator bilangan prima server rusak sehingga menghasilkan p dan q yang sangat berdekatan. Gunakan Fermat Factorization (n = a^2 - b^2) untuk mendapatkan kunci privatnya.",
    },
    "CRY-07": {
        "module": "crypto", "diff": "HARD",
        "teaser": "Faktorkan modulus RSA unbalanced menggunakan Pollard's Rho.",
        "story": "Salah satu faktor prima n cukup kecil untuk dipecahkan dengan algoritma faktorisasi modern. Terapkan Pollard's Rho (atau gunakan rsa_auto.py) untuk membuka flag.",
    },
    "REV-01": {
        "module": "re", "diff": "EASY", "download": "/download?file=04_re_misc/vault_check.py",
        "teaser": "Analisis alur validasi fungsi check_serial_v2() di Python.",
        "story": "Sebuah skrip penjaga brankas digital meminta Serial Key yang valid. Hati-hati terhadap fungsi umpan—baca logika validasi yang sebenarnya di vault_check.py!",
    },
    "REV-02": {
        "module": "re", "diff": "MEDIUM", "download": "/download?file=04_re_misc/decoder_mystery.py",
        "teaser": "Balikkan operasi XOR + penjumlahan pada decoder_mystery.py.",
        "story": "Flag telah diubah menjadi deretan angka melalui fungsi encode(). Gunakan prinsip LIFO (balikkan urutan & lawan operasinya) untuk memulihkan teks aslinya.",
    },
    "HRD-01": {
        "module": "hardening", "diff": "MEDIUM",
        "teaser": "Audit 5 file konfigurasi server Linux & temukan backdoor.",
        "story": "Periksa 5 file konfigurasi server (sshd_config, sudoers, crontab, ufw_status.txt, passwd_info.txt) di halaman lab Hardening atau lewat nc <IP> 8085, lalu submit 5 temuan audit satu per satu.",
    },
    "PWN-01": {
        "module": "pwn", "diff": "EASY", "download": "/download?file=06_pwn/vuln_source.c",
        "teaser": "Stack Buffer Overflow untuk menimpa variabel is_admin.",
        "story": "Fungsi chall_pwn01() membaca input ke buf[16] memakai gets() tanpa batas panjang. Luapkan buffer untuk menimpa variabel is_admin di sebelahnya lewat nc <IP> 8086 (menu 1).",
    },
    "PWN-02": {
        "module": "pwn", "diff": "MEDIUM", "download": "/download?file=06_pwn/vuln_source.c",
        "teaser": "Integer Overflow 32-bit saat membeli flag di toko virtual.",
        "story": "Saldomu hanya 1000 sementara harga flag 1.000.000. Eksploitasi perkalian signed 32-bit tanpa validasi angka negatif pada menu 2 (nc <IP> 8086) agar total <= saldo.",
    },
    "PWN-03": {
        "module": "pwn", "diff": "HARD", "download": "/download?file=06_pwn/vuln_source.c",
        "teaser": "Format String Leak (%p / %s) untuk membocorkan isi stack.",
        "story": "Layanan logging pada menu 3 memanggil printf(input) secara langsung. Suntikkan format specifier seperti %p, %x, atau %s untuk membocorkan flag yang berada di stack.",
    },
}


# ========================== SYSTEM & ENGINE HELPERS ==========================

def enable_ansi_windows():
    if os.name == "nt":
        os.system("")
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass


def print_startup_banner(port: int):
    enable_ansi_windows()
    CYAN = "\033[96m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"
    DIM = "\033[90m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

    ascii_logo = f"""{CYAN}{BOLD}
   ███████╗ ██████╗██╗          █████╗ ██████╗ ███████╗███╗   ██╗ █████╗
   ██╔════╝██╔════╝██║         ██╔══██╗██╔══██╗██╔════╝████╗  ██║██╔══██╗
   ███████╗██║     ██║         ███████║██████╔╝█████╗  ██╔██╗ ██║███████║
   ╚════██║██║     ██║         ██╔══██║██╔══██╗██╔══╝  ██║╚██╗██║██╔══██║
   ███████║╚██████╗███████╗    ██║  ██║██║  ██║███████╗██║ ╚████║██║  ██║
   ╚══════╝ ╚═════╝╚══════╝    ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝{RESET}"""

    kali_ip = get_primary_kali_target()
    print(ascii_logo)
    print(f"  {YELLOW}{BOLD}[+] SIMPLE CTF LAB — Portable Pentest & Cyber Security Arena{RESET}")
    print(f"  {MAGENTA}[*] Author  :{RESET} {WHITE}{BOLD}@xdaamar{RESET}  {DIM}(https://github.com/xdaamar/simple_ctf_lab){RESET}")
    print(f"  {CYAN}[*] Format  :{RESET} {YELLOW}{BOLD}SCL{{...}}{RESET}  {DIM}|  31 Challenges across 6 Categories{RESET}")
    print(f"  {DIM}{'─' * 74}{RESET}")
    print(f"  {GREEN}[OK] Dashboard Local :{RESET} {WHITE}{BOLD}http://127.0.0.1:{port}{RESET}")
    print(f"  {GREEN}[OK] Kali / Network  :{RESET} {WHITE}{BOLD}http://{kali_ip}:{port}{RESET}")
    print(f"  {DIM}[i]  Tekan Ctrl+C untuk menghentikan dashboard & semua engine lab.{RESET}\n")


def get_host_ips() -> list[str]:
    ips = []
    try:
        _, _, addr_list = socket.gethostbyname_ex(socket.gethostname())
        for ip in addr_list:
            if not ip.startswith("169.254.") and ip not in ips:
                ips.append(ip)
    except Exception:
        pass
    if "127.0.0.1" not in ips:
        ips.append("127.0.0.1")
    return ips


def get_primary_kali_target() -> str:
    ips = get_host_ips()
    for ip in ips:
        if ip.startswith("192.168.56."):
            return ip
    for ip in ips:
        if ip != "127.0.0.1":
            return ip
    return "127.0.0.1"


def is_engine_running(key: str) -> bool:
    proc = ENGINES[key]["proc"]
    return proc is not None and proc.poll() is None


def start_engine(key: str, host: str | None = None, port: str | None = None) -> tuple[bool, str]:
    if key not in ENGINES:
        return False, "Engine tidak dikenal."
    eng = ENGINES[key]
    if is_engine_running(key):
        return True, f"{eng['label']} sudah aktif di {eng['host']}:{eng['port']}."
    if host:
        eng["host"] = host.strip() or "0.0.0.0"
    if port:
        try:
            p = int(port)
            if 1024 <= p <= 65535:
                eng["port"] = p
        except ValueError:
            return False, "Port harus angka antara 1024-65535."

    cmd = [sys.executable, eng["script"], "--host", eng["host"], "--port", str(eng["port"])]
    try:
        proc = subprocess.Popen(cmd, cwd=BASE_DIR, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        time.sleep(0.45)
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="ignore").strip()
            return False, f"Gagal menjalankan {eng['label']}: {err or 'Port sudah terpakai atau IP tidak valid.'}"
        eng["proc"] = proc
        return True, f"{eng['label']} berhasil dinyalakan! Es telah mencair — akses terbuka di {eng['host']}:{eng['port']}."
    except Exception as e:
        return False, f"Error: {e}"


def stop_engine(key: str) -> tuple[bool, str]:
    if key not in ENGINES:
        return False, "Engine tidak dikenal."
    eng = ENGINES[key]
    proc = eng["proc"]
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    eng["proc"] = None
    return True, f"{eng['label']} dihentikan dan lab kembali dibekukan."


def cleanup_engines():
    for key in list(ENGINES.keys()):
        stop_engine(key)


atexit.register(cleanup_engines)


def docker_status() -> str:
    try:
        res = subprocess.run(
            ["docker", "ps", "--filter", "name=lks-hardening-lab", "--format", "{{.Status}}"],
            capture_output=True, text=True, timeout=2,
        )
        if res.returncode != 0:
            return "Docker belum aktif"
        return res.stdout.strip() or "Container belum jalan"
    except Exception:
        return "Docker tidak terpasang"


def read_text(rel_path: str) -> str:
    full = os.path.join(BASE_DIR, rel_path)
    if not os.path.isfile(full):
        return "(File belum tersedia)"
    with open(full, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


# ========================== NEO-BRUTALISM UI CSS ==========================

DASHBOARD_CSS = """
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: 'Space Grotesk', system-ui, -apple-system, sans-serif;
    background-color: #F6F3EB;
    background-image: radial-gradient(#d4cfc3 1.2px, transparent 1.2px);
    background-size: 22px 22px;
    color: #111111;
    min-height: 100vh;
  }
  code, pre { font-family: 'JetBrains Mono', ui-monospace, monospace; }
  a { color: inherit; }
  i.fi { display: inline-flex; align-items: center; justify-content: center; line-height: 1; vertical-align: middle; }

  .wrap { max-width: 1120px; margin: 0 auto; padding: 24px 20px 64px; }

  /* Neo-Brutalist Surfaces */
  .nb-card {
    background: #FFFFFF;
    border: 3px solid #111111;
    box-shadow: 5px 5px 0 #111111;
    border-radius: 12px;
  }
  .nb-btn {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 9px 16px;
    border: 2.5px solid #111111;
    box-shadow: 3px 3px 0 #111111;
    border-radius: 8px;
    background: #FFFFFF;
    color: #111111;
    font-weight: 700;
    font-size: 0.88rem;
    text-decoration: none;
    cursor: pointer;
    transition: transform .1s, box-shadow .1s;
    font-family: inherit;
  }
  .nb-btn:hover { transform: translate(-1px, -1px); box-shadow: 4px 4px 0 #111111; }
  .nb-btn:active { transform: translate(2px, 2px); box-shadow: 1px 1px 0 #111111; }
  .nb-btn-yellow { background: #FFE600; }
  .nb-btn-green { background: #34D399; }
  .nb-btn-red { background: #FF6B6B; color: #111; }
  .nb-btn-blue { background: #38BDF8; }
  .nb-btn-dark { background: #111111; color: #FFFFFF; }
  .nb-btn-sm { padding: 6px 12px; font-size: 0.8rem; }

  .nb-input {
    padding: 9px 12px;
    border: 2.5px solid #111111;
    border-radius: 8px;
    background: #FFFDF7;
    color: #111111;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.88rem;
    outline: none;
  }
  .nb-input:focus { background: #FFFFFF; box-shadow: 3px 3px 0 #111111; }

  .pill {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 10px;
    border: 2px solid #111111;
    border-radius: 99px;
    font-size: 0.74rem;
    font-weight: 800;
    letter-spacing: 0.4px;
    text-transform: uppercase;
  }
  .pill-flag { background: #FFE600; }
  .pill-run { background: #34D399; }
  .pill-ice { background: #BAE6FD; color: #0369A1; border-color: #0284C7; }
  .pill-easy { background: #BBF7D0; }
  .pill-med { background: #FEF08A; }
  .pill-hard { background: #FECACA; }
  .pill-solved { background: #111111; color: #34D399; }

  /* Topbar */
  .topbar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px;
    background: #FFFFFF;
    border: 3px solid #111111;
    box-shadow: 6px 6px 0 #111111;
    border-radius: 14px;
    padding: 18px 22px;
    margin-bottom: 22px;
  }
  .brand-row { display: flex; align-items: center; gap: 12px; text-decoration: none; }
  .brand-mark {
    width: 44px; height: 44px; border-radius: 10px;
    background: #FFE600; border: 3px solid #111111; box-shadow: 3px 3px 0 #111;
    display: flex; align-items: center; justify-content: center;
    font-weight: 900; font-size: 1.1rem;
  }
  .brand-title { font-size: 1.35rem; font-weight: 900; margin: 0; line-height: 1.1; }
  .brand-sub { font-size: 0.8rem; color: #475569; font-weight: 600; }
  .top-right { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }

  /* Alerts */
  .alert {
    padding: 13px 18px;
    border: 3px solid #111111;
    box-shadow: 4px 4px 0 #111111;
    border-radius: 10px;
    font-weight: 700;
    margin-bottom: 20px;
  }
  .alert-ok { background: #BBF7D0; }
  .alert-err { background: #FECACA; }

  /* Score Bar */
  .stats-box { padding: 18px 22px; margin-bottom: 24px; }
  .pbar-wrap {
    height: 18px; background: #E2E8F0; border: 2.5px solid #111111;
    border-radius: 99px; overflow: hidden; margin: 10px 0 8px;
  }
  .pbar-fill { height: 100%; background: #34D399; border-right: 2px solid #111111; transition: width .3s; }

  /* Category Grid (Home) */
  .cat-grid {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px;
  }
  @media (max-width: 920px) { .cat-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 600px) { .cat-grid { grid-template-columns: 1fr; } }
  .cat-card {
    display: flex; flex-direction: column; justify-content: space-between;
    overflow: hidden;
    transition: transform .12s, box-shadow .12s;
  }
  .cat-card:hover { transform: translate(-2px, -2px); box-shadow: 7px 7px 0 #111111; }
  .cat-strip {
    padding: 14px 18px; border-bottom: 3px solid #111111;
    display: flex; justify-content: space-between; align-items: center;
  }
  .cat-icon { font-size: 1.55rem; }
  .cat-body { padding: 18px; flex: 1; display: flex; flex-direction: column; justify-content: space-between; }
  .cat-body h3 { margin: 0 0 6px; font-size: 1.2rem; font-weight: 800; }
  .cat-desc { margin: 0 0 14px; font-size: 0.88rem; color: #475569; line-height: 1.5; }
  .cat-foot { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding-top: 12px; border-top: 2px dashed #CBD5E1; }

  /* Engine Control Bar */
  .engine-panel {
    padding: 18px 20px; margin-bottom: 22px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px;
    background: #FFFDF5;
  }
  .inline-form { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

  /* ======================== ICE / FROZEN LOCK OVERLAY ======================== */
  .freeze-stage { position: relative; border-radius: 14px; }
  .frozen-blur {
    filter: blur(5px) saturate(0.55) brightness(0.96);
    pointer-events: none;
    user-select: none;
  }
  .ice-overlay {
    position: absolute; inset: 0; z-index: 20;
    border-radius: 14px;
    border: 3px solid #0284C7;
    box-shadow: inset 0 0 48px rgba(56, 189, 248, 0.45), 6px 6px 0 #0369A1;
    background:
      repeating-linear-gradient(135deg, rgba(255,255,255,0.28) 0px, rgba(255,255,255,0.28) 12px, rgba(186,230,253,0.18) 12px, rgba(186,230,253,0.18) 28px),
      linear-gradient(160deg, rgba(224,242,254,0.72), rgba(186,230,253,0.68), rgba(125,211,252,0.58));
    backdrop-filter: blur(8px);
    -webkit-backdrop-filter: blur(8px);
    display: flex; align-items: center; justify-content: center;
    padding: 28px;
  }
  .ice-box {
    max-width: 470px; text-align: center;
    background: rgba(255, 255, 255, 0.92);
    border: 3px solid #0369A1;
    box-shadow: 6px 6px 0 #0369A1;
    border-radius: 14px;
    padding: 26px 28px;
  }
  .ice-icon {
    display: inline-flex; align-items: center; justify-content: center; gap: 12px;
    font-size: 2rem; color: #0284C7; margin-bottom: 10px;
  }
  .ice-box h3 { margin: 0 0 8px; color: #0C4A6E; font-size: 1.25rem; font-weight: 900; }
  .ice-box p { margin: 0 0 18px; color: #334155; font-size: 0.92rem; line-height: 1.55; }

  /* Challenge Compact Card Grid */
  .chal-grid {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px;
  }
  @media (max-width: 900px) { .chal-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 580px) { .chal-grid { grid-template-columns: 1fr; } }
  .chal-tile {
    padding: 16px;
    display: flex; flex-direction: column; justify-content: space-between;
    text-decoration: none;
    transition: transform .12s, box-shadow .12s;
  }
  .chal-tile:hover { transform: translate(-2px, -2px); box-shadow: 7px 7px 0 #111111; }
  .chal-tile.is-done { background: #ECFDF5; }
  .chal-tile h4 { margin: 10px 0 6px; font-size: 1.02rem; font-weight: 800; line-height: 1.3; }
  .chal-tile p { margin: 0 0 14px; font-size: 0.84rem; color: #475569; line-height: 1.45; }

  /* Detail Page & Code Blocks */
  .story-card { padding: 24px 26px; margin-bottom: 20px; }
  .story-text { font-size: 1rem; line-height: 1.7; color: #1E293B; margin: 12px 0 20px; }
  pre {
    background: #111827; color: #6EE7B7;
    border: 2.5px solid #111111; border-radius: 10px;
    padding: 16px; overflow-x: auto; font-size: 0.84rem; line-height: 1.55;
  }
  details { margin-top: 14px; }
  summary {
    cursor: pointer; font-weight: 800; padding: 10px 14px;
    background: #FFFFFF; border: 2.5px solid #111111; border-radius: 8px;
    box-shadow: 3px 3px 0 #111111;
  }
  .q-item { margin-bottom: 12px; }
  .q-item label { display: block; font-weight: 700; font-size: 0.88rem; margin-bottom: 6px; }
  .q-row { display: flex; gap: 8px; }
  .q-row input { flex: 1; }
"""


def base_layout(title: str, content: str, flash_msg: str = "", flash_ok: bool = True) -> bytes:
    solved = check_flag.load_progress()
    total_pts = sum(v[1] for v in check_flag.CHALLENGES.values())
    earned_pts = sum(check_flag.CHALLENGES[k][1] for k in solved if k in check_flag.CHALLENGES)

    flash_html = ""
    if flash_msg:
        cls = "alert-ok" if flash_ok else "alert-err"
        flash_html = f'<div class="alert {cls}">{html.escape(flash_msg)}</div>'

    doc = f"""<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} — SCL Arena</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@500;700&family=Space+Grotesk:wght@500;700;800&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="https://cdn-uicons.flaticon.com/2.6.0/uicons-bold-rounded/css/uicons-bold-rounded.css">
  <style>{DASHBOARD_CSS}</style>
</head>
<body>
<div class="wrap">
  <header class="topbar">
    <a class="brand-row" href="/">
      <div class="brand-mark">SCL</div>
      <div>
        <div class="brand-title">SCL ARENA</div>
        <div class="brand-sub">Simple CTF Lab &bull; by @xdaamar</div>
      </div>
    </a>
    <div class="top-right">
      <span class="pill pill-flag"><i class="fi fi-br-flag"></i> Format: SCL{{...}}</span>
      <span class="pill" style="background:#E0E7FF;"><i class="fi fi-br-check"></i> {len(solved)}/{len(check_flag.CHALLENGES)} Solved &bull; {earned_pts}/{total_pts} pts</span>
      <a class="nb-btn nb-btn-sm" href="/"><i class="fi fi-br-home"></i> Home</a>
    </div>
  </header>
  {flash_html}
  {content}
</div>
</body>
</html>"""
    return doc.encode("utf-8")


def render_home(flash_msg: str = "", flash_ok: bool = True) -> bytes:
    solved = check_flag.load_progress()
    total_pts = sum(v[1] for v in check_flag.CHALLENGES.values())
    earned_pts = sum(check_flag.CHALLENGES[k][1] for k in solved if k in check_flag.CHALLENGES)
    pct = int((earned_pts / total_pts) * 100) if total_pts else 0
    kali_ip = get_primary_kali_target()

    cards = []
    for mod_key, mod in MODULES.items():
        cids = mod["cids"]
        done_cnt = sum(1 for c in cids if c in solved)
        running = is_engine_running(mod_key)
        eng = ENGINES[mod_key]
        status_pill = (
            f'<span class="pill pill-run"><i class="fi fi-br-play"></i> RUNNING :{eng["port"]}</span>'
            if running
            else '<span class="pill pill-ice"><i class="fi fi-br-snowflake"></i> FROZEN</span>'
        )
        cards.append(f"""
        <div class="nb-card cat-card">
          <div class="cat-strip" style="background:{mod['accent']};">
            <span class="cat-icon"><i class="fi {mod['icon']}"></i></span>
            {status_pill}
          </div>
          <div class="cat-body">
            <div>
              <h3>{html.escape(mod['title'])}</h3>
              <p class="cat-desc">{html.escape(mod['short'])} &mdash; <b>{len(cids)} Lab</b></p>
            </div>
            <div class="cat-foot">
              <span style="font-weight:800; font-size:0.86rem;">{done_cnt}/{len(cids)} Solved</span>
              <a class="nb-btn nb-btn-sm nb-btn-dark" href="/lab/{mod_key}">Masuk Lab &rarr;</a>
            </div>
          </div>
        </div>""")

    body = f"""
    <div class="nb-card stats-box">
      <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px;">
        <strong>PROGRES ARENA ({pct}%)</strong>
        <form method="POST" action="/reset" onsubmit="return confirm('Reset semua progres flag & audit?')">
          <input type="hidden" name="redirect" value="/">
          <button type="submit" class="nb-btn nb-btn-sm"><i class="fi fi-br-rotate-left"></i> Reset Skor</button>
        </form>
      </div>
      <div class="pbar-wrap"><div class="pbar-fill" style="width:{pct}%;"></div></div>
      <div style="font-size:0.84rem; color:#475569; display:flex; flex-wrap:wrap; gap:14px; align-items:center;">
        <span><i class="fi fi-br-terminal"></i> Kali Linux Target IP: <code>{html.escape(kali_ip)}</code></span>
        <span><i class="fi fi-br-flag"></i> Format Flag: <code>SCL{{...}}</code></span>
        <span><i class="fi fi-br-snowflake"></i> Pilih kategori di bawah lalu klik <b>Start Lab</b> untuk membuka akses.</span>
      </div>
    </div>

    <div class="cat-grid">
      {''.join(cards)}
    </div>"""
    return base_layout("Dashboard", body, flash_msg, flash_ok)


def render_category(mod_key: str, flash_msg: str = "", flash_ok: bool = True, hrd_result: str = "") -> bytes:
    if mod_key not in MODULES:
        return base_layout("404", "<div class='nb-card' style='padding:24px;'><h2>Kategori tidak ditemukan</h2></div>")

    mod = MODULES[mod_key]
    eng = ENGINES[mod_key]
    solved = check_flag.load_progress()
    running = is_engine_running(mod_key)
    host_ips = get_host_ips()
    kali_ip = get_primary_kali_target()
    target_ip = kali_ip if eng["host"] == "0.0.0.0" else eng["host"]
    kali_cmd = eng["kali_hint"].format(ip=target_ip, port=eng["port"])
    ip_opts = "".join(f'<option value="{ip}">' for ip in ["0.0.0.0"] + host_ips)

    status_pill = (
        f'<span class="pill pill-run"><i class="fi fi-br-play"></i> RUNNING ({html.escape(eng["host"])}:{eng["port"]})</span>'
        if running
        else '<span class="pill pill-ice"><i class="fi fi-br-snowflake"></i> FROZEN / LOCKED</span>'
    )

    tiles = []
    for cid in mod["cids"]:
        title, pts, _ = check_flag.CHALLENGES[cid]
        meta = CHALLENGE_META[cid]
        is_done = cid in solved
        diff_cls = {"EASY": "pill-easy", "MEDIUM": "pill-med", "HARD": "pill-hard"}.get(meta["diff"], "pill-easy")
        done_pill = '<span class="pill pill-solved"><i class="fi fi-br-check"></i> SOLVED</span>' if is_done else f'<span class="pill {diff_cls}">{meta["diff"]}</span>'
        tiles.append(f"""
        <a class="nb-card chal-tile {'is-done' if is_done else ''}" href="/challenge/{cid}">
          <div>
            <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
              <span style="font-weight:900; font-family:'JetBrains Mono',monospace;">{cid}</span>
              {done_pill}
            </div>
            <h4>{html.escape(title)}</h4>
            <p>{html.escape(meta['teaser'])}</p>
          </div>
          <div style="display:flex; justify-content:space-between; align-items:center; font-size:0.82rem; font-weight:800;">
            <span>{pts} PTS</span>
            <span>Buka Misi &rarr;</span>
          </div>
        </a>""")

    # Extra module-specific panels (shown inside the freeze stage so they unlock when lab starts)
    extra_panel = ""
    if mod_key == "crypto":
        crypto_txt = html.escape(read_text("03_crypto/challenges.txt"))
        extra_panel = f"""
        <details open>
          <summary><i class="fi fi-br-document"></i> Lihat Soal Lengkap: 03_crypto/challenges.txt</summary>
          <pre>{crypto_txt}</pre>
        </details>"""
    elif mod_key == "re":
        vault_py = html.escape(read_text("04_re_misc/vault_check.py"))
        decoder_py = html.escape(read_text("04_re_misc/decoder_mystery.py"))
        extra_panel = f"""
        <details><summary><i class="fi fi-br-document"></i> Source Code: 04_re_misc/vault_check.py</summary><pre>{vault_py}</pre></details>
        <details><summary><i class="fi fi-br-document"></i> Source Code: 04_re_misc/decoder_mystery.py</summary><pre>{decoder_py}</pre></details>"""
    elif mod_key == "pwn":
        pwn_c = html.escape(read_text("06_pwn/vuln_source.c"))
        extra_panel = f"""
        <details open><summary><i class="fi fi-br-document"></i> Referensi C Source: 06_pwn/vuln_source.c</summary><pre>{pwn_c}</pre></details>"""
    elif mod_key == "hardening":
        dk_status = docker_status()
        cfg_files = ["sshd_config", "sudoers", "crontab", "ufw_status.txt", "passwd_info.txt"]
        cfg_blocks = "".join(
            f'<details><summary><i class="fi fi-br-document"></i> {cf}</summary><pre>{html.escape(read_text(f"05_hardening/server_configs/{cf}"))}</pre></details>'
            for cf in cfg_files
        )
        audit_score = sum(1 for v in AUDIT_STATE.values() if v["ok"] is True)
        if audit_score == len(AUDIT_QUESTIONS) and not hrd_result:
            hrd_result = "SEMPURNA (5/5)! Flag HRD-01: SCL{hardening_linux_amankan_server}"

        q_rows = []
        for qkey, _, qlabel in AUDIT_QUESTIONS:
            st = AUDIT_STATE[qkey]
            st_pill = (
                '<span class="pill pill-run" style="margin-left:6px;">BENAR</span>'
                if st["ok"] is True
                else ('<span class="pill pill-hard" style="margin-left:6px;">SALAH</span>' if st["ok"] is False else "")
            )
            q_rows.append(
                f'<form method="POST" action="/audit" class="q-item">'
                f'<input type="hidden" name="redirect" value="/lab/hardening">'
                f'<input type="hidden" name="qkey" value="{qkey}">'
                f'<label>{html.escape(qlabel)}{st_pill}</label>'
                f'<div class="q-row">'
                f'<input class="nb-input" name="answer" value="{html.escape(st["val"])}" placeholder="Isi jawaban lalu klik Submit..." required>'
                f'<button type="submit" class="nb-btn nb-btn-yellow nb-btn-sm">Submit</button>'
                f'</div></form>'
            )
        flag_box = f'<div class="alert alert-ok" style="margin:14px 0;">{html.escape(hrd_result)}</div>' if hrd_result else ""
        extra_panel = f"""
        <div class="nb-card" style="padding:20px; margin-top:18px;">
          <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; margin-bottom:12px;">
            <strong>Inspeksi 5 File Konfigurasi Server ({audit_score}/{len(AUDIT_QUESTIONS)} Benar)</strong>
            <div class="inline-form">
              <span style="font-size:0.8rem; color:#475569;">Docker: <code>{html.escape(dk_status)}</code></span>
              <form method="POST" action="/engine">
                <input type="hidden" name="redirect" value="/lab/hardening">
                <input type="hidden" name="action" value="start_docker">
                <button type="submit" class="nb-btn nb-btn-sm">Start Docker</button>
              </form>
              <form method="POST" action="/engine">
                <input type="hidden" name="redirect" value="/lab/hardening">
                <input type="hidden" name="action" value="stop_docker">
                <button type="submit" class="nb-btn nb-btn-sm">Stop Docker</button>
              </form>
            </div>
          </div>
          {cfg_blocks}
          {flag_box}
          <div style="margin-top:16px;">{''.join(q_rows)}</div>
        </div>"""

    # Ice/Frost Lock Overlay when engine is STOPPED
    ice_overlay = ""
    blur_cls = ""
    if not running:
        blur_cls = "frozen-blur"
        ice_overlay = f"""
        <div class="ice-overlay">
          <div class="ice-box">
            <div class="ice-icon"><i class="fi fi-br-snowflake"></i><i class="fi fi-br-lock"></i></div>
            <h3>LAB TERKUNCI ES (FROZEN)</h3>
            <p>Engine <b>{html.escape(eng['label'])}</b> belum dinyalakan. Klik tombol di bawah untuk mencairkan es dan membuka seluruh challenge di kategori ini!</p>
            <form method="POST" action="/engine">
              <input type="hidden" name="redirect" value="/lab/{mod_key}">
              <input type="hidden" name="key" value="{mod_key}">
              <input type="hidden" name="action" value="start">
              <button type="submit" class="nb-btn nb-btn-blue"><i class="fi fi-br-bolt"></i> Start Lab &amp; Cairkan Es</button>
            </form>
          </div>
        </div>"""

    body = f"""
    <div style="margin-bottom:14px;">
      <a class="nb-btn nb-btn-sm" href="/">&larr; Kembali ke Semua Kategori</a>
    </div>

    <div class="nb-card" style="overflow:hidden; margin-bottom:20px;">
      <div style="background:{mod['accent']}; border-bottom:3px solid #111; padding:18px 22px; display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px;">
        <h1 style="margin:0; font-size:1.55rem; font-weight:900; display:flex; align-items:center; gap:10px;"><i class="fi {mod['icon']}"></i> {html.escape(mod['title'])}</h1>
        {status_pill}
      </div>
      <div style="padding:18px 22px;">
        <p style="margin:0; line-height:1.65; color:#1E293B;">{html.escape(mod['story'])}</p>
      </div>
    </div>

    <div class="nb-card engine-panel">
      <div>
        <div style="font-weight:800;">Engine Control: {html.escape(eng['label'])}</div>
        <div style="font-size:0.84rem; color:#475569; margin-top:4px;"><i class="fi fi-br-terminal"></i> Kali Linux Target: <code>{html.escape(kali_cmd)}</code></div>
      </div>
      <form method="POST" action="/engine" class="inline-form">
        <input type="hidden" name="redirect" value="/lab/{mod_key}">
        <input type="hidden" name="key" value="{mod_key}">
        <input type="hidden" name="action" value="{'stop' if running else 'start'}">
        <label style="font-size:0.82rem; font-weight:700;">IP:</label>
        <input class="nb-input" name="host" value="{html.escape(eng['host'])}" list="ip_list" style="width:125px;" {'disabled' if running else ''}>
        <datalist id="ip_list">{ip_opts}</datalist>
        <label style="font-size:0.82rem; font-weight:700;">Port:</label>
        <input class="nb-input" name="port" value="{eng['port']}" style="width:78px;" {'disabled' if running else ''}>
        <button type="submit" class="nb-btn {'nb-btn-red' if running else 'nb-btn-green'}">
          {'<i class="fi fi-br-stop"></i> Stop Lab' if running else '<i class="fi fi-br-play"></i> Start Lab'}
        </button>
      </form>
    </div>

    <div class="freeze-stage">
      {ice_overlay}
      <div class="{blur_cls}">
        <div class="chal-grid">
          {''.join(tiles)}
        </div>
        {extra_panel}
      </div>
    </div>"""
    return base_layout(mod["title"], body, flash_msg, flash_ok)


def render_challenge(cid: str, flash_msg: str = "", flash_ok: bool = True) -> bytes:
    if cid not in check_flag.CHALLENGES or cid not in CHALLENGE_META:
        return base_layout("404", "<div class='nb-card' style='padding:24px;'><h2>Challenge tidak ditemukan</h2></div>")

    title, pts, _ = check_flag.CHALLENGES[cid]
    meta = CHALLENGE_META[cid]
    mod_key = meta["module"]
    mod = MODULES[mod_key]
    eng = ENGINES[mod_key]
    solved = check_flag.load_progress()
    is_done = cid in solved
    running = is_engine_running(mod_key)

    if not running:
        locked_html = f"""
        <div style="margin-bottom:14px;">
          <a class="nb-btn nb-btn-sm" href="/lab/{mod_key}">&larr; Kembali ke {html.escape(mod['title'])}</a>
        </div>
        <div class="ice-overlay" style="position:relative; min-height:340px;">
          <div class="ice-box">
            <div class="ice-icon"><i class="fi fi-br-snowflake"></i><i class="fi fi-br-lock"></i></div>
            <h3>MISI {cid} MASIH TERKUNCI ES</h3>
            <p>Nyalakan <b>{html.escape(eng['label'])}</b> terlebih dahulu sebelum mengakses target atau mengunduh file misi ini.</p>
            <form method="POST" action="/engine">
              <input type="hidden" name="redirect" value="/challenge/{cid}">
              <input type="hidden" name="key" value="{mod_key}">
              <input type="hidden" name="action" value="start">
              <button type="submit" class="nb-btn nb-btn-blue"><i class="fi fi-br-bolt"></i> Start Lab &amp; Buka Misi</button>
            </form>
          </div>
        </div>"""
        return base_layout(f"{cid} Locked", locked_html, flash_msg, flash_ok)

    diff_cls = {"EASY": "pill-easy", "MEDIUM": "pill-med", "HARD": "pill-hard"}.get(meta["diff"], "pill-easy")
    kali_ip = get_primary_kali_target()
    target_ip = kali_ip if eng["host"] == "0.0.0.0" else eng["host"]
    browser_ip = "127.0.0.1" if eng["host"] == "0.0.0.0" else eng["host"]

    actions = []
    if "path" in meta:
        url = f"http://{browser_ip}:{eng['port']}{meta['path']}"
        site_label = meta.get("site", "Target Website")
        actions.append(f'<a class="nb-btn nb-btn-yellow" href="{url}" target="_blank"><i class="fi fi-br-rocket-lunch"></i> Buka {html.escape(site_label)} <i class="fi fi-br-arrow-up-right-from-square"></i></a>')
    if "download" in meta:
        actions.append(f'<a class="nb-btn nb-btn-blue" href="{meta["download"]}"><i class="fi fi-br-download"></i> Download File Soal</a>')
    if mod_key in ("crypto", "pwn", "hardening"):
        actions.append(f'<span class="pill" style="background:#F1F5F9; padding:8px 14px; font-size:0.84rem;"><i class="fi fi-br-terminal"></i> TCP: <code>nc {html.escape(target_ip)} {eng["port"]}</code></span>')
    if mod_key == "hardening":
        actions.append('<a class="nb-btn nb-btn-green" href="/lab/hardening"><i class="fi fi-br-shield-check"></i> Buka Panel Audit 1/1 &rarr;</a>')

    submit_block = (
        '<div class="alert alert-ok" style="margin:0;"><i class="fi fi-br-check"></i> Challenge ini sudah berhasil kamu selesaikan!</div>'
        if is_done
        else f"""
        <form method="POST" action="/submit" class="inline-form">
          <input type="hidden" name="redirect" value="/challenge/{cid}">
          <input type="hidden" name="cid" value="{cid}">
          <input class="nb-input" name="flag" placeholder="Masukkan flag format SCL{{...}}" style="flex:1; min-width:240px;" required>
          <button type="submit" class="nb-btn nb-btn-green"><i class="fi fi-br-flag"></i> Submit Flag</button>
        </form>"""
    )

    body = f"""
    <div style="margin-bottom:14px; display:flex; gap:10px; flex-wrap:wrap;">
      <a class="nb-btn nb-btn-sm" href="/lab/{mod_key}">&larr; Kembali ke {html.escape(mod['title'])}</a>
      <a class="nb-btn nb-btn-sm" href="/"><i class="fi fi-br-home"></i> Semua Kategori</a>
    </div>

    <div class="nb-card" style="overflow:hidden; margin-bottom:20px;">
      <div style="background:{mod['accent']}; border-bottom:3px solid #111; padding:18px 24px; display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px;">
        <div>
          <span style="font-family:'JetBrains Mono',monospace; font-weight:900; font-size:0.9rem;">{cid} &bull; {html.escape(mod['title'].upper())}</span>
          <h1 style="margin:4px 0 0; font-size:1.5rem; font-weight:900;">{html.escape(title)}</h1>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
          <span class="pill {diff_cls}">{meta['diff']}</span>
          <span class="pill" style="background:#FFFFFF;">{pts} PTS</span>
          {'<span class="pill pill-solved"><i class="fi fi-br-check"></i> SOLVED</span>' if is_done else ''}
        </div>
      </div>

      <div class="story-card" style="margin-bottom:0;">
        <div style="font-weight:800; font-size:0.82rem; color:#64748B; letter-spacing:0.6px; text-transform:uppercase;">Mission Briefing</div>
        <p class="story-text">{html.escape(meta['story'])}</p>
        <div style="background:#FFFBEB; border:2px solid #111; border-radius:8px; padding:10px 14px; font-size:0.86rem; margin-bottom:20px; display:flex; flex-wrap:wrap; gap:16px; align-items:center;">
          <span><i class="fi fi-br-flag"></i> <b>Format Flag:</b> <code>SCL{{...}}</code></span>
          <span><i class="fi fi-br-terminal"></i> <b>Target Kali:</b> <code>{html.escape(eng['kali_hint'].format(ip=target_ip, port=eng['port']))}</code></span>
        </div>
        <div style="display:flex; flex-wrap:wrap; gap:12px; align-items:center; margin-bottom:24px;">
          {''.join(actions)}
        </div>
        <div style="border-top:2.5px dashed #CBD5E1; padding-top:20px;">
          <div style="font-weight:800; margin-bottom:10px;">VERIFIKASI FLAG</div>
          {submit_block}
        </div>
      </div>
    </div>"""
    return base_layout(f"{cid}: {title}", body, flash_msg, flash_ok)


# ========================== HTTP ROUTER & HANDLER ==========================

class DashboardHandler(BaseHTTPRequestHandler):
    def send_html(self, body: bytes, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def render_route(self, route: str, flash_msg: str = "", flash_ok: bool = True, hrd_result: str = ""):
        if route.startswith("/lab/"):
            mod_key = route.split("/lab/", 1)[1].strip("/")
            self.send_html(render_category(mod_key, flash_msg, flash_ok, hrd_result))
        elif route.startswith("/challenge/"):
            cid = route.split("/challenge/", 1)[1].strip("/")
            self.send_html(render_challenge(cid, flash_msg, flash_ok))
        else:
            self.send_html(render_home(flash_msg, flash_ok))

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            self.send_html(render_home())
        elif parsed.path.startswith("/lab/"):
            mod_key = parsed.path.split("/lab/", 1)[1].strip("/")
            self.send_html(render_category(mod_key))
        elif parsed.path.startswith("/challenge/"):
            cid = parsed.path.split("/challenge/", 1)[1].strip("/")
            self.send_html(render_challenge(cid))
        elif parsed.path == "/download":
            rel = qs.get("file", [""])[0]
            target = os.path.abspath(os.path.join(BASE_DIR, rel))
            if not target.startswith(BASE_DIR) or not os.path.isfile(target):
                self.send_html(b"File tidak ditemukan.", 404)
                return
            with open(target, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{os.path.basename(target)}"')
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_html(base_layout("404", "<div class='nb-card' style='padding:24px;'><h2>404 Not Found</h2></div>"), 404)

    def read_post(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        parsed = urllib.parse.parse_qs(raw)
        return {k: v[0] for k, v in parsed.items()}

    def do_POST(self):
        data = self.read_post()
        redirect = data.get("redirect", "/")

        if self.path == "/submit":
            flag = data.get("flag", "").strip()
            target_cid = data.get("cid", "").strip()
            h = check_flag.sha256(flag)
            solved = check_flag.load_progress()

            matched = None
            for cid, (title, pts, expected) in check_flag.CHALLENGES.items():
                if target_cid and cid != target_cid:
                    continue
                if h == expected:
                    matched = (cid, title, pts)
                    break

            if matched:
                cid, title, pts = matched
                if cid in solved:
                    msg = f"{cid} ({title}) sudah pernah diselesaikan."
                else:
                    solved.add(cid)
                    check_flag.save_progress(solved)
                    msg = f"BENAR! +{pts} pts untuk {cid}: {title}"
                self.render_route(redirect, flash_msg=msg, flash_ok=True)
            else:
                self.render_route(redirect, flash_msg="Flag salah atau tidak cocok. Pastikan format SCL{...} benar!", flash_ok=False)

        elif self.path == "/engine":
            action = data.get("action", "")
            key = data.get("key", "")
            ok, msg = False, "Aksi tidak dikenal."
            if action == "start":
                ok, msg = start_engine(key, data.get("host"), data.get("port"))
            elif action == "stop":
                ok, msg = stop_engine(key)
            elif action == "start_docker":
                res = subprocess.run(
                    ["docker", "compose", "up", "-d"],
                    cwd=os.path.join(BASE_DIR, "05_hardening"),
                    capture_output=True, text=True,
                )
                ok = res.returncode == 0
                msg = "Docker Hardening Lab aktif." if ok else f"Docker gagal: {res.stderr.strip()}"
            elif action == "stop_docker":
                res = subprocess.run(
                    ["docker", "compose", "down"],
                    cwd=os.path.join(BASE_DIR, "05_hardening"),
                    capture_output=True, text=True,
                )
                ok = res.returncode == 0
                msg = "Docker Hardening Lab dihentikan." if ok else f"Docker error: {res.stderr.strip()}"
            self.render_route(redirect, flash_msg=msg, flash_ok=ok)

        elif self.path == "/audit":
            qkey = data.get("qkey", "").strip()
            ans = data.get("answer", "").strip()
            qmap = {k: exp for k, exp, _ in AUDIT_QUESTIONS}
            if qkey in qmap:
                is_ok = qmap[qkey] in ans.lower()
                AUDIT_STATE[qkey] = {"val": ans, "ok": is_ok}
                score = sum(1 for v in AUDIT_STATE.values() if v["ok"] is True)
                qnum = qkey.replace("q", "")
                if score == len(AUDIT_QUESTIONS):
                    hrd = "SEMPURNA (5/5)! Flag HRD-01: SCL{hardening_linux_amankan_server}"
                    self.render_route(redirect, flash_msg="Audit Hardening 5/5 benar! Flag HRD-01 terbuka.", flash_ok=True, hrd_result=hrd)
                elif is_ok:
                    self.render_route(redirect, flash_msg=f"Pertanyaan {qnum} BENAR! (Progres: {score}/{len(AUDIT_QUESTIONS)})", flash_ok=True)
                else:
                    self.render_route(redirect, flash_msg=f"Pertanyaan {qnum} masih salah. Periksa lagi file konfigurasinya!", flash_ok=False)
            else:
                self.render_route(redirect, flash_msg="Pertanyaan audit tidak dikenal.", flash_ok=False)

        elif self.path == "/reset":
            check_flag.save_progress(set())
            reset_audit_state()
            self.render_route(redirect, flash_msg="Progres skor & audit berhasil di-reset.", flash_ok=True)

        else:
            self.send_html(b"404 Not Found", 404)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SCL Arena — Simple CTF Lab Dashboard")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--no-browser", action="store_true", help="Jangan otomatis buka browser saat start")
    args = parser.parse_args()

    class FastHTTPServer(ThreadingHTTPServer):
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            host, port = self.server_address[:2]
            self.server_name = str(host)
            self.server_port = port

    server = FastHTTPServer((args.host, args.port), DashboardHandler)
    print_startup_banner(args.port)
    if not args.no_browser:
        try:
            webbrowser.open(f"http://127.0.0.1:{args.port}")
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nMenghentikan SCL Arena dan semua engine lab...")
        cleanup_engines()
