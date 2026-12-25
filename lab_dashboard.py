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
import flag_engine

flag_engine.ensure_session()
check_flag.refresh_challenges()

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
        "module": "re", "diff": "EASY", "download": "/download?file=04_re_misc/challenges/vault_check.py",
        "teaser": "Analisis alur validasi fungsi check_serial_v2() di Python.",
        "story": "Sebuah skrip penjaga brankas digital meminta Serial Key yang valid. Hati-hati terhadap fungsi umpan—baca logika validasi yang sebenarnya di vault_check.py!",
    },
    "REV-02": {
        "module": "re", "diff": "MEDIUM", "download": "/download?file=04_re_misc/challenges/decoder_mystery.py",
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


# ========================== FIERCE DARK NEO-BRUTALISM UI ==========================

CARD_FX_HTML = {
    "web": """
      <div class="fx-layer fx-fire" aria-hidden="true">
        <span class="flame f1"></span><span class="flame f2"></span><span class="flame f3"></span><span class="flame f4"></span>
        <span class="ember e1"></span><span class="ember e2"></span><span class="ember e3"></span><span class="ember e4"></span>
      </div>""",
    "forensics": """
      <div class="fx-layer fx-ice" aria-hidden="true">
        <svg class="crystal-svg" viewBox="0 0 320 90" preserveAspectRatio="none">
          <polyline class="frost-branch b1" points="0,10 55,32 95,18 145,45 190,22"/>
          <polyline class="frost-branch b2" points="320,82 260,55 215,72 165,38 110,68"/>
          <polygon class="ice-shard s1" points="72,18 84,8 92,24 80,32"/>
          <polygon class="ice-shard s2" points="232,20 248,12 252,32 236,36"/>
          <polygon class="ice-shard s3" points="154,54 168,46 174,64 158,70"/>
        </svg>
        <span class="melt-sweep"></span>
      </div>""",
    "crypto": """
      <div class="fx-layer fx-desert" aria-hidden="true">
        <span class="wind-streak w1"></span><span class="wind-streak w2"></span><span class="wind-streak w3"></span>
        <svg class="cactus-svg" viewBox="0 0 64 72">
          <g class="cactus-body">
            <rect x="27" y="12" width="10" height="58" rx="5"/>
            <path d="M27 36 H16 Q11 36 11 30 V20 Q11 16 15 16 Q19 16 19 20 V29 H27 Z"/>
            <path d="M37 44 H48 Q53 44 53 38 V26 Q53 22 49 22 Q45 22 45 26 V36 H37 Z"/>
          </g>
        </svg>
        <svg class="cactus-svg cactus-sm" viewBox="0 0 64 72">
          <g class="cactus-body">
            <rect x="27" y="18" width="10" height="52" rx="5"/>
            <path d="M27 40 H17 Q13 40 13 35 V26 Q13 22 17 22 Q20 22 20 26 V33 H27 Z"/>
          </g>
        </svg>
      </div>""",
    "re": """
      <div class="fx-layer fx-glitch" aria-hidden="true">
        <span class="glitch-bar g1"></span>
        <span class="glitch-bar g2"></span>
        <span class="glitch-bar g3"></span>
        <span class="hex-stream">0xDEADBEEF // XOR 0x05 // JMP 0x4012A0</span>
      </div>""",
    "hardening": """
      <div class="fx-layer fx-radar" aria-hidden="true">
        <span class="radar-beam"></span>
        <span class="radar-ring r1"></span>
        <span class="radar-ring r2"></span>
      </div>""",
    "pwn": """
      <div class="fx-layer fx-blast" aria-hidden="true">
        <span class="shockwave sw1"></span>
        <span class="shockwave sw2"></span>
        <span class="spark sp1"></span><span class="spark sp2"></span><span class="spark sp3"></span><span class="spark sp4"></span>
      </div>""",
}

ICE_CRACKS_SVG = """
<svg class="ice-cracks-svg" viewBox="0 0 1000 500" preserveAspectRatio="none" aria-hidden="true">
  <g class="crack-group">
    <polyline class="crack-line c1" points="0,0 110,68 185,54 275,132 340,118 445,215 510,198"/>
    <polyline class="crack-line c2" points="185,54 220,165 168,245 255,320"/>
    <polyline class="crack-line c3" points="1000,0 875,85 810,72 715,158 640,145 555,235"/>
    <polyline class="crack-line c4" points="810,72 770,195 845,285 740,365"/>
    <polyline class="crack-line c5" points="0,500 135,415 215,432 315,345 410,365 495,275"/>
    <polyline class="crack-line c6" points="1000,500 860,410 775,428 670,330 580,350 510,270"/>
    <polyline class="crack-line c7" points="480,0 505,95 470,165 515,240"/>
  </g>
</svg>
<div class="ice-shards-float" aria-hidden="true">
  <span class="fshard fs1"></span><span class="fshard fs2"></span>
  <span class="fshard fs3"></span><span class="fshard fs4"></span>
</div>"""

DASHBOARD_CSS = """
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: 'Space Grotesk', system-ui, -apple-system, sans-serif;
    background-color: #08090F;
    background-image:
      radial-gradient(circle at 12% 10%, rgba(255, 59, 59, 0.14), transparent 34%),
      radial-gradient(circle at 88% 15%, rgba(0, 229, 255, 0.14), transparent 36%),
      radial-gradient(circle at 50% 92%, rgba(192, 132, 252, 0.12), transparent 40%),
      linear-gradient(rgba(56, 189, 248, 0.045) 1px, transparent 1px),
      linear-gradient(90deg, rgba(56, 189, 248, 0.045) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 100% 100%, 34px 34px, 34px 34px;
    color: #F8FAFC;
    min-height: 100vh;
    position: relative;
  }
  body::after {
    content: "";
    position: fixed; inset: 0; pointer-events: none; z-index: 999;
    background: repeating-linear-gradient(0deg, rgba(0,0,0,0.08) 0px, rgba(0,0,0,0.08) 1px, transparent 1px, transparent 3px);
  }
  code, pre { font-family: 'JetBrains Mono', ui-monospace, monospace; }
  code { background: #1E2433; color: #38BDF8; padding: 2px 6px; border-radius: 5px; border: 1px solid #334155; font-size: 0.85em; }
  a { color: inherit; }
  i.fi { display: inline-flex; align-items: center; justify-content: center; line-height: 1; vertical-align: middle; }

  .wrap { max-width: 1140px; margin: 0 auto; padding: 24px 20px 68px; position: relative; z-index: 2; }

  /* Dark Cyber Neo-Brutalist Surfaces */
  .nb-card {
    background: #121520;
    border: 3px solid #000000;
    outline: 1px solid rgba(148, 163, 184, 0.22);
    box-shadow: 6px 6px 0 #000000;
    border-radius: 12px;
  }
  .nb-btn {
    display: inline-flex; align-items: center; gap: 7px;
    padding: 9px 16px;
    border: 2.5px solid #000000;
    box-shadow: 3px 3px 0 #000000;
    border-radius: 8px;
    background: #1E2233;
    color: #F8FAFC;
    font-weight: 800;
    font-size: 0.86rem;
    text-decoration: none;
    cursor: pointer;
    transition: transform .12s, box-shadow .12s, filter .12s;
    font-family: inherit;
  }
  .nb-btn:hover { transform: translate(-2px, -2px); box-shadow: 5px 5px 0 #000000; filter: brightness(1.08); }
  .nb-btn:active { transform: translate(2px, 2px); box-shadow: 1px 1px 0 #000000; }
  .nb-btn-yellow { background: #FFE600; color: #0B0D14; }
  .nb-btn-green { background: #00FF87; color: #052E16; }
  .nb-btn-red { background: #FF3B3B; color: #FFFFFF; }
  .nb-btn-blue { background: #00E5FF; color: #082F49; }
  .nb-btn-dark { background: #090B11; color: #FFFFFF; border-color: #334155; }
  .nb-btn-sm { padding: 6px 12px; font-size: 0.8rem; }

  .nb-input {
    padding: 9px 12px;
    border: 2.5px solid #000000;
    border-radius: 8px;
    background: #090B12;
    color: #F8FAFC;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.88rem;
    outline: none;
  }
  .nb-input:focus { border-color: #00E5FF; box-shadow: 0 0 0 3px rgba(0, 229, 255, 0.22); }

  .pill {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 4px 11px;
    border: 2px solid #000000;
    border-radius: 99px;
    font-size: 0.73rem;
    font-weight: 800;
    letter-spacing: 0.5px;
    text-transform: uppercase;
    color: #0B0D14;
  }
  .pill-flag { background: #FFE600; }
  .pill-run { background: #00FF87; color: #052E16; box-shadow: 0 0 12px rgba(0,255,135,0.4); }
  .pill-ice { background: #082F49; color: #7DD3FC; border-color: #38BDF8; box-shadow: 0 0 10px rgba(56,189,248,0.35); }
  .pill-easy { background: #34D399; }
  .pill-med { background: #FFE600; }
  .pill-hard { background: #FF5252; color: #FFFFFF; }
  .pill-solved { background: #00FF87; color: #052E16; }

  /* Topbar */
  .topbar {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px;
    background: #121520;
    border: 3px solid #000000;
    outline: 1px solid rgba(56, 189, 248, 0.28);
    box-shadow: 6px 6px 0 #000000, 0 0 28px rgba(0, 229, 255, 0.08);
    border-radius: 14px;
    padding: 16px 22px;
    margin-bottom: 22px;
  }
  .brand-row { display: flex; align-items: center; gap: 12px; text-decoration: none; }
  .brand-mark {
    width: 46px; height: 46px; border-radius: 10px;
    background: #FFE600; color: #090B11; border: 3px solid #000000; box-shadow: 3px 3px 0 #000;
    display: flex; align-items: center; justify-content: center;
    font-weight: 900; font-size: 1.12rem;
  }
  .brand-title { font-size: 1.4rem; font-weight: 900; margin: 0; line-height: 1.1; letter-spacing: 0.8px; color: #FFFFFF; }
  .brand-sub { font-size: 0.78rem; color: #94A3B8; font-weight: 600; }
  .top-right { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }

  /* Alerts */
  .alert {
    padding: 13px 18px;
    border: 3px solid #000000;
    box-shadow: 4px 4px 0 #000000;
    border-radius: 10px;
    font-weight: 700;
    margin-bottom: 20px;
  }
  .alert-ok { background: #052E16; color: #6EE7B7; border-color: #00FF87; }
  .alert-err { background: #450A0A; color: #FCA5A5; border-color: #FF3B3B; }

  /* Score Bar */
  .stats-box { padding: 18px 22px; margin-bottom: 24px; }
  .pbar-wrap {
    height: 18px; background: #090B12; border: 2.5px solid #000000;
    border-radius: 99px; overflow: hidden; margin: 10px 0 10px;
    box-shadow: inset 0 2px 6px rgba(0,0,0,0.7);
  }
  .pbar-fill {
    height: 100%;
    background: linear-gradient(90deg, #00FF87, #00E5FF);
    box-shadow: 0 0 14px rgba(0, 255, 135, 0.6);
    transition: width .3s;
  }

  /* ======================== CATEGORY CARDS + ELEMENTAL FX ======================== */
  .cat-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 22px; }
  @media (max-width: 920px) { .cat-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 600px) { .cat-grid { grid-template-columns: 1fr; } }

  .cat-card {
    display: flex; flex-direction: column; justify-content: space-between;
    overflow: hidden;
    position: relative;
    transition: transform .15s, box-shadow .15s;
  }
  .cat-card:hover { transform: translate(-3px, -3px); }
  .cat-card.mod-web:hover { box-shadow: 7px 7px 0 #FF3B3B, 0 0 28px rgba(255,59,59,0.35); }
  .cat-card.mod-forensics:hover { box-shadow: 7px 7px 0 #00E5FF, 0 0 28px rgba(0,229,255,0.35); }
  .cat-card.mod-crypto:hover { box-shadow: 7px 7px 0 #FFE600, 0 0 28px rgba(255,230,0,0.3); }
  .cat-card.mod-re:hover { box-shadow: 7px 7px 0 #C084FC, 0 0 28px rgba(192,132,252,0.35); }
  .cat-card.mod-hardening:hover { box-shadow: 7px 7px 0 #00FF87, 0 0 28px rgba(0,255,135,0.3); }
  .cat-card.mod-pwn:hover { box-shadow: 7px 7px 0 #FF6B00, 0 0 28px rgba(255,107,0,0.35); }

  .cat-strip {
    position: relative;
    min-height: 82px;
    padding: 16px 18px;
    border-bottom: 3px solid #000000;
    display: flex; justify-content: space-between; align-items: center;
    overflow: hidden;
    isolation: isolate;
  }
  .cat-strip > *:not(.fx-layer) { position: relative; z-index: 3; }
  .cat-icon {
    width: 44px; height: 44px; border-radius: 10px;
    background: rgba(9, 11, 18, 0.88);
    border: 2.5px solid #000000;
    box-shadow: 3px 3px 0 #000000;
    color: #FFFFFF;
    font-size: 1.35rem;
    display: inline-flex; align-items: center; justify-content: center;
  }
  .cat-body { padding: 18px; flex: 1; display: flex; flex-direction: column; justify-content: space-between; }
  .cat-body h3 { margin: 0 0 6px; font-size: 1.22rem; font-weight: 900; color: #FFFFFF; }
  .cat-desc { margin: 0 0 16px; font-size: 0.87rem; color: #94A3B8; line-height: 1.5; }
  .cat-foot { display: flex; justify-content: space-between; align-items: center; gap: 8px; padding-top: 12px; border-top: 2px dashed #262C3F; }

  .fx-layer { position: absolute; inset: 0; z-index: 1; pointer-events: none; overflow: hidden; }

  /* 1. WEB: Blazing Fire Flames & Rising Embers */
  .mod-web .cat-strip { background: linear-gradient(180deg, #450A0A 0%, #991B1B 55%, #EA580C 100%) !important; }
  .fx-fire .flame {
    position: absolute; bottom: -18px; border-radius: 50% 50% 20% 20%;
    filter: blur(2px); mix-blend-mode: screen; opacity: 0.85;
    animation: flameFlicker 1.2s ease-in-out infinite alternate;
  }
  .fx-fire .f1 { left: 8%; width: 70px; height: 54px; background: radial-gradient(circle, #FEF08A, #F97316, transparent 70%); animation-duration: 0.9s; }
  .fx-fire .f2 { left: 32%; width: 95px; height: 68px; background: radial-gradient(circle, #FDE047, #EF4444, transparent 70%); animation-duration: 1.3s; animation-delay: .2s; }
  .fx-fire .f3 { left: 58%; width: 85px; height: 60px; background: radial-gradient(circle, #FEF08A, #DC2626, transparent 70%); animation-duration: 1.05s; animation-delay: .4s; }
  .fx-fire .f4 { left: 78%; width: 65px; height: 50px; background: radial-gradient(circle, #FDBA74, #EA580C, transparent 70%); animation-duration: 0.85s; }
  .fx-fire .ember {
    position: absolute; bottom: 0; width: 4px; height: 4px; border-radius: 50%;
    background: #FEF08A; box-shadow: 0 0 8px #F97316;
    animation: emberRise 2s linear infinite;
  }
  .fx-fire .e1 { left: 18%; animation-delay: 0s; }
  .fx-fire .e2 { left: 46%; animation-delay: 0.6s; animation-duration: 1.6s; }
  .fx-fire .e3 { left: 68%; animation-delay: 1.1s; animation-duration: 1.9s; }
  .fx-fire .e4 { left: 84%; animation-delay: 0.3s; animation-duration: 1.5s; }
  @keyframes flameFlicker {
    0% { transform: scaleY(0.88) scaleX(1.04) translateY(4px); opacity: 0.72; }
    100% { transform: scaleY(1.22) scaleX(0.92) translateY(-6px); opacity: 1; }
  }
  @keyframes emberRise {
    0% { transform: translateY(0) translateX(0); opacity: 1; }
    100% { transform: translateY(-82px) translateX(14px); opacity: 0; }
  }

  /* 2. FORENSICS: Spreading & Rapidly Melting Ice Crystals */
  .mod-forensics .cat-strip { background: linear-gradient(135deg, #082F49 0%, #0369A1 55%, #06B6D4 100%) !important; }
  .fx-ice .crystal-svg { width: 100%; height: 100%; opacity: 0.85; }
  .fx-ice .frost-branch {
    fill: none; stroke: #E0F2FE; stroke-width: 2; stroke-dasharray: 240;
    filter: drop-shadow(0 0 4px #38BDF8);
    animation: frostSpread 2.4s ease-in-out infinite;
  }
  .fx-ice .b2 { animation-delay: 0.8s; }
  .fx-ice .ice-shard {
    fill: rgba(224, 242, 254, 0.45); stroke: #BAE6FD; stroke-width: 1.5;
    animation: shardPulse 1.8s ease-in-out infinite alternate;
  }
  .fx-ice .s2 { animation-delay: .5s; }
  .fx-ice .s3 { animation-delay: 1s; }
  .fx-ice .melt-sweep {
    position: absolute; inset: 0;
    background: linear-gradient(110deg, transparent 20%, rgba(224,242,254,0.55) 48%, rgba(56,189,248,0.2) 55%, transparent 75%);
    animation: meltWave 2.1s linear infinite;
  }
  @keyframes frostSpread {
    0% { stroke-dashoffset: 240; opacity: 0.2; }
    45% { stroke-dashoffset: 0; opacity: 1; }
    80% { stroke-dashoffset: 0; opacity: 0.85; }
    100% { stroke-dashoffset: -240; opacity: 0.1; }
  }
  @keyframes shardPulse { 0% { opacity: 0.25; transform: scale(0.95); } 100% { opacity: 0.9; transform: scale(1.06); } }
  @keyframes meltWave { 0% { transform: translateX(-110%); } 100% { transform: translateX(120%); } }

  /* 3. CRYPTO: Desert Cactus Swaying in Howling Sandstorm */
  .mod-crypto .cat-strip { background: linear-gradient(180deg, #422006 0%, #A16207 52%, #EAB308 100%) !important; }
  .fx-desert .cactus-svg {
    position: absolute; bottom: -4px; left: 36%; width: 56px; height: 64px;
    fill: #14532D; stroke: #052E16; stroke-width: 2;
    transform-origin: bottom center;
    animation: cactusSway 2.1s ease-in-out infinite;
  }
  .fx-desert .cactus-sm { left: 53%; width: 38px; height: 44px; opacity: 0.85; animation-duration: 1.75s; animation-delay: .3s; }
  .fx-desert .wind-streak {
    position: absolute; height: 2px; border-radius: 99px;
    background: linear-gradient(90deg, transparent, rgba(254,249,195,0.85), transparent);
    animation: windRush 1.4s linear infinite;
  }
  .fx-desert .w1 { top: 22%; width: 110px; animation-delay: 0s; }
  .fx-desert .w2 { top: 48%; width: 140px; animation-delay: 0.45s; animation-duration: 1.15s; }
  .fx-desert .w3 { top: 72%; width: 95px; animation-delay: 0.85s; }
  @keyframes cactusSway {
    0%, 100% { transform: skewX(0deg) rotate(-2deg); }
    50% { transform: skewX(11deg) rotate(7deg); }
  }
  @keyframes windRush {
    0% { left: -45%; opacity: 0; }
    30% { opacity: 0.95; }
    100% { left: 115%; opacity: 0; }
  }

  /* 4. RE: Cyber Glitch & Corrupt Binary Matrix */
  .mod-re .cat-strip { background: linear-gradient(135deg, #2E1065 0%, #6B21A8 58%, #9333EA 100%) !important; }
  .fx-glitch .glitch-bar {
    position: absolute; left: 0; right: 0; height: 6px;
    background: rgba(233, 213, 255, 0.32);
    animation: glitchBar 2.2s steps(2, end) infinite;
  }
  .fx-glitch .g1 { top: 18%; animation-delay: 0s; }
  .fx-glitch .g2 { top: 52%; height: 9px; background: rgba(0, 229, 255, 0.25); animation-delay: 0.7s; }
  .fx-glitch .g3 { top: 78%; height: 4px; background: rgba(255, 59, 59, 0.35); animation-delay: 1.3s; }
  .fx-glitch .hex-stream {
    position: absolute; bottom: 6px; left: 14px;
    font-family: 'JetBrains Mono', monospace; font-size: 0.68rem; font-weight: 700;
    color: rgba(233, 213, 255, 0.48); letter-spacing: 1px;
    animation: hexJitter 1.6s steps(3, end) infinite;
  }
  @keyframes glitchBar {
    0%, 82%, 100% { transform: translateX(0); opacity: 0; }
    85% { transform: translateX(12px); opacity: 0.9; }
    92% { transform: translateX(-14px); opacity: 0.7; }
  }
  @keyframes hexJitter {
    0%, 100% { transform: translate(0, 0); opacity: 0.45; }
    50% { transform: translate(3px, -1px); opacity: 0.85; }
  }

  /* 5. HARDENING: Radioactive Laser Radar Sweep */
  .mod-hardening .cat-strip { background: linear-gradient(135deg, #022C22 0%, #065F46 58%, #10B981 100%) !important; }
  .fx-radar .radar-beam {
    position: absolute; top: 0; bottom: 0; width: 48px;
    background: linear-gradient(90deg, transparent, rgba(0, 255, 135, 0.55), transparent);
    border-right: 2px solid #6EE7B7;
    animation: radarSweep 2.4s linear infinite;
  }
  .fx-radar .radar-ring {
    position: absolute; left: 50%; top: 50%; border-radius: 50%;
    border: 2px solid rgba(110, 231, 183, 0.45);
    transform: translate(-50%, -50%);
    animation: pulseRing 2.4s ease-out infinite;
  }
  .fx-radar .r2 { animation-delay: 1.2s; }
  @keyframes radarSweep { 0% { left: -20%; } 100% { left: 115%; } }
  @keyframes pulseRing {
    0% { width: 12px; height: 12px; opacity: 0.9; }
    100% { width: 170px; height: 170px; opacity: 0; }
  }

  /* 6. PWN: Explosive Shockwave Blast & Molten Sparks */
  .mod-pwn .cat-strip { background: linear-gradient(135deg, #431407 0%, #9A3412 52%, #F97316 100%) !important; }
  .fx-blast .shockwave {
    position: absolute; left: 48%; top: 52%; border-radius: 50%;
    border: 3px solid #FEF08A;
    box-shadow: 0 0 14px #F97316, inset 0 0 12px #EF4444;
    transform: translate(-50%, -50%);
    animation: blastRing 1.7s cubic-bezier(0.1, 0.8, 0.2, 1) infinite;
  }
  .fx-blast .sw2 { animation-delay: 0.85s; border-color: #FDBA74; }
  .fx-blast .spark {
    position: absolute; left: 48%; top: 52%; width: 5px; height: 5px; border-radius: 50%;
    background: #FEF08A; box-shadow: 0 0 8px #FDE047;
    animation: sparkFly 1.3s ease-out infinite;
  }
  .fx-blast .sp1 { --dx: -68px; --dy: -28px; }
  .fx-blast .sp2 { --dx: 74px; --dy: -24px; animation-delay: .25s; }
  .fx-blast .sp3 { --dx: -54px; --dy: 26px; animation-delay: .5s; }
  .fx-blast .sp4 { --dx: 62px; --dy: 28px; animation-delay: .75s; }
  @keyframes blastRing {
    0% { width: 8px; height: 8px; opacity: 1; }
    100% { width: 210px; height: 210px; opacity: 0; }
  }
  @keyframes sparkFly {
    0% { transform: translate(0, 0) scale(1.2); opacity: 1; }
    100% { transform: translate(var(--dx), var(--dy)) scale(0.2); opacity: 0; }
  }

  /* Engine Control Bar */
  .engine-panel {
    padding: 18px 20px; margin-bottom: 22px;
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px;
    background: #141826;
  }
  .inline-form { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

  /* ======================== ANIMATED CRACKING ICE LOCK ======================== */
  .freeze-stage { position: relative; border-radius: 14px; min-height: 360px; }
  .frozen-blur {
    filter: blur(6px) saturate(0.35) brightness(0.65);
    pointer-events: none;
    user-select: none;
  }
  .ice-overlay {
    position: absolute; inset: 0; z-index: 20;
    border-radius: 14px;
    overflow: hidden;
    border: 3px solid #38BDF8;
    box-shadow: inset 0 0 70px rgba(0, 229, 255, 0.42), 0 0 28px rgba(56, 189, 248, 0.25), 6px 6px 0 #000000;
    background:
      radial-gradient(circle at 20% 20%, rgba(186, 230, 253, 0.22), transparent 45%),
      radial-gradient(circle at 80% 80%, rgba(56, 189, 248, 0.25), transparent 45%),
      linear-gradient(145deg, rgba(6, 26, 46, 0.78), rgba(8, 47, 73, 0.72), rgba(12, 74, 110, 0.76));
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    display: flex; align-items: center; justify-content: center;
    padding: 28px;
    animation: frostAura 3.5s ease-in-out infinite alternate;
  }
  .ice-overlay.shattering { animation: shatterShake 0.24s linear infinite; filter: brightness(1.4); }
  .ice-cracks-svg {
    position: absolute; inset: 0; width: 100%; height: 100%; z-index: 1; pointer-events: none;
  }
  .crack-line {
    fill: none;
    stroke: rgba(224, 242, 254, 0.88);
    stroke-width: 2.2;
    stroke-linecap: round;
    stroke-linejoin: round;
    stroke-dasharray: 650;
    filter: drop-shadow(0 0 6px #38BDF8);
    animation: crackSpread 3.2s ease-out infinite alternate;
  }
  .crack-line.c2 { stroke-width: 1.6; animation-delay: 0.4s; }
  .crack-line.c3 { animation-delay: 0.2s; }
  .crack-line.c4 { stroke-width: 1.5; animation-delay: 0.7s; }
  .crack-line.c5 { animation-delay: 0.5s; }
  .crack-line.c6 { animation-delay: 0.9s; }
  .crack-line.c7 { stroke-width: 1.8; animation-delay: 1.1s; }

  .ice-shards-float { position: absolute; inset: 0; pointer-events: none; z-index: 1; }
  .fshard {
    position: absolute; width: 18px; height: 18px;
    background: linear-gradient(135deg, rgba(224,242,254,0.65), rgba(56,189,248,0.15));
    border: 1.5px solid rgba(186,230,253,0.8);
    clip-path: polygon(50% 0%, 100% 45%, 65% 100%, 10% 70%);
    animation: shardDrift 4.5s ease-in-out infinite;
  }
  .fs1 { top: 14%; left: 12%; animation-delay: 0s; }
  .fs2 { top: 22%; right: 14%; width: 24px; height: 24px; animation-delay: 1.2s; }
  .fs3 { bottom: 18%; left: 18%; width: 14px; height: 14px; animation-delay: 2.1s; }
  .fs4 { bottom: 16%; right: 18%; animation-delay: 0.8s; }

  .ice-box {
    position: relative; z-index: 5;
    max-width: 480px; text-align: center;
    background: rgba(9, 15, 28, 0.92);
    border: 3px solid #38BDF8;
    box-shadow: 0 0 32px rgba(0, 229, 255, 0.35), 6px 6px 0 #000000;
    border-radius: 14px;
    padding: 28px 30px;
  }
  .ice-icon {
    display: inline-flex; align-items: center; justify-content: center; gap: 14px;
    font-size: 2.2rem; color: #38BDF8; margin-bottom: 10px;
    text-shadow: 0 0 16px rgba(56, 189, 248, 0.8);
    animation: shiver 2.8s ease-in-out infinite;
  }
  .ice-box h3 { margin: 0 0 8px; color: #E0F2FE; font-size: 1.28rem; font-weight: 900; letter-spacing: 0.8px; }
  .ice-box p { margin: 0 0 20px; color: #94A3B8; font-size: 0.92rem; line-height: 1.55; }

  @keyframes frostAura {
    0% { box-shadow: inset 0 0 55px rgba(0,229,255,0.3), 0 0 22px rgba(56,189,248,0.2), 6px 6px 0 #000; }
    100% { box-shadow: inset 0 0 90px rgba(0,229,255,0.55), 0 0 38px rgba(56,189,248,0.45), 6px 6px 0 #000; }
  }
  @keyframes crackSpread {
    0% { stroke-dashoffset: 520; opacity: 0.35; }
    65% { stroke-dashoffset: 0; opacity: 0.95; }
    100% { stroke-dashoffset: 0; opacity: 0.7; }
  }
  @keyframes shardDrift {
    0%, 100% { transform: translateY(0) rotate(0deg); opacity: 0.55; }
    50% { transform: translateY(-16px) rotate(18deg); opacity: 1; }
  }
  @keyframes shiver {
    0%, 86%, 100% { transform: translateX(0); }
    89% { transform: translateX(-3px) rotate(-3deg); }
    92% { transform: translateX(3px) rotate(3deg); }
    95% { transform: translateX(-2px); }
  }
  @keyframes shatterShake {
    0% { transform: translate(0, 0); }
    25% { transform: translate(-5px, 3px); }
    50% { transform: translate(5px, -4px); }
    75% { transform: translate(-4px, -2px); }
    100% { transform: translate(4px, 3px); }
  }

  /* Challenge Compact Card Grid */
  .chal-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }
  @media (max-width: 900px) { .chal-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 580px) { .chal-grid { grid-template-columns: 1fr; } }
  .chal-tile {
    padding: 16px;
    display: flex; flex-direction: column; justify-content: space-between;
    text-decoration: none;
    transition: transform .12s, box-shadow .12s, border-color .12s;
  }
  .chal-tile:hover { transform: translate(-2px, -2px); box-shadow: 7px 7px 0 #00E5FF; }
  .chal-tile.is-done { background: #072619; border-color: #00FF87; }
  .chal-tile h4 { margin: 10px 0 6px; font-size: 1.02rem; font-weight: 800; line-height: 1.3; color: #FFFFFF; }
  .chal-tile p { margin: 0 0 14px; font-size: 0.84rem; color: #94A3B8; line-height: 1.45; }

  /* Detail Page & Code Blocks */
  .story-card { padding: 24px 26px; margin-bottom: 20px; }
  .story-text { font-size: 1rem; line-height: 1.7; color: #E2E8F0; margin: 12px 0 20px; }
  pre {
    background: #07090F; color: #6EE7B7;
    border: 2.5px solid #000000; border-radius: 10px;
    padding: 16px; overflow-x: auto; font-size: 0.84rem; line-height: 1.55;
  }
  details { margin-top: 14px; }
  summary {
    cursor: pointer; font-weight: 800; padding: 10px 14px;
    background: #1A1E2E; color: #F8FAFC; border: 2.5px solid #000000; border-radius: 8px;
    box-shadow: 3px 3px 0 #000000;
  }
  .q-item { margin-bottom: 12px; }
  .q-item label { display: block; font-weight: 700; font-size: 0.88rem; margin-bottom: 6px; color: #E2E8F0; }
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
        <div class="nb-card cat-card mod-{mod_key}">
          <div class="cat-strip" style="background:{mod['accent']};">
            {CARD_FX_HTML.get(mod_key, '')}
            <span class="cat-icon"><i class="fi {mod['icon']}"></i></span>
            {status_pill}
          </div>
          <div class="cat-body">
            <div>
              <h3>{html.escape(mod['title'])}</h3>
              <p class="cat-desc">{html.escape(mod['short'])} &mdash; <b style="color:#E2E8F0;">{len(cids)} Lab</b></p>
            </div>
            <div class="cat-foot">
              <span style="font-weight:800; font-size:0.86rem; color:#CBD5E1;">{done_cnt}/{len(cids)} Solved</span>
              <a class="nb-btn nb-btn-sm nb-btn-yellow" href="/lab/{mod_key}">Masuk Lab &rarr;</a>
            </div>
          </div>
        </div>""")

    body = f"""
    <div class="nb-card stats-box">
      <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px;">
        <strong style="letter-spacing:0.6px;">PROGRES ARENA ({pct}%)</strong>
        <form method="POST" action="/reset" onsubmit="return confirm('Reset semua progres flag & audit?')">
          <input type="hidden" name="redirect" value="/">
          <button type="submit" class="nb-btn nb-btn-sm"><i class="fi fi-br-rotate-left"></i> Reset Skor</button>
        </form>
      </div>
      <div class="pbar-wrap"><div class="pbar-fill" style="width:{pct}%;"></div></div>
      <div style="font-size:0.84rem; color:#94A3B8; display:flex; flex-wrap:wrap; gap:16px; align-items:center;">
        <span><i class="fi fi-br-terminal"></i> Kali Linux Target IP: <code>{html.escape(kali_ip)}</code></span>
        <span><i class="fi fi-br-flag"></i> Format Flag: <code>SCL{{...}}</code></span>
        <span><i class="fi fi-br-snowflake"></i> Pilih kategori di bawah lalu klik <b style="color:#F8FAFC;">Start Lab</b> untuk menghancurkan es.</span>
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
        vault_py = html.escape(read_text("04_re_misc/challenges/vault_check.py"))
        decoder_py = html.escape(read_text("04_re_misc/challenges/decoder_mystery.py"))
        extra_panel = f"""
        <details><summary><i class="fi fi-br-document"></i> Source Code: 04_re_misc/challenges/vault_check.py</summary><pre>{vault_py}</pre></details>
        <details><summary><i class="fi fi-br-document"></i> Source Code: 04_re_misc/challenges/decoder_mystery.py</summary><pre>{decoder_py}</pre></details>"""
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
            hrd_result = f"SEMPURNA (5/5)! Flag HRD-01: {flag_engine.get_flag('HRD-01')}"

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
        <div class="ice-overlay" id="iceOverlay">
          {ICE_CRACKS_SVG}
          <div class="ice-box">
            <div class="ice-icon"><i class="fi fi-br-snowflake"></i><i class="fi fi-br-lock"></i></div>
            <h3>LAB TERKUNCI ES (FROZEN)</h3>
            <p>Engine <b style="color:#E0F2FE;">{html.escape(eng['label'])}</b> masih dibekukan. Nyalakan lab untuk memecahkan kristal es dan membuka seluruh target di kategori ini!</p>
            <form method="POST" action="/engine" onsubmit="document.getElementById('iceOverlay').classList.add('shattering')">
              <input type="hidden" name="redirect" value="/lab/{mod_key}">
              <input type="hidden" name="key" value="{mod_key}">
              <input type="hidden" name="action" value="start">
              <button type="submit" class="nb-btn nb-btn-blue"><i class="fi fi-br-bolt"></i> Start Lab &amp; Hancurkan Es</button>
            </form>
          </div>
        </div>"""

    body = f"""
    <div style="margin-bottom:14px;">
      <a class="nb-btn nb-btn-sm" href="/">&larr; Kembali ke Semua Kategori</a>
    </div>

    <div class="nb-card mod-{mod_key}" style="overflow:hidden; margin-bottom:20px;">
      <div class="cat-strip" style="min-height:74px; padding:18px 22px;">
        {CARD_FX_HTML.get(mod_key, '')}
        <h1 style="margin:0; font-size:1.5rem; font-weight:900; display:flex; align-items:center; gap:12px; color:#FFFFFF; text-shadow:2px 2px 0 #000;"><span class="cat-icon"><i class="fi {mod['icon']}"></i></span> {html.escape(mod['title'])}</h1>
        {status_pill}
      </div>
      <div style="padding:18px 22px;">
        <p style="margin:0; line-height:1.65; color:#CBD5E1;">{html.escape(mod['story'])}</p>
      </div>
    </div>

    <div class="nb-card engine-panel">
      <div>
        <div style="font-weight:800; color:#FFFFFF;">Engine Control: {html.escape(eng['label'])}</div>
        <div style="font-size:0.84rem; color:#94A3B8; margin-top:4px;"><i class="fi fi-br-terminal"></i> Kali Linux Target: <code>{html.escape(kali_cmd)}</code></div>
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
        <div class="ice-overlay" id="iceOverlay" style="position:relative; min-height:380px;">
          {ICE_CRACKS_SVG}
          <div class="ice-box">
            <div class="ice-icon"><i class="fi fi-br-snowflake"></i><i class="fi fi-br-lock"></i></div>
            <h3>MISI {cid} MASIH TERKUNCI ES</h3>
            <p>Nyalakan <b style="color:#E0F2FE;">{html.escape(eng['label'])}</b> terlebih dahulu sebelum mengakses target atau mengunduh file misi ini.</p>
            <form method="POST" action="/engine" onsubmit="document.getElementById('iceOverlay').classList.add('shattering')">
              <input type="hidden" name="redirect" value="/challenge/{cid}">
              <input type="hidden" name="key" value="{mod_key}">
              <input type="hidden" name="action" value="start">
              <button type="submit" class="nb-btn nb-btn-blue"><i class="fi fi-br-bolt"></i> Start Lab &amp; Hancurkan Es</button>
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

    <div class="nb-card mod-{mod_key}" style="overflow:hidden; margin-bottom:20px;">
      <div class="cat-strip" style="min-height:84px; padding:18px 24px;">
        {CARD_FX_HTML.get(mod_key, '')}
        <div>
          <span style="font-family:'JetBrains Mono',monospace; font-weight:900; font-size:0.86rem; color:#E2E8F0; text-shadow:1px 1px 0 #000;">{cid} &bull; {html.escape(mod['title'].upper())}</span>
          <h1 style="margin:4px 0 0; font-size:1.5rem; font-weight:900; color:#FFFFFF; text-shadow:2px 2px 0 #000;">{html.escape(title)}</h1>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
          <span class="pill {diff_cls}">{meta['diff']}</span>
          <span class="pill" style="background:#FFFFFF;">{pts} PTS</span>
          {'<span class="pill pill-solved"><i class="fi fi-br-check"></i> SOLVED</span>' if is_done else ''}
        </div>
      </div>

      <div class="story-card" style="margin-bottom:0;">
        <div style="font-weight:800; font-size:0.82rem; color:#94A3B8; letter-spacing:0.6px; text-transform:uppercase;">Mission Briefing</div>
        <p class="story-text">{html.escape(meta['story'])}</p>
        <div style="background:#0B0E17; border:2px solid #334155; border-radius:8px; padding:12px 16px; font-size:0.86rem; margin-bottom:20px; display:flex; flex-wrap:wrap; gap:16px; align-items:center; color:#E2E8F0;">
          <span><i class="fi fi-br-flag" style="color:#FFE600;"></i> <b>Format Flag:</b> <code>SCL{{...}}</code></span>
          <span><i class="fi fi-br-terminal" style="color:#00FF87;"></i> <b>Target Kali:</b> <code>{html.escape(eng['kali_hint'].format(ip=target_ip, port=eng['port']))}</code></span>
        </div>
        <div style="display:flex; flex-wrap:wrap; gap:12px; align-items:center; margin-bottom:24px;">
          {''.join(actions)}
        </div>
        <div style="border-top:2.5px dashed #262C3F; padding-top:20px;">
          <div style="font-weight:800; margin-bottom:10px; color:#FFFFFF;">VERIFIKASI FLAG</div>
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
            chals = check_flag.refresh_challenges()

            matched = None
            for cid, (title, pts, expected) in chals.items():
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
                    hrd = f"SEMPURNA (5/5)! Flag HRD-01: {flag_engine.get_flag('HRD-01')}"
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
            cleanup_engines()
            flag_engine.ensure_session(force_regen=True)
            check_flag.refresh_challenges()
            self.render_route(redirect, flash_msg="Progres di-reset & 31 flag dinamis baru berhasil diacak ulang!", flash_ok=True)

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
