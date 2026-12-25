import atexit
import html
import os
import socket
import subprocess
import sys
import time
import urllib.parse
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

# Konfigurasi 5 engine lab independen (masing-masing punya IP & Port sendiri)
ENGINES = {
    "web": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "01_web_exploitation", "app.py"),
        "host": "0.0.0.0",
        "port": 8081,
        "proto": "http",
        "label": "Lab 1: Web Exploitation",
        "kali_hint": "curl / sqlmap / browser -> http://{ip}:{port}",
    },
    "forensics": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "02_forensics", "server.py"),
        "host": "0.0.0.0",
        "port": 8082,
        "proto": "http",
        "label": "Lab 2: Digital Forensics",
        "kali_hint": "wget / curl -> http://{ip}:{port}/bukti_foto.png",
    },
    "crypto": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "03_crypto", "server.py"),
        "host": "0.0.0.0",
        "port": 8083,
        "proto": "tcp",
        "label": "Lab 3: Cryptography (TCP)",
        "kali_hint": "nc {ip} {port}",
    },
    "re": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "04_re_misc", "server.py"),
        "host": "0.0.0.0",
        "port": 8084,
        "proto": "http",
        "label": "Lab 4: Reverse Engineering",
        "kali_hint": "wget http://{ip}:{port}/vault_check.py",
    },
    "hardening": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "05_hardening", "server.py"),
        "host": "0.0.0.0",
        "port": 8085,
        "proto": "tcp",
        "label": "Lab 5: Linux Hardening (TCP)",
        "kali_hint": "nc {ip} {port}",
    },
    "pwn": {
        "proc": None,
        "script": os.path.join(BASE_DIR, "06_pwn", "server.py"),
        "host": "0.0.0.0",
        "port": 8086,
        "proto": "tcp",
        "label": "Lab 6: Binary Exploitation / PWN (TCP)",
        "kali_hint": "nc {ip} {port}",
    },
}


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


def start_engine(key: str, bind_host: str | None = None, bind_port: int | None = None) -> tuple[bool, str]:
    if key not in ENGINES:
        return False, f"Engine '{key}' tidak ditemukan."
    eng = ENGINES[key]
    if is_engine_running(key):
        return True, f"{eng['label']} sudah berjalan di {eng['host']}:{eng['port']}."

    host = (bind_host or eng["host"]).strip() or "0.0.0.0"
    try:
        port = int(bind_port or eng["port"])
        if not (1 <= port <= 65535):
            raise ValueError("Port harus 1-65535")
    except ValueError as e:
        return False, f"Port tidak valid: {e}"

    cmd = [sys.executable, eng["script"], "--host", host, "--port", str(port)]
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=BASE_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except Exception as e:
        return False, f"Gagal menjalankan {eng['label']}: {e}"

    probe_host = "127.0.0.1" if host == "0.0.0.0" else host
    deadline = time.time() + 2.5
    while time.time() < deadline:
        if proc.poll() is not None:
            _, err = proc.communicate(timeout=1)
            return False, f"{eng['label']} gagal start di {host}:{port} -> {err.strip() or 'process exited'}"
        try:
            with socket.create_connection((probe_host, port), timeout=0.25):
                eng["proc"] = proc
                eng["host"] = host
                eng["port"] = port
                return True, f"{eng['label']} AKTIF di {host}:{port}"
        except OSError:
            time.sleep(0.1)

    proc.terminate()
    return False, f"{eng['label']} timeout saat membuka port {host}:{port}."


def stop_engine(key: str) -> tuple[bool, str]:
    if key not in ENGINES:
        return False, f"Engine '{key}' tidak ditemukan."
    eng = ENGINES[key]
    proc = eng["proc"]
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    eng["proc"] = None
    return True, f"{eng['label']} dihentikan."


def cleanup_engines():
    for k in list(ENGINES.keys()):
        stop_engine(k)


atexit.register(cleanup_engines)


def docker_status() -> str:
    try:
        res = subprocess.run(
            ["docker", "ps", "--filter", "name=lks-hardening-lab", "--format", "{{.Status}}"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode != 0:
            return "DOCKER_OFF"
        out = res.stdout.strip()
        return f"RUNNING ({out})" if out else "STOPPED"
    except Exception:
        return "DOCKER_OFF"


def read_text(rel_path: str) -> str:
    path = os.path.join(BASE_DIR, rel_path)
    if not os.path.isfile(path):
        return f"[File tidak ditemukan: {rel_path}]"
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


CHALLENGE_BRIEFS = {
    "WEB-01": {"module": "web", "brief": "Temukan cara masuk sebagai admin di form /login tanpa mengetahui password aslinya (SQL Injection).", "path": "/login"},
    "WEB-02": {"module": "web", "brief": "Halaman /profile?id=1 menampilkan data siswa berdasarkan parameter ID. Cari data rahasia juri (IDOR).", "path": "/profile?id=1"},
    "WEB-03": {"module": "web", "brief": "Viewer /view?file=pengumuman.txt membaca folder public_docs/. Baca file secret_flag.txt di folder induknya (Path Traversal).", "path": "/view?file=pengumuman.txt"},
    "WEB-04": {"module": "web", "brief": "Periksa Cookie 'role' di halaman /panel lewat DevTools (F12), decode/encode Base64 menjadi 'admin'.", "path": "/panel"},
    "WEB-05": {"module": "web", "brief": "Lakukan recon ke /robots.txt atau directory fuzzing untuk menemukan file backup sensitif yang bocor.", "path": "/robots.txt"},
    "WEB-06": {"module": "web", "brief": "Manfaatkan UNION SELECT pada parameter ?q= di /search (3 kolom) untuk membaca tabel 'secrets'.", "path": "/search?q=Mikrotik"},
    "WEB-07": {"module": "web", "brief": "Suntikkan operator shell (;, &&, |) pada parameter ?host= di /ping untuk membaca flag.txt.", "path": "/ping?host=127.0.0.1"},
    "WEB-08": {"module": "web", "brief": "Ubah klaim JWT di /jwt menjadi role='admin' dengan alg='none' atau crack secret lemah (wordlist).", "path": "/jwt"},
    "WEB-09": {"module": "web", "brief": "Input parameter ?name= di /xss dirender tanpa html.escape(). Suntikkan payload JavaScript (XSS).", "path": "/xss?name=Siswa"},
    "WEB-10": {"module": "web", "brief": "Template engine di /ssti mengevaluasi ekspresi {{ ... }}. Uji dengan {{7*7}} lalu baca variabel config.", "path": "/ssti?name=LKS"},
    "WEB-11": {"module": "web", "brief": "Manfaatkan fitur preview ?url= di /fetch untuk mengakses http://127.0.0.1/internal_admin (SSRF).", "path": "/fetch?url=http://example.com"},
    "WEB-12": {"module": "web", "brief": "Endpoint /admin_api menolak GET eksternal. Bypass dengan header X-Forwarded-For: 127.0.0.1 atau ubah method ke POST.", "path": "/admin_api"},
    "FOR-01": {"module": "forensics", "brief": "Analisis metadata/strings pada file banner_scl.png untuk menemukan flag tersembunyi.", "download": "/download?file=02_forensics/challenges/banner_scl.png"},
    "FOR-02": {"module": "forensics", "brief": "File bukti_foto.png ditempeli arsip ZIP di bagian belakang (file carving / binwalk / signature PK).", "download": "/download?file=02_forensics/challenges/bukti_foto.png"},
    "FOR-03": {"module": "forensics", "brief": "Analisis file log auth_traffic.log untuk menemukan payload HTTP plaintext yang bocor.", "download": "/download?file=02_forensics/challenges/auth_traffic.log"},
    "FOR-04": {"module": "forensics", "brief": "Header PNG pada broken_logo.png rusak (XXXX). Perbaiki magic bytes-nya atau cek chunk PNG-nya.", "download": "/download?file=02_forensics/challenges/broken_logo.png"},
    "FOR-05": {"module": "forensics", "brief": "Buka file capture_scl.pcap di Wireshark / tshark untuk mencari trafik HTTP plaintext yang membocorkan flag.", "download": "/download?file=02_forensics/challenges/capture_scl.pcap"},
    "FOR-06": {"module": "forensics", "brief": "Lakukan file carving pada usb_image.raw (binwalk -e / foremost) untuk mengekstrak PNG tersembunyi.", "download": "/download?file=02_forensics/challenges/usb_image.raw"},
    "CRY-01": {"module": "crypto", "brief": "Decode pesan Base64 lalu geser hurufnya dengan ROT13 (cek detail soal di tab Cryptography atau via nc)."},
    "CRY-02": {"module": "crypto", "brief": "Ciphertext hex di-XOR dengan 1 byte key (0..255). Brute-force dengan Python dan cari awalan 'SCL{'."},
    "CRY-03": {"module": "crypto", "brief": "Crack hash MD5 menggunakan wordlist.txt, lalu format hasilnya menjadi SCL{password}."},
    "CRY-04": {"module": "crypto", "brief": "Faktorkan n menjadi p dan q, hitung d = pow(e, -1, phi), lalu dekripsi array ciphertext RSA."},
    "CRY-05": {"module": "crypto", "brief": "Nilai n besar (512-bit), tapi e = 3 dan pesan pendek (m^3 < n). Cari akar pangkat 3 dari ciphertext."},
    "CRY-06": {"module": "crypto", "brief": "Prima p dan q nilainya berdekatan. Gunakan Fermat Factorization untuk memecah n lalu dekripsi RSA."},
    "CRY-07": {"module": "crypto", "brief": "Salah satu faktor prima n cukup kecil (> 10^6). Gunakan Pollard's Rho untuk memfaktorkan n lalu dekripsi."},
    "REV-01": {"module": "re", "brief": "Baca logika validasi pada fungsi check_serial_v2() di file vault_check.py.", "download": "/download?file=04_re_misc/vault_check.py"},
    "REV-02": {"module": "re", "brief": "Balikkan operasi matematika di fungsi encode() pada decoder_mystery.py untuk memulihkan flag.", "download": "/download?file=04_re_misc/decoder_mystery.py"},
    "HRD-01": {"module": "hardening", "brief": "Audit 5 file konfigurasi server Linux di tab Hardening (atau via nc) dan jawab semua temuan celah keamanannya."},
    "PWN-01": {"module": "pwn", "brief": "Koneksi via nc <IP> 8086 (menu 1). Overflow buffer buf[16] untuk menimpa variabel is_admin di stack.", "download": "/download?file=06_pwn/vuln_source.c"},
    "PWN-02": {"module": "pwn", "brief": "Koneksi via nc <IP> 8086 (menu 2). Manfaatkan Integer Overflow 32-bit atau qty negatif saat membeli flag.", "download": "/download?file=06_pwn/vuln_source.c"},
    "PWN-03": {"module": "pwn", "brief": "Koneksi via nc <IP> 8086 (menu 3). Eksploitasi Format String (%p / %x / %s) pada printf(input) untuk membocorkan stack.", "download": "/download?file=06_pwn/vuln_source.c"},
}


def render_page(flash_msg: str = "", flash_ok: bool = True, active_tab: str = "all", hrd_result: str = "") -> bytes:
    solved = check_flag.load_progress()
    total_pts = sum(v[1] for v in check_flag.CHALLENGES.values())
    earned_pts = sum(check_flag.CHALLENGES[k][1] for k in solved if k in check_flag.CHALLENGES)
    pct = int((earned_pts / total_pts) * 100) if total_pts else 0

    host_ips = get_host_ips()
    kali_ip_default = get_primary_kali_target()
    dk_status = docker_status()

    flash_html = ""
    if flash_msg:
        cls = "alert-ok" if flash_ok else "alert-err"
        flash_html = f'<div class="alert {cls}">{html.escape(flash_msg)}</div>'

    def engine_bar(key: str) -> str:
        eng = ENGINES[key]
        running = is_engine_running(key)
        status_badge = (
            f'<span class="badge badge-ok">RUNNING ({html.escape(eng["host"])}:{eng["port"]})</span>'
            if running
            else '<span class="badge badge-off">STOPPED</span>'
        )
        target_ip = kali_ip_default if eng["host"] == "0.0.0.0" else eng["host"]
        kali_cmd = eng["kali_hint"].format(ip=target_ip, port=eng["port"])
        open_btn = ""
        if running and eng["proto"] == "http":
            browser_ip = "127.0.0.1" if eng["host"] == "0.0.0.0" else eng["host"]
            open_btn = f'<a class="btn btn-sm" href="http://{browser_ip}:{eng["port"]}" target="_blank">Buka HTTP</a>'

        ip_datalist = "".join(f'<option value="{ip}">' for ip in ["0.0.0.0"] + host_ips + ["127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"])

        return f"""
        <div class="engine-bar">
          <div>
            <div><strong>Engine:</strong> {status_badge}</div>
            <div class="muted" style="margin-top:4px;">Kali Linux target: <code>{html.escape(kali_cmd)}</code></div>
          </div>
          <form method="POST" action="/engine" class="inline-form">
            <input type="hidden" name="tab" value="{html.escape(active_tab)}">
            <input type="hidden" name="key" value="{key}">
            <input type="hidden" name="action" value="{'stop' if running else 'start'}">
            <label class="muted">IP:</label>
            <input name="host" list="ip-list-{key}" value="{html.escape(eng['host'])}" style="width:130px;" {'readonly' if running else ''}>
            <datalist id="ip-list-{key}">{ip_datalist}</datalist>
            <label class="muted">Port:</label>
            <input name="port" type="number" value="{eng['port']}" style="width:82px;" {'readonly' if running else ''}>
            <button type="submit" class="btn {'btn-danger' if running else 'btn-primary'} btn-sm">
              {'Stop Engine' if running else 'Start Engine'}
            </button>
            {open_btn}
          </form>
        </div>"""

    def challenge_card(cid: str) -> str:
        title, pts, _ = check_flag.CHALLENGES[cid]
        meta = CHALLENGE_BRIEFS[cid]
        is_done = cid in solved
        badge = '<span class="badge badge-ok">SOLVED</span>' if is_done else '<span class="badge badge-todo">BELUM</span>'
        extra_links = ""
        if "path" in meta and is_engine_running("web"):
            w_eng = ENGINES["web"]
            b_ip = "127.0.0.1" if w_eng["host"] == "0.0.0.0" else w_eng["host"]
            extra_links += f'<a class="btn btn-sm" href="http://{b_ip}:{w_eng["port"]}{meta["path"]}" target="_blank">Buka Soal</a> '
        if "download" in meta:
            extra_links += f'<a class="btn btn-sm" href="{meta["download"]}">Download File</a> '

        form_html = ""
        if not is_done:
            form_html = f"""
            <form method="POST" action="/submit" class="inline-form">
              <input type="hidden" name="tab" value="{html.escape(active_tab)}">
              <input type="hidden" name="cid" value="{cid}">
              <input name="flag" placeholder="SCL{{...}}" required>
              <button type="submit" class="btn btn-primary btn-sm">Submit</button>
            </form>"""

        return f"""
        <div class="chal-card {'done' if is_done else ''}">
          <div class="chal-head">
            <div><strong>{cid}</strong> — {html.escape(title)}</div>
            <div>{badge} <span class="pts">{pts} pts</span></div>
          </div>
          <p class="brief">{html.escape(meta['brief'])}</p>
          <div class="chal-actions">{extra_links}{form_html}</div>
        </div>"""

    web_cards = "".join(challenge_card(c) for c in ["WEB-01", "WEB-02", "WEB-03", "WEB-04", "WEB-05", "WEB-06", "WEB-07", "WEB-08", "WEB-09", "WEB-10", "WEB-11", "WEB-12"])
    for_cards = "".join(challenge_card(c) for c in ["FOR-01", "FOR-02", "FOR-03", "FOR-04", "FOR-05", "FOR-06"])
    cry_cards = "".join(challenge_card(c) for c in ["CRY-01", "CRY-02", "CRY-03", "CRY-04", "CRY-05", "CRY-06", "CRY-07"])
    rev_cards = "".join(challenge_card(c) for c in ["REV-01", "REV-02"])
    pwn_cards = "".join(challenge_card(c) for c in ["PWN-01", "PWN-02", "PWN-03"])
    audit_score = sum(1 for v in AUDIT_STATE.values() if v["ok"] is True)
    if audit_score == len(AUDIT_QUESTIONS) and not hrd_result:
        hrd_result = "SEMPURNA (5/5)! Flag HRD-01: SCL{hardening_linux_amankan_server}"

    audit_rows = []
    for qkey, _, qlabel in AUDIT_QUESTIONS:
        st = AUDIT_STATE[qkey]
        if st["ok"] is True:
            st_badge = '<span class="badge badge-ok" style="margin-left:8px;">BENAR</span>'
        elif st["ok"] is False:
            st_badge = '<span class="badge badge-err" style="margin-left:8px;">SALAH</span>'
        else:
            st_badge = ""
        audit_rows.append(
            f'<form method="POST" action="/audit" class="q-item">'
            f'<input type="hidden" name="tab" value="{html.escape(active_tab)}">'
            f'<input type="hidden" name="qkey" value="{qkey}">'
            f'<label>{html.escape(qlabel)}{st_badge}</label>'
            f'<div class="q-row">'
            f'<input name="answer" value="{html.escape(st["val"])}" placeholder="Isi jawaban lalu klik Submit..." required>'
            f'<button type="submit" class="btn btn-primary btn-sm">Submit</button>'
            f'</div>'
            f'</form>'
        )
    audit_html = "\n".join(audit_rows)

    hrd_cards = challenge_card("HRD-01")

    crypto_txt = html.escape(read_text("03_crypto/challenges.txt"))
    vault_py = html.escape(read_text("04_re_misc/vault_check.py"))
    decoder_py = html.escape(read_text("04_re_misc/decoder_mystery.py"))
    pwn_c = html.escape(read_text("06_pwn/vuln_source.c"))
    cfg_files = ["sshd_config", "sudoers", "crontab", "ufw_status.txt", "passwd_info.txt"]
    cfg_blocks = "".join(
        f"<details><summary>{cf}</summary><pre>{html.escape(read_text(f'05_hardening/server_configs/{cf}'))}</pre></details>"
        for cf in cfg_files
    )

    detected_ips_str = ", ".join(host_ips)

    page = f"""<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <title>LKS Cyber Security Kabupaten — Lab Index</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px; }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    header {{ background: #111827; border: 1px solid #1e293b; border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
    h1 {{ margin: 0 0 8px 0; color: #38bdf8; font-size: 1.5rem; }}
    h2 {{ color: #7dd3fc; margin-top: 0; font-size: 1.15rem; }}
    .stats {{ display: flex; flex-wrap: wrap; gap: 16px; align-items: center; justify-content: space-between; margin-top: 12px; }}
    .progress-wrap {{ flex: 1; min-width: 240px; background: #1e293b; height: 14px; border-radius: 99px; overflow: hidden; }}
    .progress-bar {{ height: 100%; background: linear-gradient(90deg, #0284c7, #22c55e); width: {pct}%; }}
    .alert {{ padding: 12px 16px; border-radius: 8px; margin-bottom: 16px; font-weight: 500; }}
    .alert-ok {{ background: #064e3b; border: 1px solid #10b981; color: #d1fae5; }}
    .alert-err {{ background: #7f1d1d; border: 1px solid #ef4444; color: #fee2e2; }}
    .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }}
    .tab {{ padding: 8px 14px; border-radius: 8px; background: #1e293b; color: #cbd5e1; text-decoration: none; font-size: 0.9rem; border: 1px solid #334155; }}
    .tab.active {{ background: #0284c7; color: #fff; border-color: #38bdf8; font-weight: 600; }}
    .section {{ background: #111827; border: 1px solid #1e293b; border-radius: 12px; padding: 20px; margin-bottom: 20px; }}
    .engine-bar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; background: #0f172a; padding: 12px 16px; border-radius: 8px; border: 1px solid #334155; margin-bottom: 14px; }}
    .chal-card {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 14px; margin-bottom: 12px; }}
    .chal-card.done {{ border-color: #15803d; background: #052e1644; }}
    .chal-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; }}
    .brief {{ margin: 6px 0 10px 0; color: #94a3b8; font-size: 0.92rem; }}
    .chal-actions {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
    .inline-form {{ display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }}
    input {{ padding: 6px 10px; border-radius: 6px; border: 1px solid #475569; background: #020617; color: #f8fafc; font-size: 0.88rem; }}
    .btn {{ display: inline-block; padding: 7px 12px; border-radius: 6px; border: 1px solid #475569; background: #1e293b; color: #e2e8f0; text-decoration: none; cursor: pointer; font-size: 0.86rem; }}
    .btn:hover {{ background: #334155; }}
    .btn-primary {{ background: #0284c7; border-color: #0284c7; color: #fff; font-weight: 600; }}
    .btn-primary:hover {{ background: #0369a1; }}
    .btn-danger {{ background: #b91c1c; border-color: #dc2626; color: #fff; }}
    .btn-sm {{ padding: 5px 10px; font-size: 0.82rem; }}
    .badge {{ padding: 3px 8px; border-radius: 99px; font-size: 0.75rem; font-weight: 700; }}
    .badge-ok {{ background: #166534; color: #bbf7d0; }}
    .badge-todo {{ background: #334155; color: #cbd5e1; }}
    .badge-off {{ background: #7f1d1d; color: #fecaca; }}
    .pts {{ color: #fbbf24; font-weight: 700; font-size: 0.85rem; margin-left: 6px; }}
    .muted {{ color: #94a3b8; font-size: 0.84rem; }}
    pre {{ background: #020617; padding: 12px; border-radius: 8px; overflow-x: auto; color: #a7f3d0; font-size: 0.85rem; border: 1px solid #1e293b; }}
    details {{ margin-bottom: 8px; }}
    summary {{ cursor: pointer; color: #7dd3fc; font-weight: 600; padding: 4px 0; }}
    .grid-q {{ display: grid; gap: 10px; margin-top: 10px; }}
    .q-item label {{ display: block; font-size: 0.88rem; color: #cbd5e1; margin-bottom: 4px; }}
    .q-row {{ display: flex; gap: 8px; align-items: center; }}
    .q-row input {{ flex: 1; }}
    .badge-err {{ background: #3f1d2b; color: #fca5a5; border: 1px solid #ef4444; }}
  </style>
</head>
<body>
<div class="container">
  <header>
    <h1>LKS Cyber Security Kabupaten (SMK) — Lab Command Center</h1>
    <div class="muted">
      IP Host terdeteksi untuk Kali Linux: <code>{html.escape(detected_ips_str)}</code>
      &bull; Default Bind: <code>0.0.0.0</code> (bisa diakses dari Kali Linux via <code>{html.escape(kali_ip_default)}:PORT</code> atau atur IP sendiri per lab).
    </div>
    <div class="stats">
      <div><strong>Progres:</strong> {len(solved)}/{len(check_flag.CHALLENGES)} soal &bull; <strong>{earned_pts}/{total_pts} pts</strong> ({pct}%)</div>
      <div class="progress-wrap"><div class="progress-bar"></div></div>
      <form method="POST" action="/reset" onsubmit="return confirm('Reset semua progres flag?')">
        <input type="hidden" name="tab" value="{html.escape(active_tab)}">
        <button class="btn btn-sm" type="submit">Reset Skor</button>
      </form>
    </div>
    <form method="POST" action="/submit" class="inline-form" style="margin-top: 14px;">
      <input type="hidden" name="tab" value="{html.escape(active_tab)}">
      <input name="flag" placeholder="Quick Submit Flag: SCL{{...}}" style="flex:1; min-width:240px;" required>
      <button type="submit" class="btn btn-primary">Submit Flag</button>
    </form>
  </header>

  {flash_html}

  <div class="tabs">
    <a class="tab {'active' if active_tab=='all' else ''}" href="/?tab=all">Semua Lab</a>
    <a class="tab {'active' if active_tab=='web' else ''}" href="/?tab=web">1. Web (:8081)</a>
    <a class="tab {'active' if active_tab=='forensics' else ''}" href="/?tab=forensics">2. Forensics (:8082)</a>
    <a class="tab {'active' if active_tab=='crypto' else ''}" href="/?tab=crypto">3. Crypto (:8083)</a>
    <a class="tab {'active' if active_tab=='re' else ''}" href="/?tab=re">4. Reverse (:8084)</a>
    <a class="tab {'active' if active_tab=='hardening' else ''}" href="/?tab=hardening">5. Hardening (:8085)</a>
    <a class="tab {'active' if active_tab=='pwn' else ''}" href="/?tab=pwn">6. PWN (:8086)</a>
  </div>

  {'<div class="section">' if active_tab in ('all','web') else '<div class="section" style="display:none">'}
    <h2>1. Lab Web Exploitation</h2>
    {engine_bar("web")}
    {web_cards}
  </div>

  {'<div class="section">' if active_tab in ('all','forensics') else '<div class="section" style="display:none">'}
    <h2>2. Lab Digital Forensics</h2>
    {engine_bar("forensics")}
    {for_cards}
  </div>

  {'<div class="section">' if active_tab in ('all','crypto') else '<div class="section" style="display:none">'}
    <h2>3. Lab Cryptography</h2>
    {engine_bar("crypto")}
    {cry_cards}
    <details><summary>Lihat Isi 03_crypto/challenges.txt</summary><pre>{crypto_txt}</pre></details>
  </div>

  {'<div class="section">' if active_tab in ('all','re') else '<div class="section" style="display:none">'}
    <h2>4. Lab Reverse Engineering & Misc</h2>
    {engine_bar("re")}
    {rev_cards}
    <details><summary>Lihat Kode: 04_re_misc/vault_check.py</summary><pre>{vault_py}</pre></details>
    <details><summary>Lihat Kode: 04_re_misc/decoder_mystery.py</summary><pre>{decoder_py}</pre></details>
  </div>

  {'<div class="section">' if active_tab in ('all','hardening') else '<div class="section" style="display:none">'}
    <h2>5. Lab Linux Hardening & Audit</h2>
    {engine_bar("hardening")}
    <div class="engine-bar">
      <div>Docker Container Lab (Opsional): <code>{html.escape(dk_status)}</code></div>
      <div class="inline-form">
        <form method="POST" action="/engine">
          <input type="hidden" name="tab" value="{html.escape(active_tab)}">
          <input type="hidden" name="action" value="start_docker">
          <button type="submit" class="btn btn-sm">Start Docker Lab</button>
        </form>
        <form method="POST" action="/engine">
          <input type="hidden" name="tab" value="{html.escape(active_tab)}">
          <input type="hidden" name="action" value="stop_docker">
          <button type="submit" class="btn btn-sm">Stop Docker Lab</button>
        </form>
      </div>
    </div>
    {hrd_cards}
    <div class="chal-card">
      <strong>Inspeksi 5 File Konfigurasi Server (Bisa juga via <code>nc &lt;IP&gt; 8085</code>)</strong>
      <p class="brief">Buka file-file di bawah ini, lalu submit tiap pertanyaan audit satu per satu ({audit_score}/{len(AUDIT_QUESTIONS)} benar):</p>
      {cfg_blocks}
      {f'<div class="alert alert-ok" style="margin-top:10px;">{html.escape(hrd_result)}</div>' if hrd_result else ''}
      <div class="grid-q">
        {audit_html}
      </div>
    </div>
  </div>

  {'<div class="section">' if active_tab in ('all','pwn') else '<div class="section" style="display:none">'}
    <h2>6. Lab Binary Exploitation (PWN)</h2>
    {engine_bar("pwn")}
    {pwn_cards}
    <details><summary>Lihat Source Code Referensi: 06_pwn/vuln_source.c</summary><pre>{pwn_c}</pre></details>
  </div>
</div>
</body>
</html>"""
    return page.encode("utf-8")


class DashboardHandler(BaseHTTPRequestHandler):
    def send_html(self, body: bytes, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if parsed.path == "/":
            tab = qs.get("tab", ["all"])[0]
            self.send_html(render_page(active_tab=tab))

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
            self.send_html(b"404 Not Found", 404)

    def read_post(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        parsed = urllib.parse.parse_qs(raw)
        return {k: v[0] for k, v in parsed.items()}

    def do_POST(self):
        data = self.read_post()
        tab = data.get("tab", "all")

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
                self.send_html(render_page(flash_msg=msg, flash_ok=True, active_tab=tab))
            else:
                self.send_html(render_page(flash_msg="Flag salah atau tidak cocok dengan soal ini.", flash_ok=False, active_tab=tab))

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
                    capture_output=True,
                    text=True,
                )
                ok = res.returncode == 0
                msg = "Docker Hardening Lab aktif (container: lks-hardening-lab)." if ok else f"Docker gagal/belum aktif: {res.stderr.strip()}"
            elif action == "stop_docker":
                res = subprocess.run(
                    ["docker", "compose", "down"],
                    cwd=os.path.join(BASE_DIR, "05_hardening"),
                    capture_output=True,
                    text=True,
                )
                ok = res.returncode == 0
                msg = "Docker Hardening Lab dihentikan." if ok else f"Docker error: {res.stderr.strip()}"
            self.send_html(render_page(flash_msg=msg, flash_ok=ok, active_tab=tab))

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
                    self.send_html(render_page(flash_msg="Audit Hardening 5/5 benar! Cek flag HRD-01 di kotak hijau.", flash_ok=True, active_tab=tab, hrd_result=hrd))
                elif is_ok:
                    self.send_html(render_page(flash_msg=f"Pertanyaan {qnum} BENAR! (Progres: {score}/{len(AUDIT_QUESTIONS)})", flash_ok=True, active_tab=tab))
                else:
                    self.send_html(render_page(flash_msg=f"Pertanyaan {qnum} masih salah. Periksa lagi file konfigurasinya!", flash_ok=False, active_tab=tab))
            else:
                self.send_html(render_page(flash_msg="Pertanyaan audit tidak dikenal.", flash_ok=False, active_tab=tab))

        elif self.path == "/reset":
            check_flag.save_progress(set())
            reset_audit_state()
            self.send_html(render_page(flash_msg="Progres skor berhasil di-reset.", flash_ok=True, active_tab=tab))

        else:
            self.send_html(b"404 Not Found", 404)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    import socketserver

    class FastHTTPServer(ThreadingHTTPServer):
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            host, port = self.server_address[:2]
            self.server_name = str(host)
            self.server_port = port

    server = FastHTTPServer((HOST, PORT), DashboardHandler)
    print(f"Lab Command Center berjalan di http://127.0.0.1:{PORT} (dan http://{get_primary_kali_target()}:{PORT} dari Kali Linux)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nMenghentikan dashboard dan semua engine lab...")
        cleanup_engines()
