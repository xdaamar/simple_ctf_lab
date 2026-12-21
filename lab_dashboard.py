import atexit
import html
import json
import os
import subprocess
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import check_flag

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
HOST = "127.0.0.1"
PORT = 8000

# State proses engine yang dijalankan dari dashboard
ENGINES = {
    "web": {
        "proc": None,
        "cmd": [sys.executable, os.path.join(BASE_DIR, "01_web_exploitation", "app.py")],
        "url": "http://127.0.0.1:8080",
        "label": "Web Exploitation Server (Port 8080)",
    }
}


def is_web_running() -> bool:
    proc = ENGINES["web"]["proc"]
    return proc is not None and proc.poll() is None


def start_web_engine() -> tuple[bool, str]:
    if is_web_running():
        return True, "Web Exploitation Engine sudah berjalan di http://127.0.0.1:8080"
    try:
        proc = subprocess.Popen(
            ENGINES["web"]["cmd"],
            cwd=BASE_DIR,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ENGINES["web"]["proc"] = proc
        return True, "Web Exploitation Engine berhasil dijalankan di http://127.0.0.1:8080"
    except Exception as e:
        return False, f"Gagal menjalankan Web Engine: {e}"


def stop_web_engine() -> tuple[bool, str]:
    proc = ENGINES["web"]["proc"]
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
    ENGINES["web"]["proc"] = None
    return True, "Web Exploitation Engine dihentikan."


def cleanup_engines():
    stop_web_engine()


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
    "WEB-01": {
        "module": "web",
        "brief": "Temukan cara masuk sebagai admin di form /login tanpa mengetahui password aslinya (SQL Injection).",
        "link": "http://127.0.0.1:8080/login",
    },
    "WEB-02": {
        "module": "web",
        "brief": "Halaman /profile?id=1 menampilkan data siswa berdasarkan parameter ID. Cari data rahasia juri (IDOR).",
        "link": "http://127.0.0.1:8080/profile?id=1",
    },
    "WEB-03": {
        "module": "web",
        "brief": "Viewer /view?file=pengumuman.txt membaca folder public_docs/. Baca file secret_flag.txt di folder induknya (Path Traversal).",
        "link": "http://127.0.0.1:8080/view?file=pengumuman.txt",
    },
    "WEB-04": {
        "module": "web",
        "brief": "Periksa Cookie 'role' di halaman /panel lewat DevTools (F12), decode/encode Base64 menjadi 'admin'.",
        "link": "http://127.0.0.1:8080/panel",
    },
    "FOR-01": {
        "module": "forensics",
        "brief": "Analisis metadata/strings pada file banner_lks.png untuk menemukan flag tersembunyi.",
        "download": "/download?file=02_forensics/challenges/banner_lks.png",
    },
    "FOR-02": {
        "module": "forensics",
        "brief": "File bukti_foto.png ditempeli arsip ZIP di bagian belakang (file carving / binwalk / signature PK).",
        "download": "/download?file=02_forensics/challenges/bukti_foto.png",
    },
    "FOR-03": {
        "module": "forensics",
        "brief": "Analisis file log auth_traffic.log untuk menemukan payload HTTP plaintext yang bocor.",
        "download": "/download?file=02_forensics/challenges/auth_traffic.log",
    },
    "CRY-01": {
        "module": "crypto",
        "brief": "Decode pesan Base64 lalu geser hurufnya dengan ROT13 (cek detail soal di tab Cryptography).",
    },
    "CRY-02": {
        "module": "crypto",
        "brief": "Ciphertext hex di-XOR dengan 1 byte key (0..255). Brute-force dengan Python dan cari awalan 'LKS{'.",
    },
    "CRY-03": {
        "module": "crypto",
        "brief": "Crack hash MD5 menggunakan wordlist.txt, lalu format hasilnya menjadi LKS{password}.",
    },
    "CRY-04": {
        "module": "crypto",
        "brief": "Faktorkan n menjadi p dan q, hitung d = pow(e, -1, phi), lalu dekripsi array ciphertext RSA.",
    },
    "REV-01": {
        "module": "re",
        "brief": "Baca logika validasi pada fungsi check_serial_v2() di file vault_check.py.",
        "download": "/download?file=04_re_misc/vault_check.py",
    },
    "REV-02": {
        "module": "re",
        "brief": "Balikkan operasi matematika di fungsi encode() pada decoder_mystery.py untuk memulihkan flag.",
        "download": "/download?file=04_re_misc/decoder_mystery.py",
    },
    "HRD-01": {
        "module": "hardening",
        "brief": "Audit 5 file konfigurasi server Linux di tab Hardening dan jawab semua temuan celah keamanannya.",
    },
}


def render_page(flash_msg: str = "", flash_ok: bool = True, active_tab: str = "all", hrd_result: str = "") -> bytes:
    solved = check_flag.load_progress()
    total_pts = sum(v[1] for v in check_flag.CHALLENGES.values())
    earned_pts = sum(check_flag.CHALLENGES[k][1] for k in solved if k in check_flag.CHALLENGES)
    pct = int((earned_pts / total_pts) * 100) if total_pts else 0

    web_running = is_web_running()
    dk_status = docker_status()

    flash_html = ""
    if flash_msg:
        cls = "alert-ok" if flash_ok else "alert-err"
        flash_html = f'<div class="alert {cls}">{html.escape(flash_msg)}</div>'

    def challenge_card(cid: str) -> str:
        title, pts, _ = check_flag.CHALLENGES[cid]
        meta = CHALLENGE_BRIEFS[cid]
        is_done = cid in solved
        badge = '<span class="badge badge-ok">SOLVED</span>' if is_done else '<span class="badge badge-todo">BELUM</span>'
        extra_links = ""
        if "link" in meta:
            if web_running:
                extra_links += f'<a class="btn btn-sm" href="{meta["link"]}" target="_blank">Buka Soal</a> '
            else:
                extra_links += '<span class="muted">(Start Web Engine dulu)</span> '
        if "download" in meta:
            extra_links += f'<a class="btn btn-sm" href="{meta["download"]}">Download File</a> '

        form_html = ""
        if not is_done:
            form_html = f"""
            <form method="POST" action="/submit" class="inline-form">
              <input type="hidden" name="tab" value="{html.escape(active_tab)}">
              <input type="hidden" name="cid" value="{cid}">
              <input name="flag" placeholder="LKS{{...}}" required>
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

    # Kumpulkan kartu per modul
    web_cards = "".join(challenge_card(c) for c in ["WEB-01", "WEB-02", "WEB-03", "WEB-04"])
    for_cards = "".join(challenge_card(c) for c in ["FOR-01", "FOR-02", "FOR-03"])
    cry_cards = "".join(challenge_card(c) for c in ["CRY-01", "CRY-02", "CRY-03", "CRY-04"])
    rev_cards = "".join(challenge_card(c) for c in ["REV-01", "REV-02"])
    hrd_cards = challenge_card("HRD-01")

    crypto_txt = html.escape(read_text("03_crypto/challenges.txt"))
    vault_py = html.escape(read_text("04_re_misc/vault_check.py"))
    decoder_py = html.escape(read_text("04_re_misc/decoder_mystery.py"))

    cfg_files = ["sshd_config", "sudoers", "crontab", "ufw_status.txt", "passwd_info.txt"]
    cfg_blocks = "".join(
        f"<details><summary>{cf}</summary><pre>{html.escape(read_text(f'05_hardening/server_configs/{cf}'))}</pre></details>"
        for cf in cfg_files
    )

    web_status_badge = (
        '<span class="badge badge-ok">RUNNING (:8080)</span>'
        if web_running
        else '<span class="badge badge-off">STOPPED</span>'
    )

    page = f"""<!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <title>LKS Cyber Security Kabupaten — Lab Index</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 24px; }}
    .container {{ max-width: 1050px; margin: 0 auto; }}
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
    .engine-bar {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; background: #0f172a; padding: 12px 16px; border-radius: 8px; border: 1px solid #334155; margin-bottom: 16px; }}
    .chal-card {{ background: #0f172a; border: 1px solid #334155; border-radius: 8px; padding: 14px; margin-bottom: 12px; }}
    .chal-card.done {{ border-color: #15803d; background: #052e1644; }}
    .chal-head {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px; }}
    .brief {{ margin: 6px 0 10px 0; color: #94a3b8; font-size: 0.92rem; }}
    .chal-actions {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }}
    .inline-form {{ display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }}
    input {{ padding: 7px 10px; border-radius: 6px; border: 1px solid #475569; background: #020617; color: #f8fafc; font-size: 0.9rem; }}
    .btn {{ display: inline-block; padding: 7px 12px; border-radius: 6px; border: 1px solid #475569; background: #1e293b; color: #e2e8f0; text-decoration: none; cursor: pointer; font-size: 0.88rem; }}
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
    .muted {{ color: #64748b; font-size: 0.85rem; }}
    pre {{ background: #020617; padding: 12px; border-radius: 8px; overflow-x: auto; color: #a7f3d0; font-size: 0.85rem; border: 1px solid #1e293b; }}
    details {{ margin-bottom: 8px; }}
    summary {{ cursor: pointer; color: #7dd3fc; font-weight: 600; padding: 4px 0; }}
    .grid-q {{ display: grid; gap: 10px; margin-top: 10px; }}
    .q-item label {{ display: block; font-size: 0.88rem; color: #cbd5e1; margin-bottom: 4px; }}
    .q-item input {{ width: 100%; }}
  </style>
</head>
<body>
<div class="container">
  <header>
    <h1>LKS Cyber Security Kabupaten (SMK) — Lab Command Center</h1>
    <div class="muted">Akses brief, jalankan engine tiap lab 1/1, dan submit flag langsung dari halaman ini.</div>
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
      <input name="flag" placeholder="Quick Submit Flag: LKS{{...}}" style="flex:1; min-width:240px;" required>
      <button type="submit" class="btn btn-primary">Submit Flag</button>
    </form>
  </header>

  {flash_html}

  <div class="tabs">
    <a class="tab {'active' if active_tab=='all' else ''}" href="/?tab=all">Semua Lab</a>
    <a class="tab {'active' if active_tab=='web' else ''}" href="/?tab=web">1. Web Exploitation</a>
    <a class="tab {'active' if active_tab=='forensics' else ''}" href="/?tab=forensics">2. Digital Forensics</a>
    <a class="tab {'active' if active_tab=='crypto' else ''}" href="/?tab=crypto">3. Cryptography</a>
    <a class="tab {'active' if active_tab=='re' else ''}" href="/?tab=re">4. Reverse Engineering</a>
    <a class="tab {'active' if active_tab=='hardening' else ''}" href="/?tab=hardening">5. Linux Hardening</a>
  </div>

  {'<div class="section">' if active_tab in ('all','web') else '<div class="section" style="display:none">'}
    <h2>1. Lab Web Exploitation (Port 8080)</h2>
    <div class="engine-bar">
      <div>Status Engine: {web_status_badge}</div>
      <div class="inline-form">
        <form method="POST" action="/engine">
          <input type="hidden" name="tab" value="{html.escape(active_tab)}">
          <input type="hidden" name="action" value="{'stop_web' if web_running else 'start_web'}">
          <button type="submit" class="btn {'btn-danger' if web_running else 'btn-primary'}">
            {'Stop Web Engine' if web_running else 'Start Web Engine'}
          </button>
        </form>
        {'<a class="btn" href="http://127.0.0.1:8080" target="_blank">Buka Portal Web (:8080)</a>' if web_running else ''}
      </div>
    </div>
    {web_cards}
  </div>

  {'<div class="section">' if active_tab in ('all','forensics') else '<div class="section" style="display:none">'}
    <h2>2. Lab Digital Forensics</h2>
    <div class="engine-bar">
      <div>File tantangan tersedia di <code>02_forensics/challenges/</code></div>
      <form method="POST" action="/engine">
        <input type="hidden" name="tab" value="{html.escape(active_tab)}">
        <input type="hidden" name="action" value="regen_forensics">
        <button type="submit" class="btn">Regenerate File Forensics</button>
      </form>
    </div>
    {for_cards}
  </div>

  {'<div class="section">' if active_tab in ('all','crypto') else '<div class="section" style="display:none">'}
    <h2>3. Lab Cryptography</h2>
    <div class="engine-bar">
      <div>File soal: <code>03_crypto/challenges.txt</code></div>
      <div class="inline-form">
        <a class="btn btn-sm" href="/download?file=03_crypto/wordlist.txt">Download wordlist.txt</a>
        <form method="POST" action="/engine">
          <input type="hidden" name="tab" value="{html.escape(active_tab)}">
          <input type="hidden" name="action" value="regen_crypto">
          <button type="submit" class="btn btn-sm">Regenerate Soal Crypto</button>
        </form>
      </div>
    </div>
    {cry_cards}
    <details><summary>Lihat Isi 03_crypto/challenges.txt</summary><pre>{crypto_txt}</pre></details>
  </div>

  {'<div class="section">' if active_tab in ('all','re') else '<div class="section" style="display:none">'}
    <h2>4. Lab Reverse Engineering & Misc</h2>
    {rev_cards}
    <details><summary>Lihat Kode: 04_re_misc/vault_check.py</summary><pre>{vault_py}</pre></details>
    <details><summary>Lihat Kode: 04_re_misc/decoder_mystery.py</summary><pre>{decoder_py}</pre></details>
  </div>

  {'<div class="section">' if active_tab in ('all','hardening') else '<div class="section" style="display:none">'}
    <h2>5. Lab Linux Hardening & Audit</h2>
    <div class="engine-bar">
      <div>Docker Container Lab: <code>{html.escape(dk_status)}</code></div>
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
      <strong>Inspeksi 5 File Konfigurasi Server (Simulasi Tanpa Docker)</strong>
      <p class="brief">Buka file-file di bawah ini, lalu isi 5 pertanyaan audit untuk mendapatkan flag HRD-01:</p>
      {cfg_blocks}
      {f'<div class="alert alert-ok" style="margin-top:10px;">{html.escape(hrd_result)}</div>' if hrd_result else ''}
      <form method="POST" action="/audit" class="grid-q">
        <input type="hidden" name="tab" value="{html.escape(active_tab)}">
        <div class="q-item"><label>1. [sshd_config] Setting apa yang harus diubah ke 'no' agar root tidak bisa login SSH langsung?</label><input name="q1" required></div>
        <div class="q-item"><label>2. [sudoers] Nama user yang memiliki akses berbahaya 'NOPASSWD: ALL'?</label><input name="q2" required></div>
        <div class="q-item"><label>3. [crontab] Nama file script mencurigakan di /tmp yang jalan tiap menit?</label><input name="q3" required></div>
        <div class="q-item"><label>4. [ufw_status.txt] Service plaintext berbahaya yang terbuka di port 23?</label><input name="q4" required></div>
        <div class="q-item"><label>5. [passwd_info.txt] Nama user mencurigakan dengan UID 0 (setara root)?</label><input name="q5" required></div>
        <div><button type="submit" class="btn btn-primary">Periksa Jawaban Audit</button></div>
      </form>
    </div>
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
            ok, msg = False, "Aksi tidak dikenal."
            if action == "start_web":
                ok, msg = start_web_engine()
            elif action == "stop_web":
                ok, msg = stop_web_engine()
            elif action == "regen_forensics":
                res = subprocess.run([sys.executable, os.path.join(BASE_DIR, "02_forensics", "generate_forensics.py")], cwd=BASE_DIR)
                ok = res.returncode == 0
                msg = "File Forensics berhasil dibuat ulang!" if ok else "Gagal membuat file Forensics."
            elif action == "regen_crypto":
                res = subprocess.run([sys.executable, os.path.join(BASE_DIR, "03_crypto", "generate_crypto.py")], cwd=BASE_DIR)
                ok = res.returncode == 0
                msg = "Soal Crypto berhasil dibuat ulang!" if ok else "Gagal membuat soal Crypto."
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
            checks = [
                ("permitrootlogin", data.get("q1", "")),
                ("magang", data.get("q2", "")),
                ("hidden_backup.sh", data.get("q3", "")),
                ("telnet", data.get("q4", "")),
                ("backdoor_svc", data.get("q5", "")),
            ]
            score = sum(1 for key, val in checks if key in val.strip().lower())
            if score == 5:
                hrd = "SEMPURNA (5/5)! Flag HRD-01: LKS{hardening_linux_amankan_server}"
                self.send_html(render_page(flash_msg="Audit Hardening 5/5 benar! Cek flag HRD-01 di kotak hijau.", flash_ok=True, active_tab=tab, hrd_result=hrd))
            else:
                self.send_html(render_page(flash_msg=f"Skor audit baru {score}/5. Periksa lagi file konfigurasi!", flash_ok=False, active_tab=tab))

        elif self.path == "/reset":
            check_flag.save_progress(set())
            self.send_html(render_page(flash_msg="Progres skor berhasil di-reset.", flash_ok=True, active_tab=tab))

        else:
            self.send_html(b"404 Not Found", 404)

    def log_message(self, format, *args):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), DashboardHandler)
    print(f"Lab Command Center berjalan di http://{HOST}:{PORT} (Tekan Ctrl+C untuk berhenti)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nMenghentikan dashboard dan semua engine lab...")
        cleanup_engines()
