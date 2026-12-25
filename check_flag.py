import hashlib
import json
import os

import flag_engine

PROGRESS_FILE = os.path.join(os.path.dirname(__file__), ".lab_progress.json")

# Metadata 31 tantangan (hash SHA-256 dimuat dinamis per instalasi dari flag_engine)
CHALLENGE_LIST = {
    "WEB-01": ("Web: Login Portal Admin (SQLi)", 100),
    "WEB-02": ("Web: Rapor Siswa Rahasia (IDOR)", 100),
    "WEB-03": ("Web: Viewer Dokumen (Path Traversal)", 150),
    "WEB-04": ("Web: Panel Pengurus (Weak Cookie)", 150),
    "WEB-05": ("Web: Recon & Backup File (/robots.txt)", 150),
    "WEB-06": ("Web: UNION SQL Injection (/search)", 150),
    "WEB-07": ("Web: OS Command Injection (/ping)", 200),
    "WEB-08": ("Web: JWT Weak Secret / alg=none (/jwt)", 200),
    "WEB-09": ("Web: Reflected XSS (/xss)", 150),
    "WEB-10": ("Web: Server-Side Template Injection (/ssti)", 200),
    "WEB-11": ("Web: Server-Side Request Forgery (/fetch)", 200),
    "WEB-12": ("Web: Broken Access Control (/admin_api)", 200),
    "FOR-01": ("Forensics: Metadata Gambar", 100),
    "FOR-02": ("Forensics: File Tersembunyi di PNG", 150),
    "FOR-03": ("Forensics: Analisis Log HTTP", 150),
    "FOR-04": ("Forensics: Magic Bytes PNG Rusak", 150),
    "FOR-05": ("Forensics: Analisis PCAP Wireshark", 150),
    "FOR-06": ("Forensics: Carving USB Raw Image", 200),
    "CRY-01": ("Crypto: Warmup Encoding Berlapis", 50),
    "CRY-02": ("Crypto: Single-Byte XOR", 100),
    "CRY-03": ("Crypto: Crack Password MD5", 100),
    "CRY-04": ("Crypto: Mini RSA", 150),
    "CRY-05": ("Crypto: RSA Small Exponent (e=3)", 150),
    "CRY-06": ("Crypto: RSA Fermat (p dan q Dekat)", 200),
    "CRY-07": ("Crypto: RSA Unbalanced (Pollard Rho)", 200),
    "REV-01": ("Reverse: Cek Serial Key", 100),
    "REV-02": ("Reverse: Dekoder Obfuscated", 150),
    "HRD-01": ("Hardening: Audit Konfigurasi Server", 200),
    "PWN-01": ("PWN: Buffer Overflow (Overwrite Admin)", 150),
    "PWN-02": ("PWN: Integer Overflow (Shop Balance)", 200),
    "PWN-03": ("PWN: Format String Stack Leak", 250),
}


def get_challenges() -> dict[str, tuple[str, int, str]]:
    hashes = flag_engine.get_hashes()
    return {
        cid: (title, pts, hashes.get(cid, ""))
        for cid, (title, pts) in CHALLENGE_LIST.items()
    }


# Backward-compatible reference (auto-refreshed via refresh_challenges())
CHALLENGES = get_challenges()


def refresh_challenges() -> dict[str, tuple[str, int, str]]:
    global CHALLENGES
    CHALLENGES = get_challenges()
    return CHALLENGES


def load_progress():
    if os.path.exists(PROGRESS_FILE):
        with open(PROGRESS_FILE, "r", encoding="utf-8") as f:
            return set(json.load(f))
    return set()


def save_progress(solved):
    with open(PROGRESS_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(solved), f, indent=2)


def sha256(text):
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def print_status(solved):
    chals = refresh_challenges()
    total_pts = sum(v[1] for v in chals.values())
    earned_pts = sum(chals[k][1] for k in solved if k in chals)
    print("\n" + "=" * 62)
    print(f" SCOREBOARD SCL ARENA - SIMPLE CTF LAB ({len(solved)}/{len(chals)} soal | {earned_pts}/{total_pts} pts)")
    print("=" * 62)
    for cid, (title, pts, _) in chals.items():
        mark = "[OK]" if cid in solved else "[  ]"
        print(f" {mark} {cid:<7} | {pts:>3} pts | {title}")
    print("=" * 62)


def main():
    flag_engine.ensure_session()
    solved = load_progress()
    print_status(solved)
    print("\nMasukkan flag format SCL{...} (atau ketik 'status' / 'exit'):")
    while True:
        try:
            ans = input("\nFlag > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nSemangat latihan di SCL Arena!")
            break
        if not ans:
            continue
        if ans.lower() in ("exit", "quit", "q"):
            break
        if ans.lower() == "status":
            print_status(solved)
            continue

        h = sha256(ans)
        chals = refresh_challenges()
        matched = None
        for cid, (title, pts, expected) in chals.items():
            if h == expected:
                matched = (cid, title, pts)
                break

        if matched:
            cid, title, pts = matched
            if cid in solved:
                print(f"[INFO] {cid} ({title}) sudah pernah diselesaikan.")
            else:
                solved.add(cid)
                save_progress(solved)
                print(f"[BENAR!] +{pts} pts -> {cid}: {title}")
                if len(solved) == len(chals):
                    print("\nSELAMAT! Semua tantangan SCL Arena berhasil kamu selesaikan!")
        else:
            print("[SALAH] Flag tidak cocok. Pastikan format SCL{...} benar.")


if __name__ == "__main__":
    main()
