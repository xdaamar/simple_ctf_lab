import hashlib
import json
import os

PROGRESS_FILE = os.path.join(os.path.dirname(__file__), ".lab_progress.json")

# Hash SHA-256 dari setiap flag agar jawaban tidak langsung terbaca di script ini
CHALLENGES = {
    "WEB-01": ("Web: Login Portal Admin (SQLi)", 100, "c0fc1850ac1877d605079149e806cc47121c5bcc8921b91e0d55240cb0557b36"),
    "WEB-02": ("Web: Rapor Siswa Rahasia (IDOR)", 100, "3dbc23e48e80377cfb9be11b828b555d363cee4a2a6265f95bade12e23aeadd4"),
    "WEB-03": ("Web: Viewer Dokumen (Path Traversal)", 150, "eb9b85ceb2dc20a75a3d33ee69030d3c4b6b8e28e2e238221c8abd1fa0c2dc54"),
    "WEB-04": ("Web: Panel Pengurus (Weak Cookie)", 150, "3b6107d097cfaec812ab970d1bb24e1c56548f212b875b27ad4607312608e710"),
    "WEB-05": ("Web: Recon & Backup File (/robots.txt)", 150, "37149e4c0c96754c0ed5975a046442cea03f863cc0df1e6783542a23b2ab85ae"),
    "WEB-06": ("Web: UNION SQL Injection (/search)", 150, "30509e3049a103c120f5efad7d0581a2a68f6a425ca0edac292202459612b2b5"),
    "WEB-07": ("Web: OS Command Injection (/ping)", 200, "b903d0a9b9a41e92624a11f645663b4bca130bdeb85a96e351c7f9bee65f67db"),
    "WEB-08": ("Web: JWT Weak Secret / alg=none (/jwt)", 200, "01fcfbe6e59426360bbf8615bec7507f2d08db57665c515d45860b53eec86f04"),
    "WEB-09": ("Web: Reflected XSS (/xss)", 150, "cb957d203d9d02674251a272ecc7ad2aca2924f30297bee785ef42f02cf54ad5"),
    "WEB-10": ("Web: Server-Side Template Injection (/ssti)", 200, "4f28e3b0d79a5eb7bc18f87dbcaf5d76ed56179c16b9ec82a26c8a45ad6134cf"),
    "WEB-11": ("Web: Server-Side Request Forgery (/fetch)", 200, "ba7e7e3c8a8704a3dfcf1290e740e6931225a31c592a486736d5277ee84d6ff4"),
    "WEB-12": ("Web: Broken Access Control (/admin_api)", 200, "2c8f5e45ad414d2c114a4e417535747ac4799b1752993cabc88abb53c66f5580"),
    "FOR-01": ("Forensics: Metadata Gambar", 100, "4d04cf7840a8b3f7d69959bb3e43b046f55ff7b5eed2942877e1a374f59dfc74"),
    "FOR-02": ("Forensics: File Tersembunyi di PNG", 150, "f98042093c1a48749a7a2a7a841fd115fd015208d38139bf53a1014534198bb6"),
    "FOR-03": ("Forensics: Analisis Log HTTP", 150, "e9e268314c0824e9cb252f0d3232f06f6ec2e6524cbb1c4346eebd7ccf677219"),
    "FOR-04": ("Forensics: Magic Bytes PNG Rusak", 150, "2abe289679611de5d8769057fc36178f5fd35403c18ca832144f67741a41bb18"),
    "FOR-05": ("Forensics: Analisis PCAP Wireshark", 150, "bde3006e44bbee126a5deda71ec48176215e95368e18e88b563ecf4546e220b0"),
    "FOR-06": ("Forensics: Carving USB Raw Image", 200, "ce851f68ba83b4436a86191eab55c0239b9da07b2e06566d481035291e1368af"),
    "CRY-01": ("Crypto: Warmup Encoding Berlapis", 50, "7d2d07715f0c14e30c4e364d5e3f03ae1e0be09bd30c966200afbbb455ed281f"),
    "CRY-02": ("Crypto: Single-Byte XOR", 100, "a511ceccef70a012e1d94366002c5212e2d199df9c72fcf9bbb40a7f47c449b9"),
    "CRY-03": ("Crypto: Crack Password MD5", 100, "72fc9fad255c5b32561102efef485f97161392e630e669c1290534c9530770f4"),
    "CRY-04": ("Crypto: Mini RSA", 150, "5a5e70de18a9d1692607d6c27117c83b9fc23f70414aedc84baac7101d8d3230"),
    "CRY-05": ("Crypto: RSA Small Exponent (e=3)", 150, "cb40eab358fb6692999919751b6e9dbbf608348426edb0f56b304a4498ed79f4"),
    "CRY-06": ("Crypto: RSA Fermat (p dan q Dekat)", 200, "fb4c7b72a775f0291005de07b5c19d49e1024eeb333e06bfc5448f2e146e03ec"),
    "CRY-07": ("Crypto: RSA Unbalanced (Pollard Rho)", 200, "13170eca41257f1cf2b70883738b37169825e74df28c426549e2d7c8d68e7ead"),
    "REV-01": ("Reverse: Cek Serial Key", 100, "a38b7b2fddd4c7fd295fcc8183ed5223f4cfef05901e56d4d87be5ba55be867a"),
    "REV-02": ("Reverse: Dekoder Obfuscated", 150, "06e47f432bffff4074d7f6c15023c89cee4832348310cbf63a027f01a964b36e"),
    "HRD-01": ("Hardening: Audit Konfigurasi Server", 200, "d43fed4faa501233a1453c0695254b01daec46e28e9cbe31ecd82f6446a41031"),
    "PWN-01": ("PWN: Buffer Overflow (Overwrite Admin)", 150, "a822a70112c2d16994866023eacc505dfafc4a0dc6922787687d3c2540b5a3ef"),
    "PWN-02": ("PWN: Integer Overflow (Shop Balance)", 200, "e5e018b56c8441063bb3eef228a4344765a17e492f10a80906fc58b8834e8ecf"),
    "PWN-03": ("PWN: Format String Stack Leak", 250, "52aaf3acdc480d031f4aaf6dabcb1b48c2adc427fedd90d2e805a6c20e3f6621"),
}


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
    total_pts = sum(v[1] for v in CHALLENGES.values())
    earned_pts = sum(CHALLENGES[k][1] for k in solved if k in CHALLENGES)
    print("\n" + "=" * 62)
    print(f" SCOREBOARD SCL ARENA — SIMPLE CTF LAB ({len(solved)}/{len(CHALLENGES)} soal | {earned_pts}/{total_pts} pts)")
    print("=" * 62)
    for cid, (title, pts, _) in CHALLENGES.items():
        mark = "[OK]" if cid in solved else "[  ]"
        print(f" {mark} {cid:<7} | {pts:>3} pts | {title}")
    print("=" * 62)


def main():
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
        matched = None
        for cid, (title, pts, expected) in CHALLENGES.items():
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
                if len(solved) == len(CHALLENGES):
                    print("\nSELAMAT! Semua tantangan SCL Arena berhasil kamu selesaikan!")
        else:
            print("[SALAH] Flag tidak cocok. Pastikan format SCL{...} benar.")


if __name__ == "__main__":
    main()
