import hashlib
import json
import os

PROGRESS_FILE = os.path.join(os.path.dirname(__file__), ".lab_progress.json")

# Hash SHA-256 dari setiap flag agar jawaban tidak langsung terbaca di script ini
CHALLENGES = {
    "WEB-01": ("Web: Login Portal Admin (SQLi)", 100, "b30a4c38658d490c2317f183b2a6e09a29dba928eb1033979a6c35adf5b52a81"),
    "WEB-02": ("Web: Rapor Siswa Rahasia (IDOR)", 100, "6899ad8bdc512230d6e503e24345d2fb4aef931ed2e14ec790935bfabd64a208"),
    "WEB-03": ("Web: Viewer Dokumen (Path Traversal)", 150, "995aa3e16ccf3f789dd01d41e713132e527b268cced0654a75b89b11547cf854"),
    "WEB-04": ("Web: Panel Pengurus (Weak Cookie)", 150, "fd3f4a11b98dfca5e79b9a7c8430b27ffbc9907ed88c6a6a2613752ef198632d"),
    "WEB-05": ("Web: Recon & Backup File (/robots.txt)", 150, "b7591448b485a52832697cbaf1907c9617f86c66620ca830800ffa4b4bd42a5a"),
    "WEB-06": ("Web: UNION SQL Injection (/search)", 150, "63414210dc60251e3c543492371660ab85f91354dde677a48f1961396e232280"),
    "WEB-07": ("Web: OS Command Injection (/ping)", 200, "7decbecca46e69f4b61d3057047e91733947c765be1f7a93982bd6102ab4d8a3"),
    "WEB-08": ("Web: JWT Weak Secret / alg=none (/jwt)", 200, "5b40ed3fe1d5499dd6e1c3c793c4e292b8037cd0eb9cfbda31e00f5f37eb3de9"),
    "WEB-09": ("Web: Reflected XSS (/xss)", 150, "10e7886517666f052fc887998fdf06a653facd62916826eb7bb1652cd542a0e1"),
    "WEB-10": ("Web: Server-Side Template Injection (/ssti)", 200, "d38a591205810d75f7114cb00aaee4d7ff1d396fab9951ba002422ecbe3510ad"),
    "WEB-11": ("Web: Server-Side Request Forgery (/fetch)", 200, "fb125fd83c6a53e6ead2daa41779b6720efc1ca2b0092a82c836d1724461e996"),
    "WEB-12": ("Web: Broken Access Control (/admin_api)", 200, "0604f517122d6ce5a63df0340604f3c970a13ba96c1e1c5417add992932b0057"),
    "FOR-01": ("Forensics: Metadata Gambar", 100, "d722aa48bc5ca0b217e0422040b9f912c741bccb3811ddfe20ad4d5e07298c4b"),
    "FOR-02": ("Forensics: File Tersembunyi di PNG", 150, "92924edd850adc3676282ab5037ba788f7987c0d9dc7a3a782d3817c9153db49"),
    "FOR-03": ("Forensics: Analisis Log HTTP", 150, "9d66b0f36bb5d7870246f66529df003b8a35cfcc6d793070c03ca9faac0a4f85"),
    "FOR-04": ("Forensics: Magic Bytes PNG Rusak", 150, "56af1cfa1a63836a3e6abb1e3e19f44a66448a8f355602ed64ef0084e231f13a"),
    "FOR-05": ("Forensics: Analisis PCAP Wireshark", 150, "03901c922266f8c81f5ba4a9e1dd47c0e7f346f73b6c7f1061800931dff4a32f"),
    "FOR-06": ("Forensics: Carving USB Raw Image", 200, "37f99872c188c752e2f59a2e3228872a995f4e45ed72036ace6c2f3a72bcfb2c"),
    "CRY-01": ("Crypto: Warmup Encoding Berlapis", 50, "6e7c346ee433bac51a600dcb94333ab6fded92a50e117df1acaf8d4dc5956c0f"),
    "CRY-02": ("Crypto: Single-Byte XOR", 100, "016ed6ca4d73361d8a48b0435128d789417916a0b4ccaeef2ff0708fe9d1e133"),
    "CRY-03": ("Crypto: Crack Password MD5", 100, "d8dce2213bdf7275786218e78749c5cf6bb2eb3c5dca9054604386647170971e"),
    "CRY-04": ("Crypto: Mini RSA", 150, "89630f27ef1dc1bdc4eac8a6955a43d38977b8a84beed219e1a2c35b9b96734c"),
    "CRY-05": ("Crypto: RSA Small Exponent (e=3)", 150, "b8dc121be8f061b5bd49c59665ae701b32eafb3a21521b4cebc6fd3d634cf29f"),
    "CRY-06": ("Crypto: RSA Fermat (p dan q Dekat)", 200, "bb3e202f3e1de3562bf4a91b32025399febe600d0d10ab809e040cb9e9e7193a"),
    "CRY-07": ("Crypto: RSA Unbalanced (Pollard Rho)", 200, "92cbe5d4fe6923762aa78cba891614cbadc5f45bdaeb90e5a302db497a9b75c2"),
    "REV-01": ("Reverse: Cek Serial Key", 100, "3b236d5df4c79545b2adaf3e3b6c1f82569056ce6ff0402316a136830dadc45b"),
    "REV-02": ("Reverse: Dekoder Obfuscated", 150, "27effc8bad3e6de8bafc80f3547ca29a593bb39129f4f406659c073fb7410ddb"),
    "HRD-01": ("Hardening: Audit Konfigurasi Server", 200, "b9e9b592a6e40561751107c295990da9f78f0fbef3eda8c2e03dd20e556bb29a"),
    "PWN-01": ("PWN: Buffer Overflow (Overwrite Admin)", 150, "0a8688134505a985551d88ba7bc71e514a2744894c5e77129e8271e84a88df1e"),
    "PWN-02": ("PWN: Integer Overflow (Shop Balance)", 200, "88e982921620e44d5b7b7e5a8d4656d0c7a019275d904995d05d7f62d85d5392"),
    "PWN-03": ("PWN: Format String Stack Leak", 250, "a8ac2c53949fa02e00a533a4d5e1a13b9640796c81c4adf58bddac9b44897db8"),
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
    print(f" SCOREBOARD LAB LKS CYBER SECURITY ({len(solved)}/{len(CHALLENGES)} soal | {earned_pts}/{total_pts} pts)")
    print("=" * 62)
    for cid, (title, pts, _) in CHALLENGES.items():
        mark = "[OK]" if cid in solved else "[  ]"
        print(f" {mark} {cid:<7} | {pts:>3} pts | {title}")
    print("=" * 62)


def main():
    solved = load_progress()
    print_status(solved)
    print("\nMasukkan flag format LKS{...} (atau ketik 'status' / 'exit'):")
    while True:
        try:
            ans = input("\nFlag > ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nSemangat latihan LKS-nya!")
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
                    print("\nSELAMAT! Semua tantangan Lab LKS Kabupaten berhasil kamu selesaikan!")
        else:
            print("[SALAH] Flag tidak cocok. Pastikan format LKS{...} benar.")


if __name__ == "__main__":
    main()
