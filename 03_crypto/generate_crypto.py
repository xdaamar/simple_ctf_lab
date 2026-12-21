import base64
import codecs
import hashlib
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def main():
    # CRY-01: ROT13 -> Base64
    flag1 = "LKS{rot13_dan_base64_warmup_lks}"
    rot1 = codecs.encode(flag1, "rot_13")
    b64_1 = base64.b64encode(rot1.encode()).decode()

    # CRY-02: Single-byte XOR (key = 0x5A)
    flag2 = "LKS{xor_satu_byte_bruteforce_ez}"
    xor_hex = bytes(b ^ 0x5A for b in flag2.encode()).hex()

    # CRY-03: MD5 hash cracking with wordlist
    pw3 = "smkbisa2026"
    md5_3 = hashlib.md5(pw3.encode()).hexdigest()
    wordlist = [
        "123456",
        "admin123",
        "password",
        "qwerty",
        "indonesia",
        "smkhebat",
        "smkbisa2026",
        "cybersecurity",
        "lks2026",
        "tkj123",
    ]
    with open(os.path.join(BASE_DIR, "wordlist.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(wordlist) + "\n")

    # CRY-04: Mini RSA per-character
    flag4 = "LKS{rsa_kecil_ez}"
    p, q, e = 61, 53, 17
    n = p * q
    cipher4 = [pow(ord(ch), e, n) for ch in flag4]

    content = f"""# Modul 3: Cryptography (LKS Kabupaten SMK)

=== CRY-01 (50 pts): Warmup Encoding Berlapis ===
Pesan terenkripsi:
{b64_1}
Petunjuk: Decode Base64 terlebih dahulu, lalu gunakan ROT13!

=== CRY-02 (100 pts): Single-Byte XOR ===
Ciphertext (Hex):
{xor_hex}
Petunjuk: Plaintext di-XOR dengan 1 byte key (0..255). Gunakan Python untuk mencoba semua kemungkinan (brute-force) dan cari yang berawalan "LKS{{".

=== CRY-03 (100 pts): Crack Password MD5 ===
MD5 Hash:
{md5_3}
Petunjuk: Cari password yang cocok menggunakan file `wordlist.txt` di folder ini.
Format flag: LKS{{password_yang_ditemukan}}

=== CRY-04 (150 pts): Mini RSA ===
Diketahui:
n = {n}
e = {e}
ciphertext = {cipher4}
Petunjuk: Faktorkan n menjadi p dan q, hitung phi = (p-1)*(q-1), cari d = pow(e, -1, phi), lalu dekripsi setiap angka dengan pow(c, d, n) dan ubah ke chr().
"""
    with open(os.path.join(BASE_DIR, "challenges.txt"), "w", encoding="utf-8") as f:
        f.write(content)

    print("Berhasil membuat challenges.txt dan wordlist.txt di:", BASE_DIR)


if __name__ == "__main__":
    main()
