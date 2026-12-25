import base64
import codecs
import hashlib
import os
import random
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import flag_engine


def is_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 3, 5, 7, 11, 13, 17):
        if a >= n:
            break
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(n: int) -> int:
    if n % 2 == 0:
        n += 1
    while not is_prime(n):
        n += 2
    return n


def main():
    # CRY-01: ROT13 -> Base64
    flag1 = flag_engine.get_flag("CRY-01")
    rot1 = codecs.encode(flag1, "rot_13")
    b64_1 = base64.b64encode(rot1.encode()).decode()

    # CRY-02: Single-byte XOR (key = 0x5A)
    flag2 = flag_engine.get_flag("CRY-02")
    xor_hex = bytes(b ^ 0x5A for b in flag2.encode()).hex()

    # CRY-03: MD5 hash cracking with wordlist (dynamic random password)
    flag3 = flag_engine.get_flag("CRY-03")
    pw3 = flag3[4:-1]
    md5_3 = hashlib.md5(pw3.encode()).hexdigest()
    wordlist = [
        "123456",
        "admin123",
        "password",
        "qwerty",
        "indonesia",
        "sclmaster",
        pw3,
        "cybersecurity",
        "pentest2026",
        "rootadmin",
    ]
    random.shuffle(wordlist)
    with open(os.path.join(BASE_DIR, "wordlist.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(wordlist) + "\n")

    # CRY-04: Mini RSA per-character
    flag4 = flag_engine.get_flag("CRY-04")
    p4, q4, e4 = 61, 53, 17
    n4 = p4 * q4
    cipher4 = [pow(ord(ch), e4, n4) for ch in flag4]

    # CRY-05: RSA Small Public Exponent (e = 3, m^3 < n)
    p5 = next_prime(2**255 + 1234567)
    q5 = next_prime(2**255 + 987654321)
    n5, e5 = p5 * q5, 3
    m5 = int.from_bytes(flag_engine.get_flag("CRY-05").encode(), "big")
    c5 = pow(m5, e5, n5)

    # CRY-06: RSA Fermat Factorization (p dan q dekat)
    p6 = next_prime(2**72 + 777)
    q6 = next_prime(p6 + 4000)
    n6, e6 = p6 * q6, 65537
    m6 = int.from_bytes(flag_engine.get_flag("CRY-06").encode(), "big")
    c6 = pow(m6, e6, n6)

    # CRY-07: RSA Unbalanced (Pollard's Rho)
    p7 = next_prime(2**26 + 31337)
    q7 = next_prime(2**100 + 1337)
    n7, e7 = p7 * q7, 65537
    m7 = int.from_bytes(flag_engine.get_flag("CRY-07").encode(), "big")
    c7 = pow(m7, e7, n7)

    content = f"""# Modul 3: Cryptography — SCL Arena (Format Flag: SCL{{...}})

=== CRY-01 (50 pts): Warmup Encoding Berlapis ===
Pesan terenkripsi:
{b64_1}
Petunjuk: Decode Base64 terlebih dahulu, lalu gunakan ROT13!

=== CRY-02 (100 pts): Single-Byte XOR ===
Ciphertext (Hex):
{xor_hex}
Petunjuk: Plaintext di-XOR dengan 1 byte key (0..255). Gunakan Python untuk mencoba semua kemungkinan (brute-force) dan cari yang berawalan "SCL{{".

=== CRY-03 (100 pts): Crack Password MD5 ===
MD5 Hash:
{md5_3}
Petunjuk: Cari password yang cocok menggunakan file `wordlist.txt` di folder ini.
Format flag: SCL{{password_yang_ditemukan}}

=== CRY-04 (150 pts): Mini RSA ===
Diketahui:
n = {n4}
e = {e4}
ciphertext = {cipher4}
Petunjuk: Faktorkan n menjadi p dan q, hitung phi = (p-1)*(q-1), cari d = pow(e, -1, phi), lalu dekripsi setiap angka dengan pow(c, d, n) dan ubah ke chr().

=== CRY-05 (150 pts): RSA Small Exponent (e=3) ===
Diketahui:
n = {n5}
e = {e5}
ciphertext = {c5}
Petunjuk: Nilai n sangat besar (512-bit), tapi e = 3 dan pesan cukup pendek sehingga m^3 < n. Cari akar pangkat 3 dari ciphertext lalu ubah ke bytes!

=== CRY-06 (200 pts): RSA Fermat (p dan q Dekat) ===
Diketahui:
n = {n6}
e = {e6}
ciphertext = {c6}
Petunjuk: Prima p dan q nilainya berdekatan. Gunakan Fermat Factorization (n = a^2 - b^2) untuk mendapatkan p dan q, lalu dekripsi ke bytes!

=== CRY-07 (200 pts): RSA Unbalanced (Pollard's Rho) ===
Diketahui:
n = {n7}
e = {e7}
ciphertext = {c7}
Petunjuk: Salah satu faktor prima n cukup kecil untuk ditemukan dengan Pollard's Rho. Faktorkan n, hitung d, lalu dekripsi ke bytes!
"""
    with open(os.path.join(BASE_DIR, "challenges.txt"), "w", encoding="utf-8") as f:
        f.write(content)

    print("Berhasil membuat challenges.txt (7 soal SCL) dan wordlist.txt di:", BASE_DIR)


if __name__ == "__main__":
    main()
