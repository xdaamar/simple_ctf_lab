import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import flag_engine

OUT_DIR = os.path.join(BASE_DIR, "challenges")
os.makedirs(OUT_DIR, exist_ok=True)


def main():
    # REV-01: Format dinamis SCL{serial_key_scl_hebat_<EVEN_NUM>}
    flag1 = flag_engine.get_flag("REV-01")
    tail_num = int(flag1[4:-1].split("_")[-1])
    half_num = tail_num // 2

    vault_code = f'''def check_serial(key: str) -> bool:
    if not key.startswith("SCL{{") or not key.endswith("}}"):
        return False

    inner = key[4:-1]
    parts = inner.split("_")
    if len(parts) != 4:
        return False

    if parts[0] != "serial" or parts[1] != "key":
        return False
    if parts[2] != "scl":
        return False
    return False


def check_serial_v2(key: str) -> bool:
    if not (key.startswith("SCL{{") and key.endswith("}}")):
        return False
    inner = key[4:-1]
    parts = inner.split("_")
    if len(parts) != 5:
        return False
    cond1 = parts[0] == "serial"
    cond2 = parts[1] == "key"
    cond3 = parts[2] == "scl"
    cond4 = parts[3] == "".join(chr(x) for x in [104, 101, 98, 97, 116])
    cond5 = parts[4].isdigit() and int(parts[4]) == {half_num} * 2
    return cond1 and cond2 and cond3 and cond4 and cond5


if __name__ == "__main__":
    user_input = input("Masukkan Serial Key: ").strip()
    if check_serial_v2(user_input):
        print("AKSES DITERIMA! Serial Key benar:", user_input)
    else:
        print("AKSES DITOLAK! Coba analisis fungsi check_serial_v2 di file ini.")
'''
    with open(os.path.join(OUT_DIR, "vault_check.py"), "w", encoding="utf-8") as f:
        f.write(vault_code)

    # REV-02: Encode dinamis (ord(ch) ^ 0x05) + 16
    flag2 = flag_engine.get_flag("REV-02")
    encoded = [(ord(ch) ^ 0x05) + 16 for ch in flag2]

    decoder_code = f'''# Soal REV-02: Analisis fungsi encode() di bawah ini dan balikkan prosesnya!

ENCODED_DATA = {encoded}


def encode(text: str) -> list[int]:
    # Setiap karakter di-XOR dengan 0x05 lalu ditambah 16
    # Wait: pastikan urutan operasi saat membalikkan (reverse)!
    res = []
    for ch in text:
        val = (ord(ch) ^ 0x05) + 16
        res.append(val)
    return res


if __name__ == "__main__":
    guess = input("Masukkan tebakan flag: ").strip()
    if encode(guess) == ENCODED_DATA:
        print("BENAR! Flag kamu valid.")
    else:
        print("SALAH! Coba tulis script Python untuk membalikkan fungsi encode().")
'''
    with open(os.path.join(OUT_DIR, "decoder_mystery.py"), "w", encoding="utf-8") as f:
        f.write(decoder_code)

    print("Berhasil membuat 2 file tantangan Reverse Engineering di:", OUT_DIR)


if __name__ == "__main__":
    main()
