# Soal REV-02: Analisis fungsi encode() di bawah ini dan balikkan prosesnya!

ENCODED_DATA = [
    102, 86, 89, 142, 135, 112, 131, 112, 135, 134, 112, 106, 112, 123, 114,
    124, 123, 112, 112, 135, 124, 123, 114, 106, 121, 122, 114, 124, 126, 116,
    106, 113, 116, 134, 116, 135, 136
]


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
