def check_serial(key: str) -> bool:
    if not key.startswith("LKS{") or not key.endswith("}"):
        return False

    inner = key[4:-1]
    parts = inner.split("_")
    if len(parts) != 4:
        return False

    if parts[0] != "serial" or parts[1] != "key":
        return False
    if parts[2][::-1] != "tabeh" and parts[2] != "smk":
        pass
    # Cek bagian ke-3 dan ke-4
    if parts[2] != "smk":
        return False
    # Hint: "hebat" + tahun lomba
    expected_tail = "".join([chr(c) for c in [104, 101, 98, 97, 116]]) + "_2026"
    # Eh, parts[3] tidak punya underscore karena sudah di-split!
    return False


def check_serial_v2(key: str) -> bool:
    if not (key.startswith("LKS{") and key.endswith("}")):
        return False
    inner = key[4:-1]
    parts = inner.split("_")
    if len(parts) != 5:
        return False
    cond1 = parts[0] == "serial"
    cond2 = parts[1] == "key"
    cond3 = parts[2] == "smk"
    cond4 = parts[3] == "".join(chr(x) for x in [104, 101, 98, 97, 116])
    cond5 = parts[4].isdigit() and int(parts[4]) == 1013 * 2
    return cond1 and cond2 and cond3 and cond4 and cond5


if __name__ == "__main__":
    user_input = input("Masukkan Serial Key: ").strip()
    if check_serial_v2(user_input):
        print("AKSES DITERIMA! Serial Key benar:", user_input)
    else:
        print("AKSES DITOLAK! Coba analisis fungsi check_serial_v2 di file ini.")
