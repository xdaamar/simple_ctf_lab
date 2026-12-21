#!/usr/bin/env python3
"""CipherForge - LKS Cyber Security CLI Encode/Decode Toolkit (Pure Python 3)."""

import base64
import codecs
import hashlib
import urllib.parse

BANNER = r"""
   _____ _       _               ______                    
  / ____(_)     | |             |  ____|                   
 | |     _ _ __ | |__   ___ _ __| |__ ___  _ __ __ _  ___  
 | |    | | '_ \| '_ \ / _ \ '__|  __/ _ \| '__/ _` |/ _ \ 
 | |____| | |_) | | | |  __/ |  | | | (_) | | | (_| |  __/ 
  \_____|_| .__/|_| |_|\___|_|  |_|  \___/|_|  \__, |\___| 
          | |                                   __/ |      
          |_|   LKS Cyber Security CLI Toolkit |___/       
"""

MORSE_MAP = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..", "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....", "6": "-....", "7": "--...",
    "8": "---..", "9": "----.", " ": "/",
}
MORSE_REV = {v: k for k, v in MORSE_MAP.items()}


def caesar_shift(text: str, shift: int) -> str:
    res = []
    for ch in text:
        if "a" <= ch <= "z":
            res.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            res.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            res.append(ch)
    return "".join(res)


def ask_mode() -> str:
    print("  [1] Encode")
    print("  [2] Decode")
    return input("Pilih mode (1/2): ").strip()


def handle_base64():
    m = ask_mode()
    data = input("Input teks: ").strip()
    if m == "1":
        print("\n[+] Hasil Base64:", base64.b64encode(data.encode()).decode())
    elif m == "2":
        padded = data + "=" * (-len(data) % 4)
        print("\n[+] Hasil Decode:", base64.b64decode(padded).decode("utf-8", errors="replace"))


def handle_base32():
    m = ask_mode()
    data = input("Input teks: ").strip()
    if m == "1":
        print("\n[+] Hasil Base32:", base64.b32encode(data.encode()).decode())
    elif m == "2":
        padded = data.upper() + "=" * (-len(data) % 8)
        print("\n[+] Hasil Decode:", base64.b32decode(padded).decode("utf-8", errors="replace"))


def handle_hex():
    m = ask_mode()
    data = input("Input teks/hex: ").strip()
    if m == "1":
        print("\n[+] Hasil Hex:", data.encode().hex())
    elif m == "2":
        clean = data.replace(" ", "").replace("0x", "")
        print("\n[+] Hasil Decode:", bytes.fromhex(clean).decode("utf-8", errors="replace"))


def handle_url():
    m = ask_mode()
    data = input("Input URL/teks: ").strip()
    if m == "1":
        print("\n[+] Hasil URL Encode:", urllib.parse.quote(data, safe=""))
    elif m == "2":
        print("\n[+] Hasil URL Decode:", urllib.parse.unquote(data))


def handle_binary():
    m = ask_mode()
    data = input("Input teks/biner: ").strip()
    if m == "1":
        print("\n[+] Hasil Binary:", " ".join(format(b, "08b") for b in data.encode()))
    elif m == "2":
        bits = data.replace(" ", "")
        chars = [chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits), 8)]
        print("\n[+] Hasil Decode:", "".join(chars))


def handle_caesar():
    print("  [1] ROT13")
    print("  [2] Caesar Shift Custom (1-25)")
    print("  [3] Brute-Force Semua 25 Shift")
    sub = input("Pilih (1/2/3): ").strip()
    data = input("Input teks: ")
    if sub == "1":
        print("\n[+] Hasil ROT13:", codecs.encode(data, "rot_13"))
    elif sub == "2":
        shift = int(input("Masukkan shift (+ untuk encode, - untuk decode): ").strip())
        print(f"\n[+] Shift {shift}:", caesar_shift(data, shift))
    elif sub == "3":
        print("\n--- Hasil Brute-Force Caesar ---")
        for s in range(1, 26):
            print(f"Shift {s:2d}: {caesar_shift(data, s)}")


def handle_xor():
    print("  [1] XOR String/Hex dengan Key")
    print("  [2] Brute-Force Single-Byte XOR (Input Hex)")
    sub = input("Pilih (1/2): ").strip()
    if sub == "1":
        fmt = input("Format input (text/hex): ").strip().lower()
        raw = input("Input data: ").strip()
        key = input("Key string: ").encode()
        buf = bytes.fromhex(raw.replace(" ", "")) if fmt == "hex" else raw.encode()
        out = bytes(b ^ key[i % len(key)] for i, b in enumerate(buf))
        print("\n[+] Output Hex :", out.hex())
        print("[+] Output Text:", out.decode("utf-8", errors="replace"))
    elif sub == "2":
        raw_hex = input("Input Hex Ciphertext: ").strip().replace(" ", "")
        buf = bytes.fromhex(raw_hex)
        print("\n--- Kandidat ASCII Printable ---")
        for k in range(256):
            dec = bytes(b ^ k for b in buf)
            if all(32 <= c <= 126 for c in dec):
                print(f"Key 0x{k:02x} ({k:3d}): {dec.decode()}")


def handle_morse():
    m = ask_mode()
    data = input("Input teks/morse: ").strip()
    if m == "1":
        print("\n[+] Hasil Morse:", " ".join(MORSE_MAP.get(c, "?") for c in data.upper()))
    elif m == "2":
        print("\n[+] Hasil Decode:", "".join(MORSE_REV.get(tok, "?") for tok in data.split()))


def handle_hash():
    data = input("Input teks yang mau di-hash: ").encode()
    print("\n[+] MD5   :", hashlib.md5(data).hexdigest())
    print("[+] SHA1  :", hashlib.sha1(data).hexdigest())
    print("[+] SHA256:", hashlib.sha256(data).hexdigest())
    print("[+] SHA512:", hashlib.sha512(data).hexdigest())


def handle_magic():
    data = input("Input string misterius: ").strip()
    print("\n--- Magic Auto-Decode ---")
    try:
        padded = data + "=" * (-len(data) % 4)
        print("Base64 :", base64.b64decode(padded).decode("utf-8", errors="replace"))
    except Exception:
        print("Base64 : (tidak valid)")
    try:
        print("Hex    :", bytes.fromhex(data.replace(" ", "")).decode("utf-8", errors="replace"))
    except Exception:
        print("Hex    : (tidak valid)")
    print("ROT13  :", codecs.encode(data, "rot_13"))
    print("URL    :", urllib.parse.unquote(data))


MENU = {
    "1": ("Base64 (Encode / Decode)", handle_base64),
    "2": ("Base32 (Encode / Decode)", handle_base32),
    "3": ("Hexadecimal (Text <-> Hex)", handle_hex),
    "4": ("URL Encoding (Encode / Decode)", handle_url),
    "5": ("Binary (Text <-> 0101)", handle_binary),
    "6": ("ROT13 / Caesar Cipher + Brute-Force", handle_caesar),
    "7": ("XOR Cipher + Single-Byte Brute-Force", handle_xor),
    "8": ("Morse Code (Text <-> Morse)", handle_morse),
    "9": ("Hash Generator (MD5 / SHA1 / SHA256 / SHA512)", handle_hash),
    "10": ("Magic Auto-Decode (Coba semua cepat)", handle_magic),
}


def main():
    print(BANNER)
    while True:
        print("\n================ MENU CIPHERFORGE ================")
        for k, (label, _) in MENU.items():
            print(f"  [{k:>2}] {label}")
        print("  [ 0] Keluar")
        print("==================================================")

        choice = input("Pilih nomor > ").strip()
        if choice == "0":
            print("Sampai jumpa & semoga juara LKS!")
            break
        if choice not in MENU:
            print("[!] Pilihan tidak valid.")
            continue
        try:
            MENU[choice][1]()
        except Exception as e:
            print(f"[!] Error: {e}")


if __name__ == "__main__":
    main()
