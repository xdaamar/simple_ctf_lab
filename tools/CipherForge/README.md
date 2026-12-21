# CipherForge — LKS Cyber Security CLI Toolkit

Toolkit CLI Python 3 murni (tanpa library eksternal) untuk **Encode, Decode, Brute-Force Caesar/XOR, dan Hashing** saat lomba LKS Cyber Security atau CTF.

## Fitur
1. **Base64 & Base32** (Encode / Decode)
2. **Hexadecimal** (Text <-> Hex)
3. **URL Encoding** (Encode / Decode)
4. **Binary** (Text <-> 8-bit Binary)
5. **ROT13 / Caesar Cipher** (termasuk Brute-Force 25 shift)
6. **XOR Cipher** (String/Hex + Single-Byte Brute-Force)
7. **Morse Code**
8. **Hash Generator** (MD5, SHA-1, SHA-256, SHA-512)
9. **Magic Auto-Decode** (uji cepat Base64, Hex, ROT13, URL sekaligus)

## Cara Pakai di Kali Linux
Copy folder `CipherForge/` ke Kali Linux, lalu jalankan:
```bash
chmod +x cipherforge.py
python3 cipherforge.py
```
