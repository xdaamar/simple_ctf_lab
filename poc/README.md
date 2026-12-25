# Catatan & PoC SCL Arena — Simple CTF Lab

Kumpulan catatan teknik, payload, dan PoC lengkap untuk 6 modul pembelajaran:

1. **`01_web_exploitation/`**
   - `WEB-01_SQLi_Login_poc.txt` — SQL Injection Login Bypass
   - `WEB-02_IDOR_ffuf_poc.txt` — IDOR fuzzing dengan `ffuf`
   - `WEB-03_PathTraversal_poc.txt` — Path Traversal (`../`)
   - `WEB-04_WeakCookie_poc.txt` — Manipulasi Cookie Base64
   - `WEB-05_Robots_Backup_poc.txt` — Recon `/robots.txt` & file backup
   - `WEB-06_SQLi_Union_poc.txt` — UNION-Based SQL Injection
   - `WEB-07_CmdInjection_poc.txt` — OS Command Injection
   - `WEB-08_JWT_Bypass_poc.txt` — JWT `alg: none` & Weak Secret
   - `WEB-09_XSS_Reflected_poc.txt` — Reflected XSS
   - `WEB-10_SSTI_Template_poc.txt` — Server-Side Template Injection
   - `WEB-11_SSRF_Internal_poc.txt` — Server-Side Request Forgery
   - `WEB-12_BrokenAccess_poc.txt` — Broken Access Control (Header / Method Bypass)

2. **`02_forensics/`**
   - `FOR-01_PNG_Metadata_poc.txt` — Metadata PNG (`strings` / `exiftool`)
   - `FOR-02_Binwalk_Stego_poc.txt` — File carving ZIP di dalam PNG pakai `binwalk`
   - `FOR-03_HTTP_Log_poc.txt` — Analisis log HTTP plaintext
   - `FOR-04_MagicBytes_PNG_poc.txt` — Perbaikan magic bytes PNG rusak
   - `FOR-05_PCAP_Wireshark_poc.txt` — Analisis PCAP (`wireshark` / `tshark`)
   - `FOR-06_DiskCarving_poc.txt` — File carving raw disk image

3. **`03_crypto/`**
   - `CRY-01_Base64_ROT13_poc.txt` — Encoding berlapis Base64 + ROT13
   - `CRY-02_SingleByte_XOR_poc.txt` — Brute-force Single-Byte XOR
   - `CRY-03_MD5_Wordlist_poc.txt` — Dictionary attack hash MD5
   - `CRY-04_Mini_RSA_poc.txt` — Mini RSA (faktorisasi `n` kecil)
   - `CRY-05_RSA_SmallE_poc.txt` — RSA Small Exponent (`e=3`, `m^3 < n`)
   - `CRY-06_RSA_Fermat_poc.txt` — RSA Fermat Factorization (`p` dan `q` berdekatan)
   - `CRY-07_RSA_PollardRho_poc.txt` — RSA Unbalanced (Pollard's Rho)

4. **`04_re_misc/`**
   - `REV-01_SerialKey_poc.txt` — Analisis constraint serial key
   - `REV-02_Decoder_poc.txt` — Membalikkan operasi encode (LIFO)

5. **`05_hardening/`**
   - `HRD-01_Audit_poc.txt` — Audit 5 file konfigurasi server Linux

6. **`06_pwn/`**
   - `PWN-01_BOF_Admin_poc.txt` — Buffer Overflow (overwrite variabel)
   - `PWN-02_IntOverflow_poc.txt` — Integer Overflow (signed 32-bit)
   - `PWN-03_FormatString_poc.txt` — Format String Stack Leak
