# Modul 6: Binary Exploitation / PWN (SCL Arena — Format Flag: SCL{...})

Jalankan service TCP PWN (atau aktifkan lewat Dashboard):
```bash
python 06_pwn/server.py
```
Akses dari Kali Linux menggunakan: `nc <IP> 8086` atau `pwntools`.
Baca source code referensi di `06_pwn/vuln_source.c`.

## Daftar Tantangan
1. **PWN-01 (150 pts) — Buffer Overflow (Overwrite Variabel)**:  
   `buf[16]` diikuti oleh variabel `int is_admin`. Kirim input lebih dari 16 byte untuk menimpa `is_admin`.
2. **PWN-02 (200 pts) — Integer Overflow (Signed 32-bit)**:  
   Manfaatkan input negatif atau overflow 32-bit pada perkalian `qty * harga_flag` agar `total <= saldo`.
3. **PWN-03 (250 pts) — Format String Leak (`printf(input)`)**:  
   Gunakan format specifier (`%p`, `%x`, atau `%s`) untuk membocorkan isi stack yang menyimpan flag.
