# Modul 2: Digital Forensics (LKS Kabupaten SMK)

Semua file soal sudah tersedia di folder `02_forensics/challenges/`.

## Daftar Tantangan
1. **FOR-01 (100 pts) — Metadata Gambar (`banner_lks.png`)**:  
   Ada pesan tersembunyi di dalam metadata/chunk file PNG ini.  
   *Tools yang bisa dipakai:* `strings`, `exiftool`, atau script Python untuk membaca teks di dalam file biner.
2. **FOR-02 (150 pts) — File Tersembunyi (`bukti_foto.png`)**:  
   File gambar ini ukurannya mencurigakan karena ada arsip ZIP yang ditempelkan di belakangnya (*file carving*).  
   *Tools yang bisa dipakai:* `binwalk -e`, `foremost`, atau cari signature ZIP (`PK\x03\x04`) pakai Python lalu ekstrak!
3. **FOR-03 (150 pts) — Analisis Log HTTP (`auth_traffic.log`)**:  
   Seorang penyerang terekam mengirim payload atau kredensial melalui trafik HTTP plaintext. Temukan flag yang bocor di dalam log tersebut!
