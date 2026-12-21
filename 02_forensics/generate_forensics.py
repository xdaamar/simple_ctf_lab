import base64
import io
import os
import struct
import zipfile
import zlib

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "challenges")
os.makedirs(OUT_DIR, exist_ok=True)


def make_chunk(chunk_type: bytes, data: bytes) -> bytes:
    chunk = chunk_type + data
    return struct.pack(">I", len(data)) + chunk + struct.pack(">I", zlib.crc32(chunk) & 0xFFFFFFFF)


def create_minimal_png(width=64, height=64, rgb=(30, 144, 255), text_comment=None) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_row = b"\x00" + bytes(rgb) * width
    idat = zlib.compress(raw_row * height)
    parts = [
        b"\x89PNG\r\n\x1a\n",
        make_chunk(b"IHDR", ihdr),
    ]
    if text_comment:
        parts.append(make_chunk(b"tEXt", text_comment))
    parts.append(make_chunk(b"IDAT", idat))
    parts.append(make_chunk(b"IEND", b""))
    return b"".join(parts)


def main():
    # FOR-01: PNG dengan tEXt metadata chunk
    png1 = create_minimal_png(
        text_comment=b"Author\x00Panitia LKS SMK | Flag: LKS{metadata_png_selalu_cek_strings}"
    )
    with open(os.path.join(OUT_DIR, "banner_lks.png"), "wb") as f:
        f.write(png1)

    # FOR-02: PNG + appended ZIP (file carving)
    png2 = create_minimal_png(rgb=(220, 50, 50))
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("rahasia.txt", "Kerja bagus! Flag FOR-02: LKS{binwalk_zip_di_dalam_gambar}\n")
    with open(os.path.join(OUT_DIR, "bukti_foto.png"), "wb") as f:
        f.write(png2 + zip_buf.getvalue())

    # FOR-03: HTTP plaintext traffic log
    encoded_flag = base64.b64encode(b"user=panitia&token=LKS{http_plaintext_log_bocor}").decode()
    log_lines = [
        '192.168.1.10 - - [20/Dec/2026:09:01:12 +0700] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
        '192.168.1.15 - - [20/Dec/2026:09:01:45 +0700] "GET /assets/logo.png HTTP/1.1" 200 4096 "-" "Mozilla/5.0"',
        '192.168.1.22 - - [20/Dec/2026:09:02:03 +0700] "POST /api/login HTTP/1.1" 401 312 "-" "curl/8.4.0"',
        f'192.168.1.22 - - [20/Dec/2026:09:02:19 +0700] "GET /api/backup?payload={encoded_flag} HTTP/1.1" 200 512 "-" "python-requests/2.31"',
        '192.168.1.10 - - [20/Dec/2026:09:03:00 +0700] "GET /logout HTTP/1.1" 302 0 "-" "Mozilla/5.0"',
    ]
    with open(os.path.join(OUT_DIR, "auth_traffic.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(log_lines) + "\n")

    print("Berhasil membuat 3 file tantangan forensik di:", OUT_DIR)


if __name__ == "__main__":
    main()
