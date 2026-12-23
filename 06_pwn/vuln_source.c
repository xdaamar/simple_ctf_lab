// Referensi C source code untuk Lab 6: Binary Exploitation (PWN)
// Target TCP Service: nc <IP> 8086

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// === PWN-01: Buffer Overflow (Overwrite Variabel) ===
void chall_pwn01() {
    struct {
        char buf[16];
        int is_admin;
    } frame;
    frame.is_admin = 0;

    printf("Masukkan nama user: ");
    gets(frame.buf); // RENTAN: tidak membatasi panjang input!

    if (frame.is_admin != 0) {
        printf("AKSES ADMIN DITERIMA! Flag: %s\n", getenv("FLAG_PWN01"));
    } else {
        printf("Halo %s, is_admin masih 0.\n", frame.buf);
    }
}

// === PWN-02: Integer Overflow (Signed 32-bit) ===
void chall_pwn02() {
    int saldo = 1000;
    int harga_flag = 1000000;
    int qty = 0;

    printf("Saldo kamu: %d | Harga 1 Flag: %d\n", saldo, harga_flag);
    printf("Mau beli berapa flag? ");
    scanf("%d", &qty); // RENTAN: tidak cek qty > 0 & overflow 32-bit!

    int total = qty * harga_flag; // Bisa overflow jadi negatif atau input negatif!
    if (total <= saldo) {
        saldo -= total;
        printf("Pembelian berhasil! Sisa saldo: %d | Flag: %s\n", saldo, getenv("FLAG_PWN02"));
    } else {
        printf("Saldo tidak cukup! Total: %d\n", total);
    }
}

// === PWN-03: Format String Vulnerability ===
void chall_pwn03() {
    char flag[64];
    strcpy(flag, getenv("FLAG_PWN03"));

    char input[64];
    printf("Masukkan pesan log: ");
    fgets(input, sizeof(input), stdin);

    printf(input); // RENTAN: user mengontrol format string (%p, %x, %s)!
}
