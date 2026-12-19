/*
 * Analysis target for GhidraDroid's ELF demo (libdemo.so).
 * Build: gcc -shared -fPIC -O1 -o samples/libdemo.so samples-src/demo.c
 */
#include <stddef.h>
#include <stdint.h>

static const char *BANNER = "GhidraDroid demo library";
static const char *ALPHABET = "0123456789abcdef";

/* Not exported: static helper, still visible in .symtab. */
static int mix(int a, int b) {
    return (a * 131) ^ (b + 0x5a5a);
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int checksum(const char *s) {
    int h = 5381;
    if (!s) return 0;
    while (*s) {
        h = ((h << 5) + h) ^ (unsigned char)*s++;
    }
    return h;
}

long fib(int n) {
    long a = 0, b = 1;
    if (n <= 1) return n;
    for (int i = 2; i <= n; i++) {
        long t = a + b;
        a = b;
        b = t;
    }
    return b;
}

int classify(int x) {
    if (x < 0) return -1;
    if (x == 0) return 0;
    if (x < 10) return mix(x, 7);
    if (x < 100) return mix(x, 42);
    return mix(x, 1000);
}

int parse_hex(const char *s, int len) {
    int value = 0;
    if (!s) return -1;
    for (int i = 0; i < len; i++) {
        int d = hexval(s[i]);
        if (d < 0) return -1;
        value = (value << 4) | d;
    }
    return value;
}

const char *banner(void) {
    return BANNER;
}

char hexdigit(int value) {
    return ALPHABET[value & 15];
}

void secure_wipe(char *buf, size_t n) {
    if (!buf) return;
    volatile char *p = buf;
    while (n--) {
        *p++ = 0;
    }
}
