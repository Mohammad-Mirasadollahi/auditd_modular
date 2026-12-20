/* sys32: one 32-bit system call (int 0x80), for the acceptance tests of the arch=b32 rules (test 79).
   Usage: sys32 NR [ARG...]  (at most 5 args). An ARG is a number (decimal, 0x hex, may be negative) or s:TEXT (a
   pointer to TEXT, NUL-terminated) or a:N,N,... (a pointer to an array of 32-bit numbers: the argument block of
   socketcall(2), 102). Exit status: 0 when the call returned >= 0, else its errno (1-255). No libc. */
static long sc(long n, long a, long b, long c, long d, long e) {
    long r;
    __asm__ volatile ("int $0x80" : "=a"(r) : "a"(n), "b"(a), "c"(b), "d"(c), "S"(d), "D"(e) : "memory");
    return r;
}
static long num(const char *s) {
    long v = 0, neg = 0, base = 10;
    if (*s == '-') { neg = 1; s++; }
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) { base = 16; s += 2; }
    for (; *s; s++) {
        int d = *s >= '0' && *s <= '9' ? *s - '0' : *s >= 'a' && *s <= 'f' ? *s - 'a' + 10
              : *s >= 'A' && *s <= 'F' ? *s - 'A' + 10 : 99;
        if (d >= base) sc(1, 125, 0, 0, 0, 0);   /* not a number: exit 125 */
        v = v * base + d;
    }
    return neg ? -v : v;
}
static long blocks[3][8]; static int nblocks;
static long list(const char *s) {   /* a:1,2,3 */
    long *b = blocks[nblocks++ % 3]; int n = 0; char buf[16]; int k;
    for (;;) {
        for (k = 0; *s && *s != ','; s++) if (k < 15) buf[k++] = *s;
        buf[k] = 0; if (n < 8) b[n++] = num(buf);
        if (!*s) break;
        s++;
    }
    return (long)b;
}
static long arg(const char *s) {
    return s[0] == 's' && s[1] == ':' ? (long)(s + 2) : s[0] == 'a' && s[1] == ':' ? list(s + 2) : num(s);
}
void cmain(long *sp) {
    long argc = sp[0], a[5] = {0, 0, 0, 0, 0}, i, r;
    char **argv = (char **)(sp + 1);
    if (argc < 2 || argc > 7) sc(1, 126, 0, 0, 0, 0);
    for (i = 2; i < argc; i++) a[i - 2] = arg(argv[i]);
    r = sc(num(argv[1]), a[0], a[1], a[2], a[3], a[4]);
    sc(1, r < 0 && r > -256 ? -r : 0, 0, 0, 0, 0);   /* exit */
}
__asm__(".globl _start\n_start:\n  mov %esp, %eax\n  and $-16, %esp\n  push %eax\n  push %eax\n  push %eax\n  push %eax\n  call cmain\n  hlt\n");
