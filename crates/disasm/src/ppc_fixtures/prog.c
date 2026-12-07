/* A small program for the PowerPC decoder's tests, written for them: a few functions, a loop,
 * a switch, calls, globals and some float math. Built freestanding, so it needs no C library. */
int counter;
static const char greeting[] = "hello, powerpc";
double scale = 1.5;
int table[16] = {1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987, 1597};

__attribute__((noinline)) int length(const char *s) {
    int n = 0;
    while (s[n]) n++;
    return n;
}

__attribute__((noinline)) int classify(int x) {
    switch (x) {
    case 0: return 10;
    case 1: return 21;
    case 2: return 37;
    case 3: return 42;
    case 4: return 57;
    case 5: return 63;
    case 6: return 71;
    default: return -1;
    }
}

__attribute__((noinline)) double mix(double a, float b, int n) {
    double acc = 0.0;
    for (int i = 0; i < n; i++) {
        acc = acc * scale + a * (double)b - (double)i / 3.0;
    }
    return acc;
}

__attribute__((noinline)) long sum_table(int n) {
    long s = 0;
    for (int i = 0; i < n && i < 16; i++) s += table[i] * (long)i;
    return s;
}

__attribute__((noinline)) unsigned bits(unsigned v, unsigned long long w) {
    return (v >> 3) ^ (v << 7) ^ (unsigned)(w >> 40) ^ (v & 0xff00u);
}

typedef int (*op_fn)(int);
__attribute__((noinline)) int apply(op_fn f, int v) { return f(v) + 1; }

int _start(void) {
    int total = length(greeting);
    for (int i = 0; i < 8; i++) total += classify(i);
    total += (int)mix(2.0, 0.5f, total & 7);
    total += (int)sum_table(total & 15);
    total += (int)bits((unsigned)total, 0x123456789abcULL);
    total += apply(classify, 3);
    counter = total;
    return total;
}
