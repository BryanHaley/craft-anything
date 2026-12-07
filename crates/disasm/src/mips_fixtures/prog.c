/* A small program of our own for the MIPS decoder's tests: functions, a loop, a switch, calls,
   globals, a string and some floating point. Built by build.sh; nothing else links in. */
int counter;
volatile int sink;
static const char *const names[] = {"zero", "one", "two", "three", "four", "five", "six"};

__attribute__((noinline)) void put_str(const char *s) {
    while (*s)
        sink = *s++;
}

__attribute__((noinline)) int sum_to(int n) {
    int s = 0;
    for (int i = 0; i < n; i++)
        s += i * counter;
    return s;
}

__attribute__((noinline)) void step(int x) {
    switch (x) {
    case 0: put_str("zero"); break;
    case 1: counter += 5; break;
    case 2: counter *= 3; break;
    case 3: sink = counter; break;
    case 4: counter = sum_to(counter); break;
    case 5: counter ^= 0x55; break;
    case 6: counter -= 9; break;
    case 7: put_str(names[counter & 3]); break;
    default: counter = 0; break;
    }
}

__attribute__((noinline)) double scale(double v, int k) {
    return v * k + 0.5;
}

int main(int argc, char **argv) {
    (void)argv;
    put_str("hello");
    counter = argc;
    for (int i = 0; i < 9; i++)
        step(i);
    put_str(names[argc % 7]);
    return counter + sum_to(argc) + (int)scale(1.5, argc);
}

void _start(void) {
    sink = main(1, 0);
    for (;;) {
    }
}
