/* small_data_ppc.elf, in the three files it was compiled from. */

/* keep.c */
int count = 5, last;
extern const int step;

extern int turn(int);
int turn(int x) { count += x; last = step; return count; }
int many(int a, int b, int c, int d) {
    int e = turn(a), f = turn(b), g = turn(c), h = turn(d);
    return e * f + g * h + a + b + c + d;
}
int main(void) { return many(1, 2, 3, 4); }

/* step.c */
extern const int step; const int step = 3;

/* start.s
    .globl _start
_start:
    lis 1,0x1100@h
    bl set_bases
    bl main
1:  b 1b
set_bases:
    lis 2,_SDA2_BASE_@h
    ori 2,2,_SDA2_BASE_@l
    lis 13,_SDA_BASE_@h
    ori 13,13,_SDA_BASE_@l
    blr
*/
