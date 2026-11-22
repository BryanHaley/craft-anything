#include "fix.h"
#define TWICE(x) ((x) * 2)
static int helper(int a);
int stack0[16];
// A comment naming fake_fn(1) is not a function.
static inline unsigned int *
walk(unsigned int *pt, int va)
{
  return pt + TWICE(va);
}
static int helper(int a) { return a + 1; }
DEFINE_GETTER(level)
int main(void) { return helper(header_fn(1)) + (int)(long)walk(0, 1); }
