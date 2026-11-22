static inline int header_fn(int x) { return x; }
#define DEFINE_GETTER(n) int get_##n(void) { return 7; }
