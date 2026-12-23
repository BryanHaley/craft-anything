/* Craft Anything's matching decompiler: C++ for a program's functions, with no AI. */
#ifndef CRAFT_ANYTHING_DECOMPILE_H
#define CRAFT_ANYTHING_DECOMPILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Hears how it's going; return 0 to stop early and keep what there is. May be NULL. */
typedef int32_t (*craft_decompile_progress)(size_t exact, size_t open, size_t compiled, void *user);

enum { CRAFT_DECOMPILE_OK = 0, CRAFT_DECOMPILE_BAD_ARGUMENT = 1, CRAFT_DECOMPILE_FAILED = 2 };

/* Write source for every function of the program's own into `out`, with first_pass.json giving each
   one's score. `split` is a folder native_reasm_split made, with hybrid.json naming the compiler and
   its flags. `seconds` is how long to look for better source. Paths are UTF-8. On failure `message`
   (when not NULL) gets why, cut to `message_size` bytes with its ending zero. */
int32_t craft_decompile_first_pass(const char *split, const char *out, uint32_t seconds, craft_decompile_progress progress, void *user, char *message, size_t message_size);

/* The version of first_pass.json written. */
uint32_t craft_decompile_report_version(void);

#ifdef __cplusplus
}
#endif

#endif
