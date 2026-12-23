#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef struct AlpineHandle AlpineHandle;
// Each packet is preceded by a big-endian uint16 length. Callback bytes are borrowed.
typedef bool (*AlpineWriter)(uintptr_t, const uint8_t *, size_t);
AlpineHandle *alpine_start(const uint8_t *, size_t, uintptr_t, AlpineWriter);
intptr_t alpine_push(AlpineHandle *, const uint8_t *, size_t);
void alpine_stop(AlpineHandle *);
char *alpine_parse_nodes(const uint8_t *, size_t);
void alpine_free_nodes(char *);

#if defined(__APPLE__) && defined(__MACH__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
char *alpine_parse_clash(const uint8_t *, size_t);
bool alpine_reload(const uint8_t *, size_t);
#endif
#endif
