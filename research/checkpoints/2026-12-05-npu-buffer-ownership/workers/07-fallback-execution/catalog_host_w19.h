#ifndef W22_CATALOG_HOST_W19_H
#define W22_CATALOG_HOST_W19_H

/* Standalone hosted declarations for the s4 w19 operations. The definitions
 * in test.c dispatch to local test callbacks, never guest addresses. */
#include <stdint.h>

uint32_t w19_read(uint32_t address, uint32_t width);
void w19_write(uint32_t address, uint32_t width, uint32_t value);
uint32_t w19_call(uint32_t target, uint32_t argc, uint32_t a0, uint32_t a1,
                  uint32_t a2, uint32_t a3);

#endif
