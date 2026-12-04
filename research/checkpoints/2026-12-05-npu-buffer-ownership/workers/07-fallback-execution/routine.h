#ifndef W22_CATALOG_ROUTINE_H
#define W22_CATALOG_ROUTINE_H

#include <stdint.h>

/* RV32 a0 = ordinary kind (0..0xff), a1 = selector from s3.
 * A result is an RV32 address word, not a host pointer. This is the raw
 * 4ff8 contract, not the selector/guard or the refusal-to-null wrapper. */
enum catalog_selector { CATALOG_UPPER = 0, CATALOG_LOWER = 1 };
uint32_t fallback_4ff8_model(uint32_t kind, uint32_t selector);

#ifdef W19_HOSTED
/* The harness binds these ordinary I/O operations only for the duration of
 * a C reference call. The argument count includes the first argument a0. */
typedef uint32_t (*catalog_read_fn)(uint32_t address, uint32_t width);
typedef void (*catalog_write_fn)(uint32_t address, uint32_t width, uint32_t value);
typedef uint32_t (*catalog_call_fn)(uint32_t target, uint32_t argc, uint32_t a0,
                                    uint32_t a1, uint32_t a2, uint32_t a3,
                                    uint32_t a4);
uint32_t catalog_reference_step(uint32_t kind, uint32_t selector,
                                catalog_read_fn read, catalog_write_fn write,
                                catalog_call_fn call);
uint32_t catalog_host_call5(uint32_t target, uint32_t a0, uint32_t a1,
                            uint32_t a2, uint32_t a3, uint32_t a4);
#endif

#endif
