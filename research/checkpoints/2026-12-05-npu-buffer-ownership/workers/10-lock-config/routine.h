#ifndef W1700K_LOCK_CONFIG_65BE_ROUTINE_H
#define W1700K_LOCK_CONFIG_65BE_ROUTINE_H

#include <stdint.h>

/* 2026-12-05 checkpoint, s2 (@native/840065be).
 * selector_word points to an aligned, readable uint32_t at argument offset 0.
 * No other fields of a containing object are accessed. In a hosted build,
 * pass a real C object, not a numeric guest address.
 * Returns 0 for the observed readback match, -8 for an in-range selector
 * without that match, and -1 for an unsigned selector greater than 31.
 */
int32_t w19_sem_configure_65be(const volatile uint32_t *selector_word);

#endif
