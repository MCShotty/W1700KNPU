#ifndef SOC_SEMAPHORE_H
#define SOC_SEMAPHORE_H

#include <stdint.h>

/* 0x840064b4: 0 if this request observes a grant for this hart, -1 otherwise. */
int32_t w19_sem_try_acquire_64b4(const volatile uint32_t *lock_word);

/* 0x8400651c: issue the release command and return 0, with no status read.
 * Use on a normally held lock; the entry does not check ownership in software. */
uint32_t w19_sem_release_651c(const volatile uint32_t *lock_word);

#endif
