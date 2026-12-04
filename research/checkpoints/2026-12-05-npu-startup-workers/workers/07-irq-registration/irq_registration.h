#ifndef W19_IRQ_REGISTRATION_H
#define W19_IRQ_REGISTRATION_H

#include <stdint.h>

/* Raw a0 results, not status codes. A callback is a native address word;
 * it is stored, never invoked. The caller supplies a normal callback.
 * Negative sources and in-range incoming zero/default tokens are outside
 * this proposal's registration domain (local no-op, returns source bits).
 * Nonnegative sources above 191 take the native diagnostic paths.
 */
uint32_t w19_irq_3200(int32_t source);

#ifdef W19_HOSTED
/* gp is fixture context, not an extra argument of the firmware ABI. */
uint32_t w19_irq_3106_at_gp(uint32_t gp, int32_t source, uint32_t callback);
uint32_t w19_irq_3254_at_gp(uint32_t gp, int32_t source, uint32_t callback);
#else
uint32_t w19_irq_3106(int32_t source, uint32_t callback);
uint32_t w19_irq_3254(int32_t source, uint32_t callback);
#endif

#endif
