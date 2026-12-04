/* Declaration-only shim from the s5 definitions; not a project header claim. */
#ifndef PRIVATE_W19_IRQ_REGISTRATION_H
#define PRIVATE_W19_IRQ_REGISTRATION_H
#include <stdint.h>

uint32_t w19_irq_3200(int32_t source);
#ifdef W19_HOSTED
uint32_t w19_irq_3106_at_gp(uint32_t gp, int32_t source, uint32_t callback);
uint32_t w19_irq_3254_at_gp(uint32_t gp, int32_t source, uint32_t callback);
#else
uint32_t w19_irq_3106(int32_t source, uint32_t callback);
uint32_t w19_irq_3254(int32_t source, uint32_t callback);
#endif
#endif
