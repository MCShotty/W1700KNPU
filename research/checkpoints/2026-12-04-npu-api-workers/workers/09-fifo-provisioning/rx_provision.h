#ifndef W1700K_RX_PROVISION_H
#define W1700K_RX_PROVISION_H

#include <stddef.h>
#include <stdint.h>

#define RX_LOADER_FIFO_TABLE UINT32_C(0x8401cf70)
#define RX_FIFO_STRIDE 12u
#define RX_PRIMARY_COUNT 512u
#define RX_STAGED_COUNT 128u
#define RX_PRIMARY_BYTES (RX_FIFO_STRIDE * RX_PRIMARY_COUNT)
#define RX_STAGED_BYTES (RX_FIFO_STRIDE * RX_STAGED_COUNT)

enum rx_status {
    RX_OK = 0,
    RX_ARGUMENT,
    RX_UNSUPPORTED_BAND,
    RX_TABLE,
    RX_RANGE,
    RX_NO_STATS_LEASE
};

enum rx_access {
    RX_FIFO_STORAGE, RX_STATS_STORAGE, RX_CONTEXT_READ, RX_CONTEXT_WRITE
};

/* Addresses are guest u32 values, not host pointers. permit is observational:
 * approve only the indicated purpose, in one non-aliasing address namespace.
 * A permitted span must remain accessible through the operation. store issues
 * one little-endian store of exactly width bytes (1, 2 or 4), without failure.
 * The caller supplies quiescence, mapping and ordering/coherency semantics.
 * auxiliary is the opaque 0x8400fab2 binding, not an admission operation. */
struct rx_io {
    void *context;
    int (*permit)(void *, enum rx_access, uint32_t address, uint32_t bytes);
    void (*store)(void *, uint32_t address, unsigned width, uint32_t value);
    uint32_t (*load32)(void *, uint32_t address);
    uint32_t (*auxiliary)(void *, uint32_t handle, uint32_t arg1, uint32_t arg2);
};

struct rx_fifo_selection {
    int32_t effective_band;
    uint32_t primary;
    uint32_t staged;
};

/* Pure selection. table starts with the first row at RX_LOADER_FIFO_TABLE.
 * The bounded slice must contain the terminating u16 tag. No address masks. */
enum rx_status rx_fifo_select(int32_t band, const uint8_t *table, size_t bytes,
                              struct rx_fifo_selection *out);

/* Static prefix only. On success optionally returns the band for the stats
 * tail (1 for input 2). Does not imply successful stats init or RX admission. */
enum rx_status rx_fifo_init_static(int32_t band, const uint8_t *table,
                                   size_t bytes, const struct rx_io *io,
                                   int32_t *stats_band);

enum rx_fifo_kind { RX_PRIMARY, RX_STAGED };
/* Next in the reconstructed capacity, not a runtime producer/consumer. */
int rx_fifo_next(enum rx_fifo_kind kind, uint32_t index, uint32_t *next);

enum rx_stats_binding { RX_BIND_CALLBACK, RX_BIND_STARTUP };
struct rx_stats_request {
    uint32_t type;
    uint32_t native_table_arg;
    uint32_t words;
    uint32_t pointer_slot;
    uint32_t return_pc;
    enum rx_stats_binding binding;
};

/* Direct 0x8400a364 semantics. Does not apply the FIFO entry alias. */
const struct rx_stats_request *rx_stats_request_for(int32_t entry_band);

struct rx_stats_lease {
    uint32_t address;
    uint32_t bytes;
};
enum rx_lease_result { RX_LEASE_UNAVAILABLE = 0, RX_LEASE_ACCEPTED };

/* Trusted owner integration: lend only storage proven by the actual current
 * owner's accepted checked transaction for this exact request. Keep it live,
 * exclusive for initialization and coherent through the enclosing call and
 * leave it allocated for its published lifetime. No writes to FIFO/stats or
 * admission/READY state by this callback. The request is NOT an owner token. */
typedef enum rx_lease_result (*rx_checked_stats_fn)(
    void *owner_context, const struct rx_stats_request *request,
    struct rx_stats_lease *lease);

/* Stats tail only. No pointer publication or clearing on refusal. */
enum rx_status rx_stats_init_checked(int32_t entry_band, const struct rx_io *io,
                                     rx_checked_stats_fn checked, void *owner);

/* Optional composition for callers that can lend an already-live lease at
 * preflight. No explicit FIFO or stats stores on rejection. Store order on
 * success is FIFO prefix, then stats. For native boundary timing, call the
 * two separate entries instead. */
enum rx_status rx_fifo_init_checked(int32_t band, const uint8_t *table,
                                    size_t bytes, const struct rx_io *io,
                                    rx_checked_stats_fn checked, void *owner);

#endif
