# Ordinary two-hart RX ID-pop history checker

Standalone Python 3.8+; standard library only. Run from this directory:

```sh
python3 rx_id_pop_history.py certificate.json       # complete history or finite prefix
python3 rx_id_pop_history.py --require-complete certificate.json
python3 -m unittest -v
```

Use `-` for stdin. Success emits a JSON summary; refusal emits an error (with the event index for a bad event) and exits 1. `complete` means **all issued calls** have returned, not that both harts necessarily made a call. The Python API is `check_certificate(document, require_complete=False)`; `load_certificate(stream)` provides strict JSON decoding.

### Certificate format

This example ends with hart 0 waiting on an unretired read; the cursor and counters are unchanged, the port is free, and there are no returns.

```json
{
  "ports": [{"selector":163,"limit":4,"cursor":3,"boundary":1,"table":[0,0,0,65535],"pop":0,"stats":null}],
  "harts": [{"hart":0,"port":3},{"hart":7,"port":3}],
  "events": [{"kind":"issue","hart":0,"request_addr":515912076,"request_value":64,"read_addr":515911692}]
}
```

- A context has the fields shown, with `stats` either `null` or `{"pop": u32, "empty": u32}`. `limit` is 1–65536, the exact table length. `cursor` and `boundary` are indices below `limit`; table entries are raw u16s. The `(boundary - cursor - 1) % limit` initially live entries starting at `cursor` must be distinct within a ring. Stale table cells need not be distinct. There are no producer updates or other actors during a certificate.
- Exactly two hart bindings, with distinct low bytes of their u32 hart IDs. The effective port ID is `selector & 31`. One context can be shared by both harts. Two distinct IDs describe **synthetically disjoint** ring/counter contexts and independent model owners, not two locks protecting the same native globals. Ticket IDs are scoped to their context. Duplicate effective port IDs cannot declare separate contexts. One call at a time per hart; new calls can issue after returning.
- All events contain `kind`, `hart`, and exactly the additional fields below. Numeric fields are unsigned JSON integers; `a0` is the RV32 word, not a JSON signed integer. Each MMIO access is a word. For `slot = port << 2` and `owner = (hart & 255) << 8`, the request/read/release addresses are `0x1ec03180 | slot`, `0x1ec03000 | slot`, and `0x1ec03200 | slot`, respectively.

| Kind | Additional fields | Meaning |
|---|---|---|
| `issue` | `request_addr`, `request_value`, `read_addr` | Request write (`owner \| 0x40`) and initiation of the blocking read, grouped in one event. |
| `grant` | `read_addr`, `readback` | Explicit modeled exclusive grant **and** read completion. Legal only for a waiting client on a free port. `readback` is an opaque u32, including zero. |
| `counter` | `name`, `before`, `after` | Protected u32 increment (read/write pair): `pop`, `stats_pop`, or `stats_empty`. |
| `ticket` | `index`, `ticket` | Protected load of the raw u16 at the current index. |
| `cursor` | `before`, `after` | Protected u16 cursor store. |
| `release` | `release_addr`, `release_value` | Write `owner`; requires the holder and completion of all its protected actions. |
| `return` | `empty`, `ticket`, `a0` | After release. `empty` is a JSON boolean, `ticket` is the raw u16 on success or `null` on empty. |

The serial decision uses the cursor **at grant**, with `next = (cursor + 1) & 0xffff`, then zero if `next == limit`. If `next == boundary`, only the optional `stats_empty` counter changes. Otherwise the order is `pop`, optional `stats_pop`, ticket load, cursor store. Counter additions wrap at 32 bits. `a0` is `0xffffffff` on empty or the sign extension of the ticket otherwise. A successful `0xffff` pop therefore has the same register bits as empty, but different protected actions and different `empty`/`ticket` fields.

### Prefixes and scope

The checker only applies the exact next validated action. An `issue` leaves the hart `waiting` even on a free port, until an explicit legal `grant`. It cannot act or release in that phase. On one port only the holder can perform protected actions, so the next grant sees the prior holder's released state. A cut between any represented events preserves exactly the effects up to the cut: `waiting`, `held`, and `released` (but not yet returned) are distinct. Neither completion nor release is inserted at the end. Acceptance of a step depends only on earlier steps, so cutting a valid history is valid in prefix mode. Either issued waiter can get the next free-port grant; there is no FIFO, fairness, liveness, or physical timing claim.

**Evidence:** s2:41–57 and s2:89–103 give the native request/read/release chronology; s4:18–58 gives the worker counterpart, and s2:58–88 plus s2:94–97 cover the protected branches. s3:32–66 and s3:69–83 compare isolated executions with arbitrary register readback. s5:3–12 and s5:179–188 report identical return bits for empty and a successful `0xffff`; s5:444–450 explicitly limits the evidence to isolated storage. Exclusivity and cross-context independence here are model premises, not observations (s1:7–9). The checker abstracts unchanging configuration loads and the interiors of grouped events. It does not open firmware images, emulate harts, contact devices, establish board exclusion, or claim engine retirement or buffer reclamation.

**QA status:** Tests are supplied, not executed here. Positive fixtures and expected states are hand specified independently of the checker, including every cut of a contended trace, both grant orders, disjoint ports, both forms of cursor wrap, and signed returns. Negative tests present malformed data or one refused claim after a legal prefix; no unsafe interleaving is executed or offered for replay.
