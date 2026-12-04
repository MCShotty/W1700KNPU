# Ingress ownership: which stop actually ran?

Twelve additional [direct OpenAI API workers](WORKERS.json), using `gpt-6.2-sol` at `max`, completed
twelve distinct tasks (60 confirmed responses). Their [scope](INTERFACES.md) covers stationary
callers, allocator identity, lock and buffer primitives, fallback and region accounting, radio
ingress, mailbox ownership and native poll execution. The accepted work is bounded by the
following observations. Production TX7 did not change.

| Observation | What it establishes | What it does not establish |
| --- | --- | --- |
| Checked STOP, wire 9 | Hart 0 received mailbox source 8, flags 1, length 80 and host address `0x83000000`. The dispatcher received its CPU alias `0x43000000`. | The 44 packet accesses are not a final engine transaction. |
| Software admission and barrier | An inlined store wrote closed=1, already its value. The called barrier read request=1, fault=0, released=0 and returned epoch 1. The next status showed all eight parked. | No acknowledged ingress stop, drain, prepare, release or permission to reclaim a pending packet. |
| Isolated legacy Wi-Fi SET 4 | Actual native code on retail, selected and experimental images issued six software stop/enable stores and returned. | It did not call either wait helper. It was not the checked STOP above. |
| Isolated buffer-reset selector 6 | Reached the first real index wait at `0x8400990e`; the observation stopped there. | No queued buffer was reset and no drain completed. |
| Isolated wait helpers | Fourteen input schedules per selected and experimental image distinguish full-index agreement from two quiet low-16 counter observations. Sustained busy or exhausted observations remain incomplete. | A maintenance-tail boundary is not a physical idle acknowledgement. |
| Host, PPE and radio evidence | Software joins, configuration, and engine ownership have separately pinned sources. | Independent runs do not become a same-generation lifecycle when placed next to one another. |

[The same-owner verifier](OWNERS.json) binds the mailbox address, size, real wire words and control
lineage to the [short STOP trace](../2026-12-05-npu-rx-startup-integration/STOP_OWNER.json) and
[previous full trace](../2026-12-04-npu-cold-admission/GATE_OWNER.json).
Five mutated inputs were refused. Pending TX remains owned. [Native control and wait execution](CONTROL_FAMILY.json)
separately records the selector boundary and each pending input; the register returns are modeled.
Neither the host, the PPE configurator nor a parked CPU supplies a generation-matched engine witness.

The workers' [independent QA](QUALIFIED.json) passed 66 Python cases without skips plus six hosted C
and freestanding RV32 builds. This includes original/draft artifact checks, assembled anchor byte
comparisons, and RRO coverage on allowed inputs. The [poll verifier revision](INTEGRATIONS.json)
records which image identities were accepted; an experimental primary image is not production TX7.
Buffer, fallback and lock implementations remain proposals unless separately measured in the
[RX integration report](../2026-12-05-npu-rx-startup-integration/REPORT.md).

To reproduce in the prepared canonical checkout, run `control_family.py` and `ownership_proof.py`
in this directory; use the adjacent integration checkpoint's `worker_qa.py ingress qa` for worker QA.
Next: identify the external ingress owner and the last outstanding operation across the same stop
generation. Keep the board disconnected and pending owners intact; no physical IRQ, real READY,
TXFREE retirement, full FIT boot or client traffic has been established here.
