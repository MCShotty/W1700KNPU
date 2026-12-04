# W1700K Ethernet QDMA owner check

Read-only proposal; no driver or production gate changes. Use Python 3.10+ with the six real catalogue artifacts in their existing paths:

```sh
python3 -B /path/to/proposal/qdma_owner_check.py --repo /path/to/checkout
QDMA_REPO=/path/to/checkout python3 -B -m unittest discover -s /path/to/proposal -v
```

The CLI exits nonzero on a missing or mismatching input. On success its JSON gives the actual per-input digests and the line-level transition map: `visible_patch` is checked against the added/context C tokens in s3 (not removed lines); `report_or_receipt` gives the separate s2/s4 basis for facts not visible in the hunks. Only s3 has a trusted whole-file SHA-256 here. The other computed digests identify the files read; the checker uses fixed report anchors and named, type-checked receipt fields, not those digests as evidence of authenticity.

| Path | What the evidence supports |
|---|---|
| Probe before open | s2:L9–L14 and s4:L69–L73 place address publication in probe, not at first open. s3 shows the early direct-DMA owner reservation and the per-engine mark before the base write. A failure even between forwarding payload publication and descriptor allocation is already exposed. |
| Host vs forwarding | The RX descriptor, TX descriptor and TX completion-ring bases are host sites; RX pool/pages and TX streaming mappings have separate lifetimes. `REG_FWD_BUF_BASE` is payload storage (reserved on W1700K **per s2**, dynamically owned otherwise); `REG_FWD_DSCP_BASE` is the separate forwarding descriptor table. Neither a host ring nor a completion IRQ is a forwarding-retirement witness. |
| Open, close and migration | Open/TX and migration **onto** a parked engine are denied. Close quiesces that netdev and disarms its BQL ownership before reset; running migration disables its TX and joins the old RCU readers before disarming old BQL. Metadata scrub is not a DMA unmap. Ordinary TX completion is per entry. A shared engine stays running on a non-last close. |
| Admitted last-user stop | Clear host TX/RX enables and poll. Only clear enable/busy bits **with** the initialized TX writeback bit qualify for the driver's scoped host TX cleanup. Zero and a missing readback aren't idle evidence. At timeout, park this engine and skip forced cleanup; don't park the other engine by inference. |
| Park / detach / unwind | Block admission, disable started NAPI, issue the host disable/readback on the exposed path, and mask and join requested IRQs. The park readback value is not tested for idle. Late probe failure and remove use the global detach/RCU stop path; the per-engine cleanup also parks and guards the release path. Exposure keeps RX pools/pages, outstanding TX mappings, entries and coherent tables even if there was no open. Unexposed engine allocations can unwind; the FE/device/module owner is retained if either engine was exposed. |
| Cross-owner boundary | s5/s6 check the same cold selected NPU owner/wire. Idempotent STOP and a snapshot parked mask (`255`, drain `0`) are not platform retirement. The audit always leaves NPU ingress end unproven and pending backing retained. |

The full probe call graph, unregister ordering and the actual cleanup call after the last-user loop guard are not reconstructed from a diff. For those links the map names the November report/contracts. The verifier is not a C analyzer, Linux execution, or verification of a built module or FIT. s4 records offline source checks, extracted synthetic cases and a relocatable cross-link, not device operation. There are no supplied live QDMA samples. `host_poll_branch` interprets only explicit symbolic bits at the admitted last-user poll; it neither waits nor effects a transition.

**Verification status:** Assertions were written against the inspected s1–s6 excerpts. The delivered CLI and tests were **not executed here**. The tests require the actual checkout (no fixture fallback), and negative cases mutate copies in memory to exercise the parser and fail-closed receipt boundary. No network, hardware, image loading, gate replacement, or release of pending backing is attempted.
