# Static secondary-pop caller provenance

Use `from callers import check_code, historical_report`. Pass immutable bytes
from the offline `W27_PARENT_CODE` to `check_code(code)`. Optionally pass
`secondary_hooks_json=record_bytes` to corroborate the embedded s2 record.
The callable does no I/O and raises `ValueError` on mismatch. Only the full
W26 SHA-256 pin from s1:3 and s3:17–24 is accepted; the supplied sources do not
pin W27 child CODE. The s2 manifest ID is not a digest of the JSON file and
cannot supply a CODE pin.

- `historical`: the six native-listing entry/site pairs and direct target
  (s1:7), plus s2's `before` spans as reference metadata only.
  `historical_report()` leaves `current` unset (`None`).
- `current`: checked static bytes, not proof of a live load. Each exact site
  must contain 32-bit `jal x1` to `0x84004d80`, with architectural link `PC+4`.
  `listed_entry` is a listing label, not a checked function boundary. Both
  full replacement spans must match: `[0x84004d80, 0x84004d86)` including
  `c.nop`, and `[0x84004d92, 0x84004d96)`. Their `jal x0` targets are operands
  only, with no link; the verifier never reads those targets or infers that
  either replacement executes.
- `observed`: always `not_assessed`, not zero visits. No observation input,
  evidence of return, lifecycle behavior, or physical binding is established.

Run `python3 -m unittest -v test_callers`. The sparse literal fixtures cover
exact PCs, wrong targets and registers, both replacement spans, and rejected
evidence upgrades. Neither tests nor real-image verification were run here.
