# December 3 local replay checkout

This dated note is for the three already-running `ff3d` raw workers, not
a new default source directory for other installations.

- The usual WSL checkout `/home/captain/W1700KNPU` is their original
  source view. Keep it on lock `82d3f929` until all three workers have
  terminated and their results have been independently read there. They
  reread the source lock and producer on exit. Changing tracked firmware
  files early would invalidate otherwise useful runs.
- The newer local `main` and its prepared OpenWrt checkout are under
  `/home/captain/W1700KNPU/.local/npu-build-scratch/native-c2/dec03-2cca-main`.
  It is a linked worktree of the same repository, not a fork or another
  experiment branch. Use `git worktree list` for the current association.
  Do not remove this directory as a cache while it owns the working branch.
- After all three old workers stop, verify each terminal receipt with
  `verify_full.py` from the original checkout with the published input pin.
  Preserve and diagnose incomplete/failed runs; never relabel one as a
  success. Check that both worktrees are clean before releasing `main` in
  the scratch worktree with `git switch --detach` and switching the original
  checkout to `main`. A branch move alone does not copy prepared source
  trees. Keep the scratch checkout and prepared source intact until the
  normal build location has been safely materialized and verified. Respect
  both host-volume reserves; do not move private inputs, archives or images.

**Closed:** All three [terminal readbacks](../2026-12-03-current-producer/RAW-MATRIX.json)
passed in that original checkout. The replay no longer needs the primary
worktree pinned. Keep the prepared scratch source while its kernel is in
use. The [private historical verifier](../2026-12-03-current-producer/historical_readback.py)
can check the old transcripts without switching the current branch.
