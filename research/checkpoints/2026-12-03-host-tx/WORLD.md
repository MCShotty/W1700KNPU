# tx1 offline world

[Attempt B](WORLD-START.json) runs from frozen project `8c9ad089` as
`w1700k-tx1-world-b.service`, invocation `2d8377a9`, with one permitted
CPU and no swap. Independent readback matched all 26 core objects, the
archive and scoped make settings. The build passed actual package
prerequisites and compiled its own host flock; this is not a finished
FIT. Check `dec03-e5a5-tx1-audit/world-b/dispatch` for terminal evidence.

Parent r38721 world A stopped at its own 1536 MiB no-swap cgroup cap on
December 2 at 23:26:50 UTC. Its invocation, journal result, last build
phase and the new probe are recorded in [WORLD-PROBE.json](WORLD-PROBE.json).
It produced neither a qualified FIT nor any input to this successor's
host tools or kernel.

The actual parent CMake 4.4.3 configure command set `MAKEFLAGS=""`,
selected Ninja and omitted `--parallel`. The bootstrap script then called
Ninja directly, bypassing the outer GNU make `-j1` and OpenWrt's normal
`$(NINJA)` wrapper. The [local resource profile](serial-cmake.mk) is a
GNU make `MAKEFILES` include shared with submakes. In a single-job build it
adds `--parallel=1` only to the host CMake configure command. The release's
OpenWrt, feed and package source files are not edited for this setting.
The actual offline namespace recorded both the positive CMake command and
an unaffected flex configure; omitting the include restored the old
unbounded command. The ordinary Ninja recipe still passes `-j1`.

The first tx1 attempt (`9fa052be`) built the 26-member core, then the
real download prerequisites failed: OpenWrt used the injected file as
the first makefile in recursive Python and SWIG checks. No package was
missing. The include now removes only itself from `MAKEFILE_LIST`.
The [corrected namespace probe](PREREQ.json) verified both package
entry files and ran the real aggregate `make prereq` without skipping
any checks. Attempt B must use a new output directory and invocation.

[world.py](world.py) makes a fresh writable overlay over the selected
tx1 prepared checkout. It checks all changed project paths and the six
Git pins, the 123 public source archives and the staged NPU pair. Only
the revision, driver patch and build-directory labels differ from the
qualified download inputs. No predecessor build directory, staging
toolchain, linked module, signing key or image is inherited. The compiler
namespace sees loopback and a synthetic home, not Windows, the host home
or router devices. A 2 GiB RAM reserve includes the still-running serial
guest and the compiler itself; the disk checks retain both backing-volume
reserves. The world and its raw firmware input evidence remain separate.

On this host the selected working project is `dec03-e5a5-tx1` under
`.local/npu-build-scratch/native-c2`; its sibling `dec03-e5a5-tx1-audit`
owns the fresh world. Use the actual systemd invocation and terminal
receipts, not the existence of `artifacts/targets`. The verifier compares
the FIT, rootfs release, NPU pair, modules, package set and TLS backend
to this world's outputs. Even success would not establish a board boot.
