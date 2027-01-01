"""Build an isolated r6 initramfs and collect a result from private guest RAM."""

import mmap
import os
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

import check_offload_build as checks
from verify_port import digest

MARKER = b"W1700K-VIRT-CHECK\n"


class Target:
    """Use a trusted local OpenWrt build with its original kernel and cross tools."""

    def __init__(self, openwrt, fit=None):
        build = openwrt.resolve(strict=True)
        spec = checks.tx8_candidate.read_spec(checks.ROOT, "r6")
        version = spec["kernel"]
        target = build / "build_dir/target-aarch64_cortex-a53_musl"
        platform = target / "linux-airoha_an7581"
        kernel = platform / ("linux-" + version)
        image = kernel / "arch/arm64/boot/Image"
        staging = build / "staging_dir"
        os.environ["STAGING_DIR"] = str(staging / "target-aarch64_cortex-a53_musl")
        (toolchain,) = staging.glob("toolchain-aarch64_cortex-a53_gcc-*_musl")
        (mt76,) = platform.glob("mt76-20*")
        (wireless,) = (platform / "mac80211-regular").glob("backports-*")
        (firewall,) = target.glob("firewall4-20*")
        checked = checks.verify(kernel, mt76, wireless, openwrt=build)
        self.spec = spec
        self.fit = fit
        self.build = build
        self.kernel = kernel
        self.image = image
        self.staging = staging
        self.toolchain = toolchain
        self.checked = checked
        self.version = version
        self.firewall = firewall
        self.wireless = wireless
        self.mt76 = mt76
        self.header = {
            "openwrt": spec["version"],
            "kernel": version,
            "image_sha256": digest(image),
            "machine": "virt",
            "cpu": "cortex-a53",
            "physical": False,
        }


def build_module(target, module, *flags):
    """Kbuild test drivers in temporary storage. Never install on the host."""
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join(
        [str(target.toolchain / "bin"), str(target.staging / "host/bin"), env["PATH"]]
    )
    subprocess.run(
        [
            "make",
            "-s",
            "-C",
            target.kernel,
            f"M={module}",
            "ARCH=arm64",
            "CROSS_COMPILE=aarch64-openwrt-linux-musl-",
            *flags,
            "modules",
        ],
        check=True,
        env=env,
        stdout=subprocess.DEVNULL,
    )


def peer_probe(target, work):
    module = work / "peer"
    module.mkdir()
    (module / "virt_peer.c").write_bytes(Path(__file__).with_name("virt_peer.c").read_bytes())
    (module / "Makefile").write_text("obj-m += virt_peer.o\n")
    build_module(target, module)
    return module / "virt_peer.ko"


def check_guest_files(target, packages, names):
    """Compare the APK inputs to the FIT, excluding the guest-only fixtures.

    gen_init_cpio follows local APK links, e.g. both daemons point to wpad.
    Compare each real source file once. The guest has its own init and DTB.
    """
    inputs, sources = {}, {}
    for name in names:
        path = (packages / name).resolve(strict=True)
        key = path.relative_to(packages.resolve()).as_posix()
        sources[name] = (key, path.stat().st_mode & 0o111)
        if key not in inputs:
            inputs[key] = digest(path)
    if not inputs:
        raise ValueError("No packaged guest inputs")
    if "fit" in target.header:
        if (
            sources != target.guest_sources
            or inputs != target.header["fit"]["matched_files"]
            or digest(target.fit) != target.header["fit"]["sha256"]
            or digest(target.image) != target.header["image_sha256"]
            or checks.built_dtb_sha256(target.kernel) != target.header["fit"]["dtb_sha256"]
        ):
            raise ValueError("Guest or FIT input changed between boots")
        return
    with checks.network_rootfs(target.fit, target.kernel, target.spec, inputs) as (root, info):
        if info["kernel_image_sha256"] != target.header["image_sha256"]:
            raise ValueError("Guest kernel changed before comparison")
        for name, expected in inputs.items():
            installed = checks.regular(root, name)
            if (
                digest(installed) != expected
                or (installed.stat().st_mode ^ (packages / name).stat().st_mode) & 0o111
            ):
                raise ValueError(f"FIT and guest APK differ: {name}")
    target.guest_sources = sources
    target.header["fit"] = info | {"matched_files": inputs, "booted_fit": False}


def ramdisk(target, work, source, paths, files, extra, *, runtime_dirs=()):
    root = work / "packages"
    (work / "modules").write_text("".join("/" + name + "\n" for name in paths))
    compiler = target.toolchain / "bin/aarch64-openwrt-linux-musl-gcc"
    subprocess.run(
        [
            compiler,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-static",
            "-mcpu=cortex-a53",
            source,
            "-o",
            work / "init",
        ],
        check=True,
    )

    # gen_init_cpio describes device nodes without mknod or host root.
    entries = [
        "dir /proc 0555 0 0",
        "dir /sys 0555 0 0",
        "dir /dev 0755 0 0",
        "dir /dev/net 0755 0 0",
        "dir /tmp 1777 0 0",
        "nod /dev/net/tun 0600 0 0 c 10 200",
        "nod /dev/null 0666 0 0 c 1 3",
        "nod /dev/random 0666 0 0 c 1 8",
        "nod /dev/urandom 0666 0 0 c 1 9",
        "nod /dev/console 0600 0 0 c 5 1",
        f"file /init {work}/init 0755 0 0",
        f"file /modules {work}/modules 0444 0 0",
    ]
    if "wan-pppoe" in extra:
        entries.append("nod /dev/ppp 0600 0 0 c 108 0")
    if target.fit is not None:
        check_guest_files(target, root, [*paths, *files])
    directories = {Path(name) for name in runtime_dirs}
    for name in runtime_dirs:
        entries.append(f"dir /{name} 0755 0 0")
    for name in [*paths, *files]:
        path = (root / name).resolve(strict=True)
        assert path.is_relative_to(root) and path.is_file()
        for parent in reversed(Path(name).parents):
            if parent != Path(".") and parent not in directories:
                entries.append(f"dir /{parent} 0755 0 0")
                directories.add(parent)
        entries.append(f"file /{name} {path} 0755 0 0")
    entries.append("slink /lib/ld-musl-aarch64.so.1 libc.so 0777 0 0")
    for name, path in extra.items():
        assert path.is_file() and path.resolve().is_relative_to(work)
        entries.append(f"file /{name} {path} 0444 0 0")
    listing = work / "ramdisk.list"
    listing.write_text("\n".join(entries) + "\n")
    subprocess.run(
        [target.kernel / "usr/gen_init_cpio", "-t", "0", "-o", work / "init.cpio", listing],
        check=True,
    )


def read_report(memory, version):
    start = memory.find(MARKER)
    if start < 0:
        raise ValueError("No test report from the guest kernel")
    page = memory[start : start + 4096].split(b"\0", 1)[0].decode("ascii", "replace")
    lines = page.splitlines()[1:]
    if not lines or lines[-1] != "PASS":
        raise ValueError(f"Guest test did not complete\n{page}")
    pairs = [line.split("=", 1) for line in lines[:-1]]
    report = dict(pairs)
    assert len(pairs) == len(report)
    assert report.pop("kernel") == version and report.pop("machine") == "aarch64"
    result = {k: int(v) for k, v in report.items()}
    return result


def boot(target, qemu, work, ram_dir, *, virtual_time=False, anonymous=False):
    # The selected AN7581 kernel lacks a PL011 console. No need to
    # reconfigure it. PID 1 leaves a small result in guest RAM instead.
    with ExitStack() as stack:
        if anonymous:
            # The SAE fixture generates a one-boot test value inside PID 1.
            # Keep its RAM anonymous, with no pathname in the build tree.
            stream = os.fdopen(os.memfd_create("tx8-guest"), "w+b")
            ram = f"/proc/self/fd/{stream.fileno()}"
            inherit = (stream.fileno(),)
        else:
            folder = stack.enter_context(tempfile.TemporaryDirectory(dir=ram_dir or work))
            ram = Path(folder).resolve() / "memory"
            if "," in str(ram):
                raise ValueError("Use a QEMU memory directory without commas")
            stream = ram.open("w+b")
            inherit = ()
        with stream:
            stream.truncate(256 << 20)
            subprocess.run(
                [
                    qemu,
                    "-no-user-config",
                    "-nodefaults",
                    "-machine",
                    "virt,gic-version=3,memory-backend=ram",
                    "-object",
                    f"memory-backend-file,id=ram,size=256M,share=on,mem-path={ram}",
                    "-m",
                    "256M",
                    "-smp",
                    "1" if virtual_time else "2",
                    "-cpu",
                    "cortex-a53",
                    "-accel",
                    *(
                        ["tcg,thread=single", "-icount", "shift=2,sleep=off"]
                        if virtual_time
                        else ["tcg"]
                    ),
                    "-nic",
                    "none",
                    "-display",
                    "none",
                    "-serial",
                    "none",
                    "-monitor",
                    "none",
                    "-no-reboot",
                    "-kernel",
                    target.image,
                    "-initrd",
                    work / "init.cpio",
                    "-append",
                    "rdinit=/init panic=1",
                ],
                check=True,
                timeout=180,
                pass_fds=inherit,
            )
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                return read_report(data, target.version)
