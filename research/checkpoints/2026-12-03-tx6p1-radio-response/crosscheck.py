"""Independent byte and frozen-input checks for the selected offline replay."""
from hashlib import sha256
import json
from pathlib import Path
import re

from rom_asset import PIN, digest, need

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SELECTED = ROOT / '.local/npu-build-scratch/native-c2/dec03-e5a5-tx3-audit/radio/mt76/firmware/mt7996/mt7996_rom_patch.bin'
REPLAY = {
    'receive.py', 'linear_skb.py', 'response_witness.py', 'rom_asset.py',
    'rom_layout.py', 'rom_scatter_transfer.py', 'scatter_audit.py',
    'scatter_skb.py', 'skb_queue.py', 'wm_rx_ring.py',
}


def source_reference():
    raw = SELECTED.read_bytes()
    need(sha256(raw).hexdigest() == PIN and len(raw) == 37216, 'Wrong reference ROM file')
    # Read the packed C layout independently of the worker's ROM parser.
    def word(offset):
        return int.from_bytes(raw[offset:offset + 4], 'big')
    offset, target, length = word(100), word(108), word(112)
    need((word(44), offset, target, length) == (1, 160, 0x900000, len(raw) - 160),
         'Unexpected pinned ROM region')
    data = raw[offset:offset + length]
    chunks = [data[i:i + 4096] for i in range(0, length, 4096)]
    return dict(offset=offset, target=target, bytes=length, sha256=sha256(data).hexdigest(),
                lengths=[len(c) for c in chunks], hashes=[sha256(c).hexdigest() for c in chunks])


def check_region(region, ref):
    need((region['target'], region['bytes'], region['sha256']) ==
         (ref['target'], ref['bytes'], ref['sha256']), 'Published region differs from pinned ROM')
    need([(c['length'], c['sha256']) for c in region['chunks']] ==
         list(zip(ref['lengths'], ref['hashes'])), 'Chunk sequence differs from pinned ROM')


def raw_tx_room(entries, outstanding):
    # mt76_dma_tx_queue_skb_raw refuses queued + 1 >= ndesc - 1.
    need(type(entries) is int and type(outstanding) is int and
         entries >= 3 and 0 <= outstanding <= entries - 2, 'Invalid raw TX ring occupancy')
    return entries - 2 - outstanding


def runtime_binding(out):
    manifest = json.loads((out / 'inputs.json').read_bytes())
    prefix = HERE.relative_to(ROOT).as_posix() + '/'
    # The launcher also freezes nearby offline tests and collectors. They do
    # not execute inside the guest run and may change while receipts are audited.
    runtime = {k: v for k, v in manifest.items()
               if not k.startswith(prefix) or k[len(prefix):] in REPLAY}
    required = set(json.loads((HERE.parent / '2026-12-03-cold-probe/HARNESS.json').read_bytes()))
    required.add('tests/npu/verify_coherent_budget.py')
    required.update(prefix + name for name in REPLAY)
    for checkpoint, names in (
        ('2026-12-03-tx6-pci-dma', ('launch.py', 'run.py', 'bus.py', 'queues.py', 'radio_mcu.py',
                                     'dma_witness.py', 'evidence.py', 'package.py', 'rebuild.py', 'selection.py')),
        ('2026-12-03-tx6-pci-ownership', ('pci_owner.py', 'native_link.py', 'joined.py')),
        ('2026-12-03-r38728-live-owner', ('ring_contract.py',)),
    ):
        required.update((HERE.parent / checkpoint / name).relative_to(ROOT).as_posix() for name in names)
    need(required == runtime.keys(), 'Unexpected or missing frozen runtime inputs')
    for name, pin in runtime.items():
        path = Path(name)
        need(not path.is_absolute() and '..' not in path.parts and path.parts[0] in ('research', 'tests', 'tools')
             and path.suffix == '.py' and re.fullmatch('[0-9a-f]{64}', pin), 'Invalid frozen input name or hash')
        need(digest(out / 'inputs' / pin) == pin == digest(ROOT / path),
             'Frozen input differs from the reviewed checkout: ' + name)
    encoded = json.dumps(runtime, sort_keys=True, separators=(',', ':')).encode()
    return dict(sha256=sha256(encoded).hexdigest(), files=len(runtime))
