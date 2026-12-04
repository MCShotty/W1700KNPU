"""Reviewed addresses and receipt projections for the W1700K core-2 ledger."""
import hashlib
import json
from pathlib import Path

BASE = 0x84000000
SIZE = 1099244  # s12 views.*.pre.code; flat CODE, not ELF
W22 = 'e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54'
W22_DATA = '136cc1902a30ada20774778e4c531d61b9e9e6c33ab117f4ef15545da9232325'
W20 = '9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e'
W20_DATA = '8544957cbfb079b4e904a2dcfe7344cdf7f99b9fee62f0e817751752bf21adce'
TX7 = '3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b'
RETAIL = 'e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643'
PAIR_ID = '21c919a4d1e60e1b8762c670875f88db784d1f3ed41cad29a9942625385253ae'
POP, POP_END = 0x84004c16, 0x84004ccc
RUNTIME, RUNTIME_END = 0x84009da4, 0x84009fc8
POP_CALL, POP_RA = 0x84009e74, 0x84009e78
START_SITE, START_CALL, START_RA = 0x84055bf2, 0x84055c32, 0x84055c34
POP_LINKED, POP_LINKED_END = 0x84057000, 0x84057090
PUBLIC, DETOUR, BRIDGE = 0x8400e330, 0x8400e336, 0x84055600
GATE_CALL, GATE_RA, GATE = 0x8400e37a, 0x8400e37e, 0x84047000
WINDOWS = {'publisher': (0x84057200, 0x84057400),
           'handoff': (0x84057400, 0x84058000)}  # s1: permissions for placement, not coverage
ROUTES = {'publisher': ((0x84009f58, 0x8400f1b4, 0x84009f5c),
                        (0x84009f9e, 0x8400f1b4, 0x84009fa2)),
          'handoff': ((0x84009eb6, 0x8400f1ea, 0x84009eba),)}

# name, [lo,hi), catalogue reference. The s2-s7 ends are the ends of
# the displayed instruction windows, not estimates from function names.
SERVICE = (
    ('runtime.original_pop', POP, POP_END, 's9:156-171'),
    ('runtime.host_rx', RUNTIME, RUNTIME_END, 's5:108-294; s9:156-161'),
    ('runtime.slow_band', 0x8400e87a, 0x8400ec48, 's4:215-533'),
    ('runtime.worker', 0x8400ec48, 0x8400ee0a, 's3:96-248'),
    ('runtime.wrapper', 0x8400ee0a, 0x8400ee10, 's2:12-15'),
    ('runtime.publisher', 0x8400f1b4, 0x8400f1ea, 's7:26-44'),
    ('runtime.handoff', 0x8400f1ea, 0x8400f528, 's6:183-455'),
)

# edge id, site, target, real architectural link, format, observation in receipts
NATIVE_EDGES = (
    ('worker-entry', 0x8400ee0e, 0x8400ec48, 0x8400ee10, 'c.jal', 'static; worker has no return in scope'),
    ('worker-log', 0x8400eca4, 0x840048f4, 0x8400eca8, 'jal', 'static'),
    ('slow-band1', 0x8400ed20, 0x8400e87a, 0x8400ed22, 'c.jal', 'static'),
    ('slow-band0', 0x8400ed68, 0x8400e87a, 0x8400ed6a, 'c.jal', 'static'),
    ('rx-band1', 0x8400ed8e, RUNTIME, 0x8400ed92, 'jal', 'static'),
    ('rx-band0', 0x8400edd8, RUNTIME, 0x8400eddc, 'jal', 'static'),
    ('runtime-pop', POP_CALL, POP, POP_RA, 'jal', 's9 isolated call and return, owned/empty'),
    ('handoff', *ROUTES['handoff'][0], 'jal', 's9 owned stops at helper entry; no return observed'),
    ('return-id', 0x84009f6c, 0x84004b96, 0x84009f70, 'jal', 'static; after handoff failure'),
    ('publish-batch', *ROUTES['publisher'][0], 'jal', 'static'),
    ('publish-remainder', *ROUTES['publisher'][1], 'jal', 'static'),
    ('rx-delay', 0x84009fb8, 0x8400bad6, 0x84009fbc, 'jal', 's9 diagnostic stops at helper entry'),
    ('slow-log0', 0x8400ea3e, 0x840048f4, 0x8400ea42, 'jal', 'static'),
    ('slow-log1', 0x8400ea72, 0x840048f4, 0x8400ea76, 'jal', 'static'),
    ('slow-copy', 0x8400eb32, 0x840053a6, 0x8400eb36, 'jal', 'static; helper call is not completion evidence'),
    ('handoff-log0', 0x8400f476, 0x840048f4, 0x8400f47a, 'jal', 'static'),
    ('handoff-log1', 0x8400f48a, 0x840048f4, 0x8400f48e, 'jal', 'static'),
)
UNBOUNDED = (
    ('runtime.return_id', 0x84004b96, 's5:265-270', 'static conditional call'),
    ('runtime.log', 0x840048f4, 's3:127; s4:366,382; s6:398,404', 'static callsites'),
    ('runtime.delay', 0x8400bad6, 's5:284-291; s9:9-16,73-80', 'isolated entry only'),
    ('runtime.copy_helper', 0x840053a6, 's4:432-446', 'static callsite'),
    ('startup.selected_gate', GATE, 's11:536-552; s12:250-269,646-665', 'cold entry only; closed admission'),
)

# s11 inherited W17 geometry, checked again against s10's W20 section bounds.
INHERITED = {
    'public.prologue': (PUBLIC, DETOUR), 'public.detour': (DETOUR, DETOUR + 4),
    'public.bypassed': (DETOUR + 4, GATE_CALL), 'public.gate_call': (GATE_CALL, GATE_RA),
    'public.continuation': (GATE_RA, 0x8400e3f4), 'island.bridge': (BRIDGE, 0x84055610),
    'island.c_prefix': (0x84055610, 0x840556c2), 'leaf.l2': (0x84055800, 0x84055838),
    'leaf.tables': (0x84055838, 0x8405591e), 'leaf.aux': (0x8405591e, 0x84055a18),
}
SECTIONS = {'.cold_prefix': (BRIDGE, 0x840556c2), '.cold_leaf': (0x84055800, 0x84055a18),
            '.rx_startup': (0x84055b00, 0x84055db8), '.checked_base': (0x8400b928, 0x8400b94e),
            '.checked_slots': (0x8400baae, 0x8400bad6)}
SYMBOLS = {'w19_b928': (0x8400b928, 38), 'w19_baae': (0x8400baae, 40),
           'w19_id_ring_init': (0x84055b00, 70), 'w19_rx_setup_9fc8': (0x84055b46, 416),
           'w19_ring_lookup': (0x84055ce6, 108), 'w19_memfill': (0x84055d52, 102)}
W20_EDGES = (  # s10 .build.calls; AUIPC address, executing JALR, new target, rd
    (0x8405563e, 0x84055642, 0x84055ce6, 1), (0x84055672, 0x84055676, 0x84055ce6, 1),
    (0x8405569e, 0x840556a2, 0x84055b00, 1), (0x840556ae, 0x840556b2, 0x84055b46, 1),
    (0x84055830, 0x84055834, 0x84055d52, 0), (0x840558d2, 0x840558d6, 0x8400b928, 1),
    (0x840558fa, 0x840558fe, 0x8400baae, 1),
)
W20_BOOT_EDGES = (
    ('fill', 0x84055d52, 0x84055626), ('anchors', 0x8400b928, 0x840558da),
    ('strided', 0x8400baae, 0x84055902), ('lookup', 0x84055ce6, 0x84055646),
    ('lookup', 0x84055ce6, 0x8405567a), ('ids', 0x84055b00, 0x840556a6),
    ('rx', 0x84055b46, 0x840556b6),
)
RESERVED = ((0x8405403c, 0x84054170), (0x84054200, 0x84054366),
            (0x84054400, 0x84054a76), (0x84054b00, 0x84054e80),
            (0x84055200, 0x840553cc), (0x84056000, 0x840561be))
RECEIPT_PATHS = {
    's8': 'research/checkpoints/2026-12-05-npu-buffer-ownership/PAIR.json',
    's9': 'research/checkpoints/2026-12-05-npu-buffer-ownership/RUNTIME.json',
    's10': 'research/checkpoints/2026-12-05-npu-rx-startup-integration/PAIR.json',
    's11': 'research/checkpoints/2026-12-05-npu-startup-workers/COVERAGE.json',
    's12': 'research/checkpoints/2026-12-05-npu-buffer-ownership/BOOT.json',
}


class Refusal(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Refusal(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def is_pin(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def read_file(path):
    path = Path(path)
    require(path.is_file(), f'not a local regular file: {path}')
    return path.read_bytes()


def pinned(path, expected):
    require(is_pin(expected), 'expected a lowercase whole-file SHA-256 pin')
    blob = read_file(path)
    require(sha(blob) == expected, 'whole-file SHA-256 mismatch')
    return blob


def parse_json(blob):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            require(key not in obj, f'duplicate JSON field: {key}')
            obj[key] = value
        return obj

    def nonfinite(token):
        raise Refusal(f'invalid JSON token: {token}')

    out = json.loads(blob.decode('utf-8'), object_pairs_hook=unique, parse_constant=nonfinite)
    require(isinstance(out, dict), 'expected JSON object')
    return out


def load_receipts(root):
    docs, files = {}, {}
    for source, name in RECEIPT_PATHS.items():
        blob = read_file(Path(root) / name)
        docs[source] = parse_json(blob)
        files[source] = {'path': name, 'file_sha256': sha(blob)}
    return docs, files


def check_loader(doc, code, data, name):
    require(doc['production_selected'] is False and doc['loader']['production_selected'] is False,
            f'{name}: not a production selection')
    rows = doc['loader']['rows']
    for key in ('candidate', 'repeated'):
        row = rows[key]
        require((row['code'], row['copied'], row['data'], row['copies'], row['result']) ==
                (code, code, data, 2, 0) and all(row[k] is True for k in
                ('checked_pair', 'published', 'exposed')), f'{name}: not the checked/copied pair')
    for key in ('mixed-code', 'mixed-data', 'corrupt-data-payload'):
        row = rows[key]
        require((row['copies'], row['result'], row['io_reads'], row['io_writes']) == (0, -22, 0, 0) and
                all(row[k] is False for k in ('checked_pair', 'published', 'exposed')),
                f'{name}: loader negative {key}')
    return rows['candidate']['runtime_data']


def check_receipts(docs):
    pair, runtime, w20, previous, boot = (docs[s] for s in ('s8', 's9', 's10', 's11', 's12'))
    w20rt = check_loader(w20, W20, W20_DATA, 'W20')
    w22rt = check_loader(pair, W22, W22_DATA, 'W22')
    b20, b22 = w20['build'], pair['build']
    require((b20['code'], b20['raw_data'], b22['parent_code'], b22['parent_data'], b22['code'], b22['data']) ==
            (W20, W20_DATA, W20, W20_DATA, W22, W22_DATA), 'W20/W22 CODE/DATA lineage')
    older = previous['report']
    require(previous['hardware'] is False and previous['full_claim_refused'] is True and
            older['fully_reconstructed'] is False and
            (b20['parent_code'], w20['previous']) == (older['image_lineage']['combined_raw'],
            older['image_lineage']['combined_pair_report_id']), 's10/s11 lineage or scope')
    require((b22['site'], b22['call'], b22['return_pc'], b22['target'], b22['original'], b22['bytes']) ==
            (START_SITE, START_CALL, START_RA, POP_LINKED, POP, POP_LINKED_END - POP_LINKED),
            's8 source-startup pop route/bounds')
    header = b22['rejected_header_page']
    require((header['at'], header['end'], header['component']) == (*RESERVED[-1], 'headers'), 's8 header exclusion')
    require(tuple(tuple(int(x, 16) for x in bounds) for bounds in older['excluded']['inherited_reservations']) ==
            RESERVED[:-1] and older['excluded']['disallowed_retail_gate_target'] == '0x8400f832', 's11 exclusions')
    for name, (lo, hi) in INHERITED.items():
        region = older['regions'][name]
        require(tuple(int(x, 16) for x in region['interval']) == (lo, hi) and region['bytes'] == hi - lo,
                f's11 bounds: {name}')
    require(older['exclusive_bytes']['linked_owned_union'] == 734, 's11 inherited owned union')
    isolated = []
    for name, lo, hi in (('leaf.l2', 0x85000000, 0x85000038), ('leaf.tables', 0x85000038, 0x85000122),
                         ('leaf.aux', 0x85000122, 0x8500021c)):
        row = older['regions'][name]['isolated_equivalence']
        require(row['address_space'] == 'test-only' and tuple(int(x, 16) for x in row['interval']) == (lo, hi),
                f's11 isolated address space: {name}')
        isolated.append((name, lo, hi))
    require(older['exclusive_bytes']['isolated_leaf_text_not_added'] == sum(hi-lo for _, lo, hi in isolated) and
            b20['anchor_c_reference_only'] is True, 'isolated/reference-only scope')
    for name, (lo, hi) in SECTIONS.items():
        item = b20['sections'][name]
        require(item['bytes'] == hi-lo and is_pin(item['sha256']), f's10 section bounds: {name}')
    require({k: (v['pc'], v['bytes']) for k, v in b20['symbols'].items()} == SYMBOLS, 's10 symbol bounds')
    require(tuple((c['auipc'], c['jalr'], c['new'], c['link']) for c in b20['calls']) == W20_EDGES,
            's10 linked W20 bindings')
    require(boot['pair'] == runtime['pair'] == PAIR_ID and boot['schema'] == 'w22-buffer-cold/v1', 's9/s12 pair or schema')
    require(all(v is False for v in (w20['physical'], pair['hardware'], boot['physical'], boot['production_selected'],
            runtime['physical'], runtime['device_irq'])) and pair['experimental'] is True and runtime['modeled_hart_id'] is True,
            'offline/model-only evidence')
    require((runtime['original_pop'], runtime['runtime_return'], runtime['startup_return']) == (POP, POP_RA, START_RA),
            's9 runtime/startup link identities')
    layout = runtime['runtime']['layout']
    for arm, code, op, target in (('parent', W20, 'addi', POP), ('child', W22, 'lui', POP_LINKED)):
        la = layout[arm]
        require(layout[arm+'_code'] == code and la['pop_end'] == POP_END and
                la['source_startup'] == [START_SITE, op, START_CALL, target, START_RA] and
                la['runtime'] == [RUNTIME, POP_CALL, POP, POP_RA], 's9 source versus runtime routes')
    for name, lo, hi in (('caller', RUNTIME, RUNTIME_END), ('original_pop', POP, POP_END),
                         ('source_start_c_jalr', START_CALL, START_RA)):
        a, b, digest = layout['equal_windows'][name]
        require((a, b) == (lo, hi) and is_pin(digest), f's9 equal window: {name}')

    outcomes = []
    cases = runtime['runtime']['cases']
    for lane, owned in ((0, 2051), (1, 2175)):
        for mode, val, pc, stop in (('owned', owned, 0x8400f1ea, 'helper-entry'),
                                    ('empty-pop', 0xffffffff, 0x46510000, 'caller-return'),
                                    ('no-descriptor', None, 0x46510000, 'caller-return'),
                                    ('diagnostic', None, 0x8400bad6, 'helper-entry')):
            key = f'{lane}:{mode}'
            expected = [('boundary', pc, stop, val)]
            if val is not None:
                expected += [('call', POP_CALL, 'before-call', None), ('pop-return', POP_RA, 'at-pop-return', val)]
            for suffix, where, why, a0 in expected:
                row = cases[f'{key}:{suffix}']
                require((row['pc'], row['stop'], row['pop_a0'], row['pop_link']) ==
                        (where, why, a0, POP_RA if a0 is not None else None) and
                        row['pop_abi'] is (True if a0 is not None else None) and is_pin(row['trace_sha256']),
                        f's9 runtime case {key}:{suffix}')
            outcomes.append({'lane': lane, 'case': mode, 'stop_pc': pc, 'stop': stop, 'pop_a0': val})

    cold = {}
    for arm, code, data, target in (('parent', W20, w20rt, POP), ('child', W22, w22rt, POP_LINKED)):
        p, v = boot['pops'][arm], boot['views'][arm]
        pre = v['pre']
        require((pre['code']['base'], pre['code']['bytes'], pre['code']['sha256'], pre['runtime_data']['sha256']) ==
                (BASE, SIZE, code, data), f's12 loader/cold binding: {arm}')
        require((p['call'], p['entry'], p['link'], p['port_accesses']) == (START_CALL, target, START_RA, 6144) and
                p['counts'] == {'call': 2048, 'entry': 2048, 'return': 2048} and
                p['hardware_grant_observed'] is False and p['observer_writes'] is False,
                f's12 cold startup pop observations: {arm}')
        require(v['owner'] == 'startup' and v['pops'] == 2048 and v['ids_constructed'] == 8192 and
                v['physical'] is False and v['observer_writes'] is False, f's12 cold ownership: {arm}')
        require(tuple((x['label'], x['pc']) for x in v['gate']) ==
                (('public', PUBLIC), ('gate_call', GATE_CALL), ('gate', GATE)) and
                v['gate'][-1]['ra'] == GATE_RA, f's12 selected gate ingress: {arm}')
        samples = v['closed_samples']
        require(samples and all(x['admission'] == 0 and x['parked'] == [1]*8 for x in samples),
                f's12 not a closed admission sample: {arm}')
        require(tuple((c['role'], c['pc'], c['ra']) for c in v['source_calls']) == W20_BOOT_EDGES,
                f's12 W20 call/link observations: {arm}')
        cold[arm] = {'code_sha256': code, 'pop_target': target, 'pop_return': START_RA,
                     'modeled_calls_entries_returns': p['counts'], 'closed_samples': len(samples),
                     'gate_entry': GATE, 'gate_return_observed': False, 'workers_released': False}
    require(boot['pops']['child']['status_discarded'] == 2048 and boot['pops']['child']['status_values'] == [] and
            boot['pops']['parent']['normalized'] == boot['pops']['child']['normalized'], 's12 pop observer scope')
    return {'w20_sections': b20['sections'], 'w22_body_sha256': b22['body_sha256'],
            'equal_windows': layout['equal_windows'], 'isolated': isolated,
            'w20_w22_cold': cold, 'w22_isolated_runtime': outcomes}
