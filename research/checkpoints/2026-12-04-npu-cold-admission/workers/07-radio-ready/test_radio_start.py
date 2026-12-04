"""Read-only argument and scope regressions; optional pinned-artifact integration."""
from contextlib import redirect_stdout
from copy import deepcopy
from importlib.util import find_spec
from io import StringIO
import json
import os
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import compare_start as app
import start_cfg as cfg
from start_native import Code, Refusal, check_start, polls
from start_source import Def, SOURCE_FILES, TAGS, View, matched_legacy_source, recipe


class ReceiptTests(unittest.TestCase):
    def test_receipt_only_never_attempts_host_comparison(self):
        out = StringIO()
        with patch.object(app, 'read_json', return_value=deepcopy(app.PINS)), \
             patch.object(app, 'full', side_effect=AssertionError('receipt-only attempted host observation')), redirect_stdout(out):
            self.assertEqual(app.main(['--receipt-only']), 0)
        report = json.loads(out.getvalue())
        self.assertIsNone(report['host_observation'])
        self.assertIsNone(report['boundary']['current_ready_sample'])
        r = report['receipt']
        self.assertIsNone(r['historical']['direct_ready_sample'])
        self.assertEqual(r['tx6p2']['poll_contract']['match'], 7)
        self.assertEqual(r['tx6p2']['chain_masked_word'], 1)
        self.assertEqual(r['tx6p2']['chain']['poll'], dict(reads=101, sleeps=101, success=False))
        self.assertEqual((r['tx6p2']['chain']['mcu_error'], r['tx6p2']['hold']['mcu_error']), (-5, -12))
        self.assertIsNone(r['tx6p2']['hold']['poll'])
        self.assertFalse(r['tx6p2']['wire_reply_from_device_observed'])

    def test_failed_fresh_comparison_is_not_filled_from_receipt(self):
        out = StringIO()
        with patch.object(app, 'read_json', return_value=deepcopy(app.PINS)), \
             patch.object(app, 'full', side_effect=Refusal('wrong module digest')), redirect_stdout(out):
            self.assertEqual(app.main(['--current-modules', 'wrong']), 2)
        report = json.loads(out.getvalue())
        self.assertIn('receipt', report)
        self.assertIsNone(report['host_observation'])
        self.assertEqual(report['refused'], 'wrong module digest')

    def test_receipt_contradictions(self):
        changes = [(['runs', 'chain', 'poll', 'success'], True),
                   (['runs', 'chain', 'poll', 'reads'], 100),
                   (['runs', 'hold', 'poll'], {'reads': 0}),
                   (['historical', 'direct_ready_register_capture'], True),
                   (['historical', 'hardware_ready_inferred'], 1),
                   (['historical', 'same_boot_markers'], ['WM', 'WA', 'DSP']),
                   (['historical', 'files', 'mt7996_wa.bin', 'sha256'], app.FILES['mt7996_wm.bin']['sha256']),
                   (['modules', 'mt7996e.ko'], app.R7_MODULES['mt7996e.ko']),
                   (['source_lock'], 'f'*64)]
        for path, value in changes:
            d = deepcopy(app.PINS)
            p = d
            for key in path[:-1]:
                p = p[key]
            p[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(Refusal):
                app.receipt_result(d)
        with self.assertRaises(Refusal):
            json.loads('{"mt76.ko":"a","mt76.ko":"b"}', object_pairs_hook=app.no_duplicates)


class BindTests(unittest.TestCase):
    def test_coordinator_map_exact_names_and_pins(self):
        base = Path('/local/module-map-parent')  # no I/O
        ids = list(reversed(list(app.R7_MODULES)))
        spec = {n: (Path('r7')/n, app.R7_MODULES[n]) for n in ids}
        self.assertEqual(app.selected_paths(spec, relative_to=base), {n: base/'r7'/n for n in ids})
        json_spec = {n: {'path': str(p), 'sha256': pin} for n, (p, pin) in spec.items()}
        self.assertEqual(app.selected_paths(json_spec), app.selected_paths(spec))
        core = 'mt76.ko'
        for bad in ({k: v for k, v in spec.items() if k != core}, dict(spec, extra='elsewhere'),
                    dict(spec, **{core: ('r4/mt76.ko', app.TX6P2_MODULES[core])}),
                    dict(spec, **{core: spec['mt7996e.ko']})):
            with self.subTest(bad=bad), self.assertRaises(Refusal):
                app.selected_paths(bad)
        with self.assertRaisesRegex(Refusal, 'wrong module digest'):
            Code(b'different module contents', app.R7_MODULES[core])

    def test_cohort_role_binding_and_wa_poll_reference(self):
        radio, core, lib = (Mock(sha256=n) for n in ('radio', 'core', 'library'))
        code = {'mt76-connac-lib.ko': lib, 'mt76.ko': core, 'mt7996e.ko': radio}
        site = dict(pc='.text+0x12f48')
        sites = dict(ready=dict(site=site), image_literal_refs={tag: [] for tag in TAGS})
        pairs = [('WM', 0x916400, 1), ('DSP', 0, 8), ('WA', 0, 4)]
        plan = dict(cid=2, trailer=dict(size=36, fields=dict(fw_ver=[7, 10], build_date=[17, 15])),
                    images={t: dict(start_addr=a, option=o, host_requested_override_pc_candidate=a or None) for t, a, o in pairs})
        radio.calls.return_value = []
        view = Mock(hashes={})
        view.function.return_value = None
        with patch.multiple(app, radio_sites=Mock(return_value=sites), recipe=Mock(return_value=plan),
                            observe_start=Mock(return_value={}), fw_state_lines=Mock(return_value=[]),
                            transport=Mock(return_value=dict(tx_header=dict(symbol='fill')))):
            out = {}
            app.cohort(out, code, view, {}, historical=False)
            app.radio_sites.assert_called_once_with(radio, core, False)
            self.assertEqual([c.args[0] for c in app.observe_start.call_args_list], [lib]*4)
            self.assertEqual([tuple(c.kwargs[k] for k in ('addr', 'option')) for c in app.observe_start.call_args_list][1:],
                             [(a, o) for _, a, o in pairs])
        self.assertEqual(out['module_sha256'], {'mt7996e.ko': 'radio', 'mt76.ko': 'core', 'mt76-connac-lib.ko': 'library'})
        self.assertIsNone(out['start_by_type']['DSP']['separate_post_wa_poll_site'])
        self.assertEqual(out['start_by_type']['WA']['separate_post_wa_poll_site'], site)

    def test_out_of_scope_member_never_reaches_extractor(self):
        with patch.object(app.subprocess, 'check_output', side_effect=AssertionError('extraction attempted')):
            for archive, member in [(True, 'firmware/mt7996/mt7992_wa.bin'), (False, 'lib/modules/6.18.64/mt76.ko'),
                                    (True, '../mt7996/mcu.c')]:
                with self.subTest(member=member), self.assertRaisesRegex(Refusal, 'not allowlisted'):
                    app.extract(Path('.'), -1, member, archive=archive)


def br(pc, dest, opcode=0x14000000):
    n = (dest-pc)//4
    if opcode >> 26 in (5, 37):
        return opcode | (n & 0x3ffffff)
    bits = 14 if opcode & 0x7e000000 == 0x36000000 else 19
    return opcode | ((n & ((1 << bits)-1)) << 5)


class Symbol(dict):
    def __init__(self, name, section='SHN_UNDEF', offset=0):
        super().__init__(st_shndx=section, st_value=offset)
        self.name = name


class Text(Code):
    """Synthetic instruction fixtures, never accepted by the on-disk pin check."""
    def __init__(self, first, end):
        self.text = bytearray(end)
        self.text_index = 1
        self.funcs = [(cfg.INIT, first, end-first)]
        self.rel = {}
        s = cfg.WA.encode('ascii') + b'\0'
        self.second_literal = len(s)
        rodata = SimpleNamespace(name='.rodata.str1.8', data=lambda: s + s)
        self.elf = SimpleNamespace(get_section=lambda i: rodata if i == 2 else None)

    def put(self, p, *words):
        struct.pack_into('<'+'I'*len(words), self.text, p, *words)

    def call(self, p, name):
        self.put(p, 0x94000000)
        self.rel[p] = (283, Symbol(name), 0)


COMMON = (0xaa1303e0, 0x52801e01, 0x72a001c1, 0x528000e2, 0x52807d04, 0x52800145)
CHIP = (0xb9675ea8, 0x528f3269, 0x6b48413f)  # ldr w8,[x21,#0x275c]; mov w9,#0x7993; cmp w9,w8,lsr #16


class R7Text(Text):
    def __init__(self):
        super().__init__(0x12bc4, 0x13368)
        self.sha256 = cfg.R7_RADIO_SHA
        self.funcs.append(('__mt7996_load_ram', 0xe180, 4))
        self.put(0xe180, 0xd65f03c0)
        lit = Symbol('', 2)
        self.put(0x131b4, 0x90000002)
        self.put(0x131bc, 0x91000042)
        self.rel.update({0x131b4: (275, lit, 0), 0x131bc: (277, lit, 0)})
        self.put(0x131cc, 0x9a801042, 0x17fffece)
        self.put(0x12d10, 0x52800023)
        self.put(0x12d18, 0x97ffed1a, 0x2a0003f4, 0x35000b80)
        self.put(cfg.R7_CHIP, *CHIP, br(0x12d30, cfg.R7_7993, 0x54000000),
                 0x528000e3, br(0x12d38, cfg.R7_JOIN))
        self.put(cfg.R7_7993, 0x52800063, *COMMON)
        self.call(cfg.R7_POLL, cfg.POLL)
        self.put(cfg.R7_POLL+4, 0x360020a0)
        self.call(cfg.R7_RESTART_BL, 'mt76_mcu_send_msg')
        # Deliberate decoy with complete, matching-looking linear arguments.
        self.put(cfg.R7_RESTART_BL+4, 0x528000e3, *COMMON)
        self.call(cfg.R7_RESTART_POLL, cfg.POLL)

    def ready(self):
        return cfg.ready_r7(self, polls(self))


class R7Tests(unittest.TestCase):
    def test_never_uses_restart_as_fallback(self):
        code = R7Text()
        del code.rel[cfg.R7_POLL]
        rows = polls(code)
        self.assertEqual([(r['site']['pc'], r['target']) for r in rows], [('.text+0x13288', 7)])
        with patch.object(cfg, '_r7_cases', side_effect=AssertionError('executed without normal poll')):
            with self.assertRaisesRegex(Refusal, '0x12f48'):
                cfg.ready_r7(code, rows)

    def test_rejects_wrong_wa_selection_loader_and_failure_gate_before_execution(self):
        for pc, word in [(0x131cc, 0xaa0003e2), (0x131d0, 0x14000001), (0x12d10, 0x52800043),
                         (0x12d18, 0x94000000), (0x12d20, 0x34000b80), (cfg.R7_7993, 0x528000e3),
                         (cfg.R7_POLL+4, 0x370020a0), (cfg.R7_POLL+4, 0x360020c0)]:
            code = R7Text()
            code.put(pc, word)
            with self.subTest(pc=hex(pc), word=hex(word)), \
                 patch.object(cfg, '_r7_cases', side_effect=AssertionError('executed on changed anchor')), self.assertRaises(Refusal):
                code.ready()

    def test_wa_pair_requires_same_relocated_address_even_if_strings_equal(self):
        code = R7Text()
        code.rel[0x131bc] = (277, Symbol('', 2), code.second_literal)
        self.assertTrue(code.literal_matches(0x131bc, (277,), cfg.WA))
        with self.assertRaisesRegex(Refusal, 'relocations do not pair'):
            code.ready()

    @unittest.skipUnless(find_spec('unicorn'), 'Unicorn required for executable AArch64 controls')
    def test_both_native_arms_join_and_stop_at_same_bl(self):
        code = R7Text()
        before = bytes(code.text)
        ready = code.ready()
        self.assertEqual(ready['site']['pc'], '.text+0x12f48')
        self.assertEqual(ready['target'], 7)
        self.assertEqual(ready['wa_load_edge']['on_zero']['pc'], '.text+0x12d24')
        self.assertEqual(ready['post_poll_gate']['taken']['pc'], '.text+0x13360')
        self.assertEqual(ready['post_poll_gate']['predicate'], 'w0[0] == 0')
        self.assertFalse(ready['post_poll_gate']['executed'])
        self.assertEqual(ready['excluded_restart_poll']['site']['pc'], '.text+0x13288')
        for part, arm, target in [('0x7996', [0x12d34, 0x12d38], 7), ('0x7993', [0x12f2c], 3)]:
            case = ready['cases'][part]
            self.assertEqual([case[k] for k in cfg.POLL_FIELDS], [0xe00f0, 7, target, 1000, 10])
            self.assertEqual(case['pcs'], list(range(0x12d24, 0x12d34, 4)) + arm + list(range(0x12f30, 0x12f48, 4)))
            self.assertEqual(case['stop'], 0x12f48)
            self.assertEqual(case['reads'], [[0x2600675c, 4]])
        self.assertEqual(bytes(code.text), before)

    @unittest.skipUnless(find_spec('unicorn'), 'Unicorn required for executable AArch64 controls')
    def test_wrong_chip_branch_input_or_live_operand_not_replaced_with_constants(self):
        for pc, word in [(0x12d30, br(0x12d30, cfg.R7_7993, 0x54000001)),
                         (cfg.R7_CHIP, CHIP[0] + (1 << 10)),
                         (cfg.R7_POLL-4, 0x52800165)]:  # w5=11 instead of 10
            code = R7Text()
            code.put(pc, word)
            with self.subTest(pc=hex(pc)), self.assertRaises(Refusal):
                code.ready()
        code = R7Text()
        code.rel[cfg.R7_JOIN] = (277, Symbol('', 2), 0)
        with self.assertRaisesRegex(Refusal, 'relocation in r7 poll argument path'):
            code.ready()


class SeptemberText(Text):
    def __init__(self):
        super().__init__(0xff00, 0x1058c)
        self.put(cfg.OLD_WA, 0x90000002)
        self.rel[cfg.OLD_WA] = (275, Symbol('', 2), 0)
        self.call(0xff4c, 'synthetic_load_call')
        self.put(0xff50, br(0xff50, 0x1057c, 0x35000000), *CHIP, br(0xff60, 0xff70, 0x54000000),
                 0x528000e3, br(0xff68, 0xff94))
        self.put(0xff70, 0x52800063, br(0xff74, 0xff94))
        self.put(0xff94, *COMMON)
        self.call(cfg.OLD_POLL, cfg.POLL)
        self.put(cfg.OLD_POLL+4, 0x36002e60)
        self.put(0x1057c, 0x52800001, 0xaa1303e0, 0x12800094, 0xd65f03c0)


class SeptemberTests(unittest.TestCase):
    def test_shared_tail_chip_arm_not_linear_immediate_args(self):
        code = SeptemberText()
        self.assertIsNone(polls(code)[0]['target'])
        row = cfg.ready_historical(code)
        self.assertEqual([row[k] for k in cfg.POLL_FIELDS], [0xe00f0, 7, 7, 1000, 10])
        self.assertEqual(row['comparison_chip'], '0x7996')
        self.assertEqual(row['site']['pc'], '.text+0xffac')
        self.assertEqual(row['post_poll_gate']['taken']['pc'], '.text+0x1057c')
        self.assertFalse(row['post_poll_gate']['executed'])

    def test_ambiguous_or_unrelated_historical_discriminator_is_refused(self):
        for pc, word in [(0xff60, br(0xff60, 0xff70, 0x5400000b)),  # unproven LT, not an EQ/NE part test
                         (0xff5c, CHIP[2] - (1 << 10)),  # high-halfword extraction changed
                         (0xff58, 0x52824689)]:  # comparison literal is not a known part
            code = SeptemberText()
            code.put(pc, word)
            with self.subTest(pc=hex(pc)), self.assertRaisesRegex(Refusal, 'no unique historical'):
                cfg.ready_historical(code)
        code = SeptemberText()
        code.call(cfg.OLD_POLL, 'other_helper')
        with self.assertRaisesRegex(Refusal, '0xffac'):
            cfg.ready_historical(code)


class StartTests(unittest.TestCase):
    def test_start_is_option_then_address_and_waits(self):
        adr, opt, cid = 0x12345678, 0x01020304, 2
        payload = bytes.fromhex('0403020178563412')
        args = dict(cid=cid, addr=adr, option=opt)
        self.assertEqual(check_start(cid, 8, 1, payload, **args)['payload_le'], payload.hex())
        for wrong in [(cid, 8, 0, payload), (cid|0x10000, 8, 1, payload),
                      (cid, 8, 1, struct.pack('<II', adr, opt)), (cid, 8, 1, struct.pack('>II', opt, adr)),
                      (cid, 4, 1, payload[:4]), (cid, 8, True, payload)]:
            with self.assertRaises(Refusal):
                check_start(*wrong, **args)

    def test_comparison_preserves_start_deltas_and_requires_resolved_fields_for_equality(self):
        rows = {tag: check_start(2, 8, 1, struct.pack('<II', n, 0), cid=2, addr=0, option=n)
                for tag, n in [('WM', 0), ('DSP', 8), ('WA', 4)]}
        tr = dict.fromkeys(('tx_route', 'tx_header', 'rx_route', 'rx_queue', 'waiter', 'parser'), dict(lines=[]))
        a = dict(start_by_type=rows, transport_source=tr, module_sha256=dict(app.R7_MODULES),
                 native_sites=dict(ready=dict(reg=0xe00f0, mask=7, target=None, timeout=1000, tick_ms=10)))
        b = deepcopy(a)
        b['module_sha256']['mt7996e.ko'] = app.HIST['mt7996e']
        b['native_sites']['ready']['target'] = 7
        b['start_by_type']['DSP'] = b['start_by_type']['WA']
        d = app.compare_rows(a, b)
        self.assertEqual(list(d['start_deltas']), ['DSP'])
        self.assertIsNone(d['same_mt7996_post_wa_poll_fields'])
        self.assertIsNone(d['mt7996_post_wa_poll_fields']['target']['equal'])
        self.assertFalse(d['whole_modules']['mt7996e.ko']['equal'])
        for value, equal in [(7, True), (3, False)]:
            a['native_sites']['ready']['target'] = value
            self.assertIs(app.compare_rows(a, b)['same_mt7996_post_wa_poll_fields'], equal)


C = b'''
#define MCU_CMD(t) (MCU_CMD_##t)
#define FW_FEATURE_OVERRIDE_ADDR BIT(5)
#define FW_START_OVERRIDE BIT(0)
#define FW_START_WA BIT(2)
#define FW_START_DSP BIT(3)
#define __MCU_CMD_FIELD_ID GENMASK(7, 0)
enum { MCU_CMD_FW_START_REQ = 2, MCU_CMD_PATCH_SEM_CONTROL = 0x10 };
struct mt7996_fw_trailer { u8 n_region; } __packed;
struct mt7996_fw_region { __le32 addr; __le32 len; u8 feature_set; } __packed;
static int mt7996_mcu_send_ram_firmware(struct mock *dev, int type) {
    u32 override = 0, option = 0;
    for (i = 0; i < n; i++) {
        addr = le32_to_cpu(region->addr);
        if (region->feature_set & FW_FEATURE_OVERRIDE_ADDR) override = addr;
    }
    if (override) option |= FW_START_OVERRIDE;
    if (type == MT7996_RAM_TYPE_WA) option |= FW_START_WA;
    else if (type == MT7996_RAM_TYPE_DSP) option |= FW_START_DSP;
    return mt76_connac_mcu_start_firmware(&dev->mt76, override, option);
}
'''


def view(src=C):
    return View({f: src if f == 'mt7996/mcu.c' else b'' for f in SOURCE_FILES})


def blob(*records):
    return b'\0' * 8 + b''.join(struct.pack('<IIB', *r) for r in records) + bytes([len(records)])


class SourceTests(unittest.TestCase):
    def test_typed_last_override_and_zero(self):
        data = dict(WM=blob((0x1000, 4, 32), (0x2000, 4, 32)), DSP=blob((0x2000, 8, 0)),
                    WA=blob((0x1000, 4, 32), (0, 4, 32)))
        r = recipe(view(), data)
        self.assertEqual(r['cid'], 2)
        self.assertEqual((r['images']['WM']['start_addr'], r['images']['WM']['option']), (0x2000, 1))
        self.assertEqual(r['images']['DSP']['option'], 8)
        self.assertEqual(r['images']['WA']['option'], 4)
        self.assertIsNone(r['images']['WA']['host_requested_override_pc_candidate'])
        data['WA'] = blob((0x2000, 9, 32))
        with self.assertRaises(Refusal):
            recipe(view(), data)

    def test_matched_legacy_is_not_a_status_observation(self):
        parser = '''parse() {
          struct foo *rxd;
          int ret = 0;
          int mcu_cmd = FIELD_GET(__MCU_CMD_FIELD_ID, cmd);
          if (!skb) return -ETIMEDOUT;
          rxd = (struct foo *)skb->data;
          if (seq != rxd->seq) return -EAGAIN;
          if (cmd == MCU_CMD(PATCH_SEM_CONTROL)) { ret = *skb->data; }
          else { skb_pull(skb, sizeof(*rxd)); }
          return ret;
        }'''
        r = matched_legacy_source(view(), Def('test', 1, 'parse', parser), 2)
        self.assertTrue(r['verified'])
        self.assertFalse(r['status_field_read'])
        self.assertEqual(r['source_return'], 0)
        bad = parser.replace('PATCH_SEM_CONTROL', 'FW_START_REQ')
        self.assertFalse(matched_legacy_source(view(), Def('test', 1, 'parse', bad), 2)['verified'])


class ActualArtifactTests(unittest.TestCase):
    def test_actual_september_and_selected_r7(self):
        manifest, modules = os.environ.get('RADIO_START_MODULE_MAP'), os.environ.get('RADIO_START_MODULES')
        if not (manifest or modules):
            self.skipTest('set RADIO_START_MODULE_MAP or RADIO_START_MODULES for pinned artifact run')
        self.assertFalse(manifest and modules, 'choose one module source')
        root = Path(os.environ.get('RADIO_START_REPO', '.')).resolve()
        src = os.environ.get('RADIO_START_SOURCE')
        mods = app.read_json(Path(manifest)) if manifest else Path(modules)
        base = Path(manifest).absolute().parent if manifest else None
        out = {}
        prior = app.receipt_result(app.read_json(root/app.CHECK))
        app.full(root, mods, out, selected_source=Path(src) if src else None, module_base=base)
        self.assertNotEqual(prior['tx6p2']['module_sha256']['mt7996e.ko'], out['current']['module_sha256']['mt7996e.ko'])
        self.assertEqual(out['current']['module_sha256'], app.R7_MODULES)
        self.assertEqual(out['historical']['module_sha256']['mt7996e.ko'], app.HIST['mt7996e'])
        self.assertEqual(out['historical']['module_sha256']['mt76.ko'], app.HIST['mt76'])
        self.assertEqual(out['historical']['module_sha256']['mt76-connac-lib.ko'], out['old_connac']['sha256'])
        for name, pc in [('current', '.text+0x12f48'), ('historical', '.text+0xffac')]:
            result = out[name]
            self.assertEqual(result['observer_control']['payload_le'], '0403020178563412')
            for tag, addr, opt in [('WM', 0x916400, 1), ('DSP', 0, 8), ('WA', 0, 4)]:
                row = result['start_by_type'][tag]
                self.assertEqual((row['cid'], row['addr'], row['option'], row['payload_len']), (2, addr, opt, 8))
                self.assertEqual(row['payload_le'], struct.pack('<II', opt, addr).hex())
                self.assertIs(row['wait_for_reply'], True)
                self.assertIs(row['send_executed'], False)
                site = row['separate_post_wa_poll_site']
                self.assertEqual(site['pc'] if site else None, pc if tag == 'WA' else None)
        sites = out['current']['native_sites']
        r7, old = sites['ready'], out['historical']['native_sites']['ready']
        self.assertEqual((r7['site']['pc'], old['site']['pc'], old['target']), ('.text+0x12f48', '.text+0xffac', 7))
        self.assertEqual(r7['post_poll_gate']['instruction']['pc'], '.text+0x12f4c')
        self.assertEqual(r7['post_poll_gate']['taken']['pc'], '.text+0x13360')
        self.assertEqual(r7['excluded_restart_poll']['site']['pc'], '.text+0x13288')
        inventory = {r['site']['pc']: r for r in sites['poll_calls'] if r['helper'] == cfg.POLL}
        self.assertEqual(inventory['.text+0x12f48']['role'], 'normal post-WA')
        self.assertIn('restart', inventory['.text+0x13288']['role'])
        self.assertNotIn('target', inventory['.text+0x13288'])
        self.assertEqual(set(r7['cases']), {'0x7996', '0x7993'})
        for part, target, arm in [('0x7996', 7, 0x12d34), ('0x7993', 3, 0x12f2c)]:
            case = r7['cases'][part]
            self.assertEqual([case[k] for k in cfg.POLL_FIELDS], [0xe00f0, 7, target, 1000, 10])
            self.assertEqual((case['pcs'][4], case['stop'], case['reads']), (arm, 0x12f48, [[0x2600675c, 4]]))
        self.assertEqual(out['comparison']['start_deltas'], {})
        self.assertIs(out['comparison']['same_mt7996_post_wa_poll_fields'], True)
        self.assertIs(out['r7_poll_argument_blocks_executed'], True)
        for field in ('loader_executed', 'radio_response_injected', 'radio_send_executed', 'poll_executed', 'physical'):
            self.assertIs(out[field], False)


if __name__ == '__main__':
    unittest.main()
