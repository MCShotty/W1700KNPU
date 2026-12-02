"""Exercise actual prepared MT7996 forwarding functions under four host configurations."""
import argparse
import hashlib
import json
import re
import resource
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def function(text, decl):
    if text.count(decl) != 1:
        raise ValueError('Missing or ambiguous driver function: ' + decl)
    start = text.index(decl)
    return text[start:text.index('\n}', start)+2]


def verify(mt):
    main = (mt/'mt7996/main.c').read_text()
    mmio = (mt/'mt7996/mmio.c').read_text()
    param = re.findall(r'^bool npu_bypass_5g_with_6g\s*=\s*true;', mmio, re.M)
    if len(param) != 1 or 'npu_bypass_ndev' in (mt/'mt7996/mt7996.h').read_text():
        raise ValueError('Wrong bypass default or obsolete interface ownership')
    if main.count('mt7996_npu_bypass_check(dev);') != 2:
        raise ValueError('Expected both station notifications')
    driver = '\n\n'.join(param + [function(main, d) for d in (
        'static void mt7996_npu_bypass_flow_cleanup(', 'static void mt7996_npu_bypass_check(',
        'static int\nmt7996_net_fill_forward_path(')]) + '\n'
    mutants = [('default', 'npu_bypass_5g_with_6g = true', 'npu_bypass_5g_with_6g = false'),
               ('stale', 'WRITE_ONCE(dev->npu_bypass_5g, bypass)', '(void)bypass'),
               ('wrong-band', 'msta_link->wcid.phy_idx == MT_BAND1', 'msta_link->wcid.phy_idx == MT_BAND2'),
               ('no-cleanup', 'nf_flow_table_cleanup(wdev->netdev)', '(void)wdev')]
    rows, rejected = [], []
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        header, exe = root/'carrier.inc', root/'test'
        def run(code, flow, wed):
            header.write_text(code)
            flags = ['-DCONFIG_NET_MEDIATEK_SOC_WED=1'] if wed else []
            subprocess.run(['cc', '-std=c11', '-O1', '-fsanitize=undefined', '-fno-sanitize-recover=all',
                            '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-Wno-unused-function',
                            '-DCONFIG_NF_FLOW_TABLE='+str(flow), *flags, '-I', str(root),
                            str(HERE/'bypass_test.c'), '-o', str(exe)], check=True)
            return subprocess.run([exe], capture_output=True, text=True, cwd=root)
        for flow in (0,1):
            for wed in (0,1):
                r = run(driver, flow, wed)
                r.check_returncode()
                a,b,c = map(int, r.stdout.split())
                if (a,b,c) != (64,96 if wed else 48,4):
                    raise ValueError('Incomplete fixture matrix')
                rows.append(dict(netfilter=flow,wed=wed,topology=a,forward=b,invalid=c))
        for label, old, new in mutants:
            if driver.count(old) != 1:
                raise ValueError('Ambiguous control: ' + label)
            r = run(driver.replace(old,new),1,1)
            if r.returncode != -6 or 'Assertion' not in r.stderr:
                raise ValueError('Control was not caught by an assertion: ' + label)
            rejected.append(label)
    return dict(source_sha256=hashlib.sha256(driver.encode()).hexdigest(), matrices=rows,
                rejected=rejected, kernel_services_modeled=True, throughput_measured=False, hardware=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mt76', type=Path)
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    print(json.dumps(verify(parser.parse_args().mt76), indent=2))
