"""Run the provider's actual queue and RX-event C with modeled kernel and transport calls."""
import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from test_cold_probe_lifetime import function
from test_host_queue_publication import declaration, macro

HERE = Path(__file__).resolve().parent
DRIVER = Path('drivers/net/ethernet/airoha/airoha_npu.c')
HEADER = Path('include/linux/soc/airoha/airoha_offload.h')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel', type=Path, required=True)
    p.add_argument('--provider', type=Path, help='Use an independently reapplied provider from this file')
    p.add_argument('--expect', choices=('admitted', 'baseline'), required=True)
    args = p.parse_args()
    text = (args.provider or args.kernel / DRIVER).read_text()
    header = (args.kernel / HEADER).read_text()
    names = ['airoha_npu_wlan_rx_event_valid']
    for name in ('airoha_npu_rx_event_ready_locked', 'airoha_npu_bind_rx_event_locked'):
        if name + '(' in text:
            names.append(name)
    names += ['airoha_npu_wlan_alloc_rx_event_session', 'airoha_npu_wlan_alloc_queue_mem']
    fields = [macro(header, n) for n in ('NPU_NUM_CORES', 'AIROHA_NPU_WLAN_QUEUE_MANAGED')]
    fields += [macro(text, n) for n in ('NPU_WLAN_MAX_QUEUE_MEM', 'NPU_WLAN_MAX_QUEUE_BYTES',
                                        'NPU_EN7581_7996_PLAN_REGIONS', 'AIROHA_NPU_MBOX_SIZE')]
    fields += [declaration(header, 'struct', 'airoha_npu_wlan_queue_mem')]
    fields += [declaration(text, 'struct', n) for n in ('airoha_npu_retained_queue_mem', 'airoha_npu_dma_lifetime')]
    with TemporaryDirectory(prefix='rx-event-admission-') as td:
        tmp = Path(td)
        (tmp / 'fields.inc').write_text('\n'.join(fields) + '\n')
        (tmp / 'provider.inc').write_text('\n'.join(function(text, n) for n in names) + '\n')
        exe = tmp / 'check'
        subprocess.run(['cc', '-std=gnu11', '-O1', '-Wall', '-Wextra', '-Werror',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                        '-I', tmp, '-I', args.kernel / DRIVER.parent / 'w1700k',
                        HERE / 'fixtures/rx_event_admission.c', '-o', exe], check=True)
        subprocess.run([exe, args.expect], env=dict(os.environ, ASAN_OPTIONS='detect_leaks=1'),
                       timeout=15, check=True)


if __name__ == '__main__':
    main()
