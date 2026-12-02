"""Check the prepared AN7581 selector and reset logic with modeled registers."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile

from test_cold_probe_lifetime import function


PREFIX = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint32_t u32;
#define __iomem
#define BIT(n) (1U << (n))
#define GENMASK(h,l) ((UINT32_MAX << (l)) & (UINT32_MAX >> (31 - (h))))
struct en_clk_priv { unsigned lock; };
struct reset_controller_dev { struct en_clk_priv *dev; };
struct en_rst_data { struct reset_controller_dev rcdev; void *base; u32 bank_ofs[2]; };
#define container_of(p,t,m) ((t *)((char *)(p) - offsetof(t, m)))
#define dev_get_drvdata(p) (p)
static struct en_clk_priv clock_device;
static bool expect_locked;
static unsigned *take(unsigned *p) { assert(p == &clock_device.lock && !*p); ++*p; return p; }
static void drop(unsigned **p) { assert(**p == 1); --**p; }
#define guard(name) unsigned *held __attribute__((cleanup(drop))) = take
static u32 readl(void *p) { assert(!expect_locked || clock_device.lock); return *(u32 *)p; }
static void writel(u32 v, void *p) { assert(!expect_locked || clock_device.lock); *(u32 *)p = v; }
'''

CHECKS = r'''
int main(void) {
    const u32 seeds[] = {0, UINT32_MAX, 0xa5a5a5a5, 0x5a5a5a5a};
    u32 regs[64] = {0};
    struct en_rst_data data = {.rcdev.dev = &clock_device, .base = regs,
                               .bank_ofs = {0x20, 0x88}};
    for (unsigned s = 0; s < sizeof(seeds)/sizeof(*seeds); s++) {
        u32 initial = seeds[s];
        regs[0x9c/4] = initial;
        select_pcie(regs);
        assert(regs[0x9c/4] == (initial & ~0x7808U));
        for (unsigned id = 0; id < 64; id++) {
            unsigned bank = id / 32, mask = BIT(id % 32);
            unsigned addr = data.bank_ofs[bank] / 4, other = data.bank_ofs[!bank] / 4;
            for (unsigned asserted = 0; asserted <= 1; asserted++) {
                regs[addr] = initial;
                regs[other] = ~initial;
                expect_locked = true;
                assert(en7523_reset_update(&data.rcdev, id, asserted) == 0);
                expect_locked = false;
                assert(!clock_device.lock);
                u32 wanted = (bank ? !asserted : asserted) ? initial | mask : initial & ~mask;
                assert(regs[addr] == wanted && regs[other] == ~initial);
                assert(en7523_reset_status(&data.rcdev, id) == (int)asserted);
            }
        }
    }
}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', required=True, type=Path)
    driver = (parser.parse_args().kernel / 'drivers/clk/clk-en7523.c').read_text()
    names = ('RST_NR_PER_BANK', 'REG_NP_SCU_PCIC', 'REG_NP_SCU_SSTR',
             'REG_PCIE_XSI0_SEL_MASK', 'REG_PCIE_XSI1_SEL_MASK', 'REG_USB_PCIE_SEL_MASK')
    macros = []
    for name in names:
        definition, = re.findall(r'^#define ' + name + r'\s+[^\n]+', driver, re.M)
        macros.append(definition)
    init = function(driver, 'en7581_clk_hw_init')
    selector, = re.findall(r'\bval = readl\(base \+ REG_NP_SCU_SSTR\);[^{}]*?'
                           r'writel\(val, base \+ REG_NP_SCU_SSTR\);', init)
    program = '\n'.join([PREFIX, *macros, 'static void select_pcie(void *base) { u32 val;',
                         selector, '}', function(driver, 'en7523_reset_update'),
                         function(driver, 'en7523_reset_status'), CHECKS])
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / 'clock-sync'
        subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-fsanitize=undefined',
                        '-fno-sanitize-recover=all', '-x', 'c', '-', '-o', exe],
                       input=program, text=True, check=True)
        subprocess.run([exe], check=True, timeout=5)
    print('Passed 4 selector patterns and 512 reset/status cases (modeled MMIO and lock).')


if __name__ == '__main__':
    main()
