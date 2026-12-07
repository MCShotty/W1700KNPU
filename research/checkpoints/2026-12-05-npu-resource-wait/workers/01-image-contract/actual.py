"""Read-only W31 adapter for the measured flat CODE and ELF inputs."""
import json
import os
from pathlib import Path
from stat import S_ISREG

from image_contract import ContractError, digest, need, table, verify_images

ENV = (
    'W31_HERE', 'W30_HERE', 'W31_PARENT_CODE', 'W31_CHILD_CODE',
    'W31_SHIPPING_CODE', 'W31_ELF', 'W31_STOCK_ELF', 'W31_REFERENCE_ELF',
)
# s2, W31 PAIR.json build measurements. Loader row "parent" is not this parent.
PINS = {
    'parent_code': '6104a1fd77b253980a0f69b3ebd1cf4bff7dd159bed9c5f4d88ad906bbfa9e0d',
    'code': '49403bd9b23398b805f1df16989d86c2c2c69cbeb954b12dd0c7bfd953decb26',
    'elf': '6f13e14ed72ec52b69c4064e1b70bd91894c70004d5f881b8e6c39a60eee1d7e',
    'reference_elf': '7adc3b90aed6eff119047814681d5ede1a786547a2187007fb138871c6830751',
}
LEAF_PIN = '63e9ed0ff37e57ad94890d468e269045c9f7e38e72c1f5cb7c1e9684ccc9eef7'


class MissingEvidence(ContractError):
    pass


def read_local(path, label):
    try:
        if not S_ISREG(path.stat().st_mode):
            raise MissingEvidence(f'{label}: expected a regular evidence file')
        data = path.read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        raise MissingEvidence(f'{label}: evidence file not found') from None
    except OSError:
        raise ContractError(f'{label}: cannot read evidence file') from None
    need(data, f'{label}: empty evidence file')
    return data


def pair(here, label):
    def unique(pairs):
        obj = dict(pairs)
        need(len(pairs) == len(obj), f'{label}: duplicate PAIR key')
        return obj

    try:
        doc = json.loads(read_local(here / 'PAIR.json', label), object_pairs_hook=unique)
    except (json.JSONDecodeError, UnicodeError):
        raise ContractError(f'{label}: invalid PAIR JSON') from None
    need(isinstance(doc, dict) and doc.get('physical') is False
         and doc.get('production_selected') is False, f'{label}: not experimental PAIR evidence')
    return table(doc, 'build')


def check() -> dict:
    """Validate local observations or raise MissingEvidence/ContractError."""
    env = {name: os.environ.get(name) for name in ENV}
    missing = [name for name, value in env.items() if not value]
    if missing:
        raise MissingEvidence('missing environment evidence: ' + ', '.join(missing))
    paths = {name: Path(value) for name, value in env.items()}
    build = pair(paths['W31_HERE'], 'W31_HERE/PAIR.json')
    previous = pair(paths['W30_HERE'], 'W30_HERE/PAIR.json')
    for field, expected in PINS.items():
        need(build.get(field) == expected, f'W31 PAIR: wrong measured {field}')
    need(previous.get('code') == PINS['parent_code'], 'W30 PAIR: wrong measured parent CODE')

    def evidence(key):
        return read_local(paths[key], key)

    report = verify_images(
        evidence('W31_PARENT_CODE'), evidence('W31_CHILD_CODE'), evidence('W31_ELF'),
        evidence('W31_STOCK_ELF'), evidence('W31_REFERENCE_ELF'), build, previous, leaf_pin=LEAF_PIN,
    )
    shipping = digest(evidence('W31_SHIPPING_CODE'))
    need(shipping not in (report['hashes']['parent_code'], report['hashes']['code']),
         'shipping comparator is not distinct from the experimental images')
    report['hashes']['shipping_code'] = shipping
    report['shipping_distinct'] = True
    report['scope'] = 'offline-static'
    return report


if __name__ == '__main__':
    print(json.dumps(check(), sort_keys=True))
