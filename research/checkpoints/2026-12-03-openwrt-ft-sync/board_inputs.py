"""Compare the selected AN7581 source inputs across the two-commit non-target tail."""
import argparse
import hashlib
import json
from pathlib import Path
import stat

SCOPES = ('target/linux/airoha', 'target/linux/generic', 'package/kernel/mt76',
          'package/firmware/linux-firmware')
OLD = b'CONFIG_VERSION_CODE="r38726-merged-c0ed13f6e0-tx5p1"'
NEW = b'CONFIG_VERSION_CODE="r38728-merged-3e2654d3e6-tx5p1"'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def files(root, scope):
    folder = root / scope
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError('Missing real input directory: ' + scope)
    result = {}
    for path in sorted(folder.rglob('*')):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if stat.S_ISLNK(mode):
            content = path.readlink().as_posix().encode()
        elif stat.S_ISREG(mode):
            content = path.read_bytes()
        else:
            raise ValueError('Unexpected input type: ' + str(path))
        result[path.relative_to(root).as_posix()] = [mode, digest(content)]
    if not result:
        raise ValueError('Empty input directory: ' + scope)
    return result


def compare(previous, selected):
    if previous.samefile(selected):
        raise ValueError('Independent prepared trees required')
    old = (previous / '.config').read_bytes()
    new = (selected / '.config').read_bytes()
    if old.splitlines().count(OLD) != 1 or new.splitlines().count(NEW) != 1 or old.replace(OLD, NEW) != new:
        raise ValueError('Board config differs beyond the version code')
    if not {b'CONFIG_TARGET_airoha=y', b'CONFIG_TARGET_airoha_an7581=y',
            b'CONFIG_TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi=y'}.issubset(new.splitlines()):
        raise ValueError('Wrong board selection')
    result = {}
    for scope in SCOPES:
        a, b = files(previous, scope), files(selected, scope)
        if a != b:
            changed = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
            raise ValueError(f'{scope}: {len(changed)} changed inputs; first: {changed[0]}')
        if scope == 'target/linux/airoha':
            for required in ('dts/an7581-w1700k-ubi.dts', 'an7581/config-6.18', 'image/an7581.mk'):
                if scope + '/' + required not in b:
                    raise ValueError('Missing board input: ' + required)
        result[scope] = dict(paths=len(b), manifest_sha256=digest(
            json.dumps(b, sort_keys=True, separators=(',', ':')).encode()))
    return dict(previous_config=digest(old), selected_config=digest(new), only_config_delta='CONFIG_VERSION_CODE',
                equal_scopes=result, full_image=False, hardware=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('previous', type=Path)
    p.add_argument('selected', type=Path)
    a = p.parse_args()
    print(json.dumps(compare(a.previous, a.selected), indent=2))
