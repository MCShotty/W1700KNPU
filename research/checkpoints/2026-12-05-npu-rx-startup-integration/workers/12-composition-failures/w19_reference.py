"""Frozen projection of the measured W19 checkpoint s5 (not generated fixtures)."""
import json
from pathlib import Path
from rx_replay import W19, require

META = dict(
    selected='3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b',
    routine_body='13c4f8a4299ac735dfb366d7a03eac651f307ce6110c5a62864a24f05f09d8ca',
    elf='d4d9505447598d41aeddb9f280fc228a4b88d84b601f53d7cd56be5b9765c54b',
    source='5ade513f7946e5729ab20cf87ede2c34c4fe582ddd110d52553626cf8f1112f8',
    linked_into_firmware=False, device_irq=False, physical=False,
)
MMIO = '718f54ffd44e3861fdfc44efe9aa840ab0ee2743e95ca52621a4e94c487d1428'
# failed, filled, issued, (call, read, write), event ID, SRAM ID, guarded-ring ID
ROWS = {
    'all-issued': (0, 2048, 2048, (2049, 8195, 6156),
        '9ef8ad989201fb17835744818b03780edc9127b334d63ddddbff26f32c4c6252',
        '453852a26b02d782bae71852dab465dda35f1ebcb8b99f2d0056965f9a101c85',
        '30f2d55ea68ee09871cda636e6273fbac1e5e0268bb27b030f2c80a03a5daed5'),
    'first': (1, 2047, 2047, (2050, 8193, 6154),
        '1c48b727bf11f5d4ae29c1e29eb51172d4782d2ea52f6ee817a9d77a0146c57f',
        '65589a1fdbb2b48bc13f65fc5549c17a0701b0a66fbd3cfbee9ab429805f79a4',
        '78b52dd93e5c504c676ac74829ca918ab50ebcf5c8ce406d6ffa674aef48240c'),
    'end-of-first': (1, 2047, 2047, (2050, 8193, 6154),
        '0516faa9b1f1a3ea4f732d8877f6226fa908af89ab3821602ea5d5ace3739932',
        '65589a1fdbb2b48bc13f65fc5549c17a0701b0a66fbd3cfbee9ab429805f79a4',
        '5aeb877b1c8f1840b16a9a4ea4cff2248a445d92486abfa4214b9b2159eaab88'),
    'start-of-second': (1, 2047, 2047, (2050, 8193, 6154),
        '97e0797e435602869bba34b91f7a01610a3821f02f4ba23885e43f2180885e7a',
        '65589a1fdbb2b48bc13f65fc5549c17a0701b0a66fbd3cfbee9ab429805f79a4',
        'bc66be5b1ee566575a2787f1094516ffd4ce9e12b89db883e8eb309a1792b199'),
    'last': (1, 2047, 2047, (2050, 8193, 6154),
        'ab339bbea3ec0f6dbcc13d02b34f53582e593ddcd3fff89b511cf9e233896c1c',
        '65589a1fdbb2b48bc13f65fc5549c17a0701b0a66fbd3cfbee9ab429805f79a4',
        'c474d1f2a3427dca2c0d15efc3fa1288533ab7108f6d46f200322f7fb3089ba2'),
    'three-refusals-and-wrap': (1, 2043, 2045, (2052, 8189, 6150),
        'd508e68cc7ad100efcb1ecfd306f0df402af4a4467ac5d1f6e7a8c0fab54a99e',
        '977da9394af6f440ba2a05c165b7ce35c869997fc04f14ef5755d118ba68a562',
        'b1574644e22c928be8a890aad824533d039a536143321b24d5962c283723a7f7'),
}


def expected(name):
    bad, good, issued, counts, events, sram, ring = ROWS[name]
    return dict(allocation_calls=2048, counts=dict(zip(('call', 'r', 'w'), counts)),
                event_digest=events, events=sum(counts), failed_counter=bad,
                filled_counter=good, issued=issued, memory=[sram, ring, MMIO],
                refused=list(W19[name].refused))


def check_archive(path):
    data = json.loads(Path(path).read_bytes())
    require(all(k in data and data[k] == v for k, v in META.items()), 'wrong W19 checkpoint identity')
    require(data.get('cases') == {k: expected(k) for k in W19}, 'wrong W19 six-case checkpoint')


def compare(name, r, memory, role):
    want = expected(name)
    observed = {k: (memory[k] if k in memory else r.summary[k]) for k in want}
    diffs = [k for k in want if observed[k] != want[k]]
    require(not diffs, f'{role} / {name}: differs from s5 in {", ".join(diffs)}')
