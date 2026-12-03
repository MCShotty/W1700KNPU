"""Relocate only synthetic peer RAM around the live guest's physical mappings."""
SIZES=(8192,4096,0x8000,0x4000,8192,4096,512*24,0x4000,0x4000,4096)


def choose(spans,defaults):
    spans=tuple(spans)
    if len(defaults)!=len(SIZES) or any(a<0 or a%4096 for a in defaults):
        raise ValueError('Invalid fixture geometry')
    for offset in (0,0x08000000,0x04000000,0x0c000000):
        addresses=tuple(a+offset for a in defaults)
        intervals=sorted((a,a+n) for a,n in zip(addresses,SIZES))
        if any(b>0x80000000 for a,b in intervals) or any(left[1]>right[0] for left,right in zip(intervals,intervals[1:])):
            raise ValueError('Invalid scratch window')
        # Unicorn returns inclusive upper addresses.
        if not any(lo<b and a<=hi for a,b in intervals for lo,hi,_ in spans):
            return offset,addresses
    raise ValueError('No non-aliasing scratch window')
