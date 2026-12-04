"""Read an explicitly supplied, digest-bound *published* fixture for isolated integration tests only."""
from pathlib import Path
from reader_build import HERE,INGRESS,get,need,digest


def read_views(path):
    root=Path(path);proof=get(HERE/'READER_PAIR.json');prior=get(INGRESS/'PAIR.json')
    pins=[(prior['build']['selected']['code'],prior['build']['selected']['published_data']),
          (prior['build']['code'],prior['loader']['rows']['candidate']['runtime_data']),
          (proof['build']['code'],proof['loader']['rows']['candidate']['runtime_data'])]
    views=[]
    for n,pin in zip(('selected','ingress','reader'),pins,strict=True):
        pair=tuple((root/n/k).read_bytes() for k in ('CODE','DATA'))
        need(tuple(map(digest,pair))==pin,'Unrecognized runtime image: '+n);views.append(pair)
    return tuple(views),proof
