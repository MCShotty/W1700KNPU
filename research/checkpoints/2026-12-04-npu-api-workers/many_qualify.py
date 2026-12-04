"""Compare selected and experimental loader publications through the same two-to-seven-fragment Linux oracle."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from many_fifo import HERE,INGRESS
from ingress_inputs import digest,get,need,sha
from many_linux import Host
import pair

WORKER=HERE/'workers'/'11-seven-fragment-linux'
sys.path.insert(0,str(WORKER))
import qualify_many as q


def freeze(value):
    return json.dumps(value,sort_keys=True,separators=(',',':')).encode()


def qualify():
    cohorts={};first=None
    with TemporaryDirectory(prefix='w1700k-rx-matrix-',dir='/dev/shm') as t:
        base=Path(t);build=base/'pair';build.mkdir();h=base/'linux';h.mkdir()
        outputs,identity=pair.published(build)
        need(identity==get(INGRESS/'PAIR.json'),'Loader or pair binding differs')
        host=Host(h)
        for label,(code,data) in zip(('selected','experimental'),(outputs[0],outputs[2]),strict=True):
            actual=q.qualify(code,data,host)
            need(not any(actual[k] for k in ('physical','irq_injected','mac80211_acceptance')),'Unexpected qualification scope')
            rows=actual['trials']
            need(len(rows)==20 and all(row['skb']['bytes']==1768 and row['skb']['fragments']==row['n']-1 for row in rows),'Invalid native result')
            if first is not None:need(rows==first,'Selected and experimental native observations differ')
            else:first=rows
            cohorts[label]=dict(code=digest(code),published_data=digest(data),observations=digest(freeze(rows)),
                                completed=len(rows),retention=sum(len(r['controls']) for r in rows),
                                stale=sum(len(r['stale']) for r in rows))
            print(label,cohorts[label],flush=True)
        return dict(cohorts=cohorts,linux=host.identity,rx_trials=[dict(case=r['case'],n=r['n'],marker=r['marker'],
                    wraps=r['wraps'],skb=r['skb'],retention=[len(r['controls']),digest(freeze(r['controls']))],
                    stale=r['stale']) for r in first],pair=sha(INGRESS/'PAIR.json'),
                    sources={str(p.relative_to(HERE)):sha(p) for p in (Path(__file__),HERE/'many_fifo.py',
                    HERE/'many_linux.py',HERE/'many_fixture.c',WORKER/'qualify_many.py')},
                    physical=False,irq_injected=False,mac80211_acceptance=False,installable=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    data=json.dumps(qualify(),sort_keys=True,indent=2)+'\n'
    dest=HERE/'MANY.json'
    if args.write:dest.write_text(data)
    else:need(dest.read_bytes()==data.encode(),'Native matrix replay differs')
