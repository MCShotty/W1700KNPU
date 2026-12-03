"""Compare the selected Wi-Fi contract with official OpenWrt, entirely offline."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

BASE='package/network/config/wifi-scripts/files/lib/netifd/'
ALLOC=BASE+'wireless-macaddr.uc'
ACL='package/network/services/hostapd/files/wpad_acl.json'
RPC=r'^\s*(macaddr_(?:get|sync|release|list)):\s*\{'
IO="""const nl80211 = { const: {}, request: () => [] };
const netifd = { L_WARNING: 4, log: () => null };
const readfile = (p) => ({
  index:'0', macaddress:'02:00:00:00:00:10', addresses:'02:00:00:00:00:10',
  address_mask:'ff:ff:ff:ff:ff:ff'
})[split(p, '/')[-1]];"""
RUN="""
let rows = {};
const opts = {phy:'phy0', group:'g', radio:0};
let ap = {...opts, owner:'hostapd', name:'ap'}, sta = {...opts, owner:'wpa_supplicant', name:'sta'};
let a = macaddr_get(ap), s = macaddr_get(sta);
rows.distinct_owners = !!a.macaddr && !!s.macaddr && a.macaddr != s.macaddr;
rows.stable_requery = macaddr_get(ap).macaddr == a.macaddr;
let clash = macaddr_get({...sta, macaddr:a.macaddr, static:true});
rows.reject_duplicate = clash.error == 'conflict' && clash.holder == 'hostapd/ap';
let sync = macaddr_sync({owner:ap.owner, group:'g', macaddr:{renamed:{from:'ap', macaddr:a.macaddr, phy:'phy0'}}});
let owners = macaddr_list({phy:'phy0'}).entries;
rows.rename_retains = !length(sync.refused) && length(filter(owners, (e) => e.name=='renamed' && e.macaddr==a.macaddr))==1
    && !length(filter(owners, (e) => e.name=='ap'));
macaddr_release({owner:ap.owner,name:'renamed'});
rows.dynamic_release_stales = length(filter(macaddr_list({}).entries, (e) => e.name=='renamed' && e.stale))==1;
let spec = {...opts, owner:'test',name:'static',macaddr:'02:00:00:aa:bb:cc',static:true};
rows.static_claim = macaddr_get(spec).macaddr==spec.macaddr;
owner_gone(spec.owner);
rows.static_owner_exit_removes = !length(filter(macaddr_list({}).entries,(e) => e.owner==spec.owner));
owner_gone(sta.owner);
rows.dynamic_owner_exit_stales = length(filter(macaddr_list({}).entries,(e) => e.owner==sta.owner && e.stale))==1;
print(sprintf('%J',rows));
"""


def run(tree, repo, ucode, ref):
    def blob(path):
        return subprocess.check_output(['git','-C',repo,'show',ref+':'+path])
    def sha(data):
        return hashlib.sha256(data).hexdigest()
    def require(ok,msg):
        if not ok:
            raise ValueError(msg)
    shared={}
    for path in (ALLOC,ACL,'package/network/config/netifd/Makefile'):
        data=blob(path)
        require((tree/path).read_bytes()==data,'Selected source differs: '+path)
        shared[path]=sha(data)
    path=BASE+'wireless.uc'
    rpcs=[sorted(re.findall(RPC,source,re.M)) for source in (blob(path).decode(),(tree/path).read_text())]
    require(rpcs==[['macaddr_get','macaddr_list','macaddr_release','macaddr_sync'],[]],'RPC difference changed')
    source=blob(ALLOC).decode()
    imports='import * as nl80211 from "nl80211";\nimport { readfile } from "fs";'
    require(source.count(imports)==1 and source.count('export function ')==6, 'Unrecognized allocator bindings')
    # Change only bindings for the host interpreter. All allocator function bodies are original.
    runner=source.replace(imports,IO).replace('export function ','function ')+RUN
    r=subprocess.run([ucode,'-'],input=runner,text=True,capture_output=True,check=True,timeout=10)
    rows=json.loads(r.stdout)
    require(len(rows)==8 and all(v is True for v in rows.values()),'Allocator contract differs: '+str(rows))
    return dict(official=ref,equal_sources=shared,rpc_methods=dict(official=rpcs[0],selected=rpcs[1]),
                selected_wireless_uc=sha((tree/path).read_bytes()),official_wireless_uc=sha(blob(path)),
                allocator_checks=rows,harness_sha256=sha(Path(__file__).read_bytes()),ucode_sha256=sha(ucode.read_bytes()),
                modeled=['PHY sysfs','empty nl80211 interface list','logging'],client_tested=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('tree','repo','ucode'):
        p.add_argument(arg,type=Path)
    p.add_argument('ref')
    a=p.parse_args()
    print(json.dumps(run(a.tree,a.repo,a.ucode,a.ref),indent=2))
