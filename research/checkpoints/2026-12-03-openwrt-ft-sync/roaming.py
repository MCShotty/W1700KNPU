"""Exercise the selected and upstream FT paths in target ucode, with synthetic settings only."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
from sync import AP, HOSTAPD, TIP, git, need, sha

BASE = {'ssid':'test-only','mobility_domain':'beef','auth_type':'eap2','wpa':2,'ieee80211r':True}
CASES = {
    'enterprise':({'auth_server_shared_secret':'test-radius'},'test-radius'),
    'radius_precedes_key':({'auth_server_shared_secret':'test-radius','key':'test-personal'},'test-radius'),
    'personal_fallback':({'key':'test-personal'},'test-personal'),
    'ppsk_remote':({'auth_type':'psk','ppsk':True,'ft_psk_generate_local':False,'auth_server_shared_secret':'test-radius'},'test-radius'),
    'explicit_holders':({'r0kh':['h0'],'r1kh':['h1']},'explicit'),
    'partial_holders':({'r0kh':['existing'],'key':'test-personal'},'partial'),
    'local_psk':({'auth_type':'psk','key':'test-personal'},'none'),
    'ft_disabled':({'ieee80211r':False},'none'),
    'wpa1':({'wpa':1},'none'),
    'missing':({},'refused'),
    'empty_radius_fallback':({'auth_server_shared_secret':'','key':'test-personal'},'test-personal'),
}
BIND = """
import { md5 } from 'digest';
let calls=[], errors=[];
function set_default(obj,key,val) { if (obj[key]==null) obj[key]=val; }
function append() {}
function append_vars() {}
const netifd={ setup_failed:(e)=>push(errors,e), add_process:()=>null };
"""
LIFECYCLE = """
const fs={stat:()=>true,rename:()=>push(calls,'rename')};
global.ubus={list:()=>true,call:()=>{push(calls,'configure'); return {pid:1};}};
function mlo_setup_snapshot(d) {return d;}
function validate_mlo_setup() {}
function flush_config() {}
function generate() {}
function setup_interface(k,data,cfg) {iface_roaming(cfg);}
function mlo_enabled() {return false;}
function mld_config_id() {return '';}
function dump_config() {push(calls,'write');}
"""
def function(text,name):
    matches=re.findall(r'^(?:export )?(function '+name+r'\([^\n]*\) \{.*?^};?)',text,re.M|re.S)
    need(len(matches)==1,'Missing or ambiguous function '+name)
    return matches[0]+'\n'


def run(tree,repo,target,qemu):
    def execute(js):
        command=['bwrap','--unshare-all','--die-with-parent','--ro-bind',str(target),'/','--dev','/dev','--proc','/proc',
                 '--tmpfs','/tmp','--ro-bind',str(qemu),'/tmp/qemu','--chdir','/tmp','--','/tmp/qemu','/usr/bin/ucode','-']
        return json.loads(subprocess.run(command,input=js,text=True,check=True,capture_output=True,timeout=60).stdout)
    board=(tree/AP).read_text();origin=git(repo,'show',TIP+':'+AP).decode()
    schema=json.loads((tree/(AP.split('usr/share/ucode/')[0]+'usr/share/schema/wireless.wifi-iface.json')).read_bytes())
    def aliases(x):
        if isinstance(x,dict):
            if isinstance(x.get('auth_secret'),dict):yield x['auth_secret']
            for v in x.values():yield from aliases(v)
        elif isinstance(x,list):
            for v in x:yield from aliases(v)
    need(any(r.get('default')=='auth_server_shared_secret' for r in aliases(schema)),'Alias target differs')
    results={}
    for label,src in [('official',origin),('board',board)]:
        official=label=='official'
        helpers=src[src.index('const PSK_HEX'):src.index('/* the entries iface_sae_stations() writes */')] if official else ''
        program=BIND+helpers+function(src,'iface_roaming')+'let out={};\n'
        for n,(fields,expected) in CASES.items():
            if official and n=='empty_radius_fallback':continue
            program+='{let c='+json.dumps(BASE|fields)+'; errors=[]; let refused=null;\n'
            if official:program+="refused=bss_refusal(c,'5g');\n"
            program+="try {if(!refused) iface_roaming(c);} catch(e) {refused=errors[0];}\n"
            program+='out['+json.dumps(n)+']={refused,r0:c.r0kh,r1:c.r1kh};}\n'
        rows=execute(program+"print(sprintf('%J',out));")
        need(set(rows)==set(CASES)-({'empty_radius_fallback'} if official else set()),'Incomplete roaming matrix')
        for n,r in rows.items():
            expected=CASES[n][1]
            need((r.get('refused') or None)==('FT_KEY_CANT_BE_DERIVED' if expected=='refused' else None),'Wrong refusal: '+n)
            if expected in ('refused','none'):want=(None,None)
            elif expected=='explicit':want=(['h0'],['h1'])
            else:
                key='test-personal' if expected=='partial' else expected
                digest=hashlib.md5(('beef/'+key).encode()).hexdigest()
                want=(['existing'] if expected=='partial' else ['ff:ff:ff:ff:ff:ff,*,'+digest],
                      ['00:00:00:00:00:00,00:00:00:00:00:00,'+digest])
            need((r.get('r0'),r.get('r1'))==want,'Incorrect FT holder selection: '+n)
        results[label]=sorted(rows)
    hd=(tree/HOSTAPD).read_text()
    program=BIND+function(board,'iface_roaming')+LIFECYCLE+function(hd,'setup')
    program+="let out=[]; for(let c in "+json.dumps([BASE,BASE|CASES['enterprise'][0]])+") {calls=[];errors=[]; "
    program+="try { setup({phy:'fixture',vif_phy_suffix:'',config:{},interfaces:{x:{config:{...c,mode:'ap'}}}}); } catch(e) {if(!length(errors)) die(e);} "
    program+="push(out,{calls,errors});} print(sprintf('%J',out));"
    trace=execute(program)
    need(trace==[{'calls':[],'errors':['FT_KEY_CANT_BE_DERIVED']},
                 {'calls':['rename','write','configure'],'errors':[]}],'Incorrect configuration publication ordering: '+str(trace))
    return dict(official=TIP,cases=results,configuration=trace,network=False,hardware=False,
                instrumented=['netifd notification','configuration file IO','hostapd ubus','unrelated radio setup'],
                sources={AP:sha(board.encode()),HOSTAPD:sha(hd.encode()),'official_ap':sha(origin.encode())},
                target_ucode=sha((target/'usr/bin/ucode').read_bytes()),digest_module=sha((target/'usr/lib/ucode/digest.so').read_bytes()))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('tree','repo','target','qemu'):p.add_argument(name,type=Path)
    args=p.parse_args();print(json.dumps(run(args.tree,args.repo,args.target,args.qemu),indent=2))
