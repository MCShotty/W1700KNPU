"""Exercise the selected upstream adblock functions without starting a service or fetching a URL."""
import gzip
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


def check(script):
    source=script.read_text()
    def function(name):
        body,=re.findall(r'^'+name+r'\(\) \{\n.*?^\}$',source,re.M|re.S)
        return body
    funcs='\n'.join(function(n) for n in ('f_chkdom','f_urlhost','f_list','f_allow'))
    with TemporaryDirectory() as temp:
        d=Path(temp);allow=d/'local';merged=d/'tmp.rem.allowlist';backup=d/'adblock.allowurl.gz'
        def call(op,scenario='fresh',url='https://lists.example.test/allow'):
            env=dict(PATH='/usr/bin:/bin',LC_ALL='C',adb_tmpdir=temp,adb_allowlist=str(allow),adb_allowurl=url,
                     adb_dnsallow='1',adb_lookupdomain='localhost',adb_awkcmd='/usr/bin/awk',adb_rmcmd='/usr/bin/rm',
                     adb_mvcmd='/usr/bin/mv',adb_sortcmd='/usr/bin/sort',adb_catcmd='/usr/bin/cat',adb_zcatcmd='/usr/bin/zcat',
                     adb_gzipcmd='/usr/bin/gzip',adb_errorlog=str(d/'error'),adb_backupdir=temp,adb_fetchcmd='fixture',
                     case_name=scenario)
            stubs='''f_log() { :; }
f_dnsallow() { cat "$1"; }
fixture() {
    [ "$case_name" != failed ] || return 1
    if [ "$case_name" = empty ]; then : > "$1"; else printf '%s\\n' 'REMOTE.test' '# ignored' 'child.remote.test' > "$1"; fi
}
'''
            subprocess.run(['/bin/sh','-c',stubs+funcs+'\n'+op],env=env,cwd=d,check=True,timeout=8)
        def expect(ok,what):
            if not ok:raise ValueError('adblock fixture: '+what)
        allow.write_text('old-local.test\n');call('f_list allowlist')
        expect(merged.read_text().splitlines()==['old-local.test','lists.example.test','remote.test','child.remote.test'],'fresh merge')
        saved=backup.read_bytes()
        expect(gzip.decompress(saved)==b'remote.test\nchild.remote.test\n','only remote entries backed up')
        allow.write_text('new-local.test\n');call('f_list allowlist','failed')
        expect(merged.read_text().splitlines()==['new-local.test','lists.example.test','remote.test','child.remote.test'] and
               backup.read_bytes()==saved,'failed fetch must not restore stale local entries')
        blocked=d/'blocked'
        blocked.write_text('remote.test\na.remote.test\nb.a.remote.test\nnotremote.test\nremote.test.other\nnew-local.test\nother.test\n')
        call('f_allow "$adb_tmpdir/blocked"')
        expect(blocked.read_text()=='notremote.test\nremote.test.other\nother.test\n','exact and label-boundary filtering')
        call('f_list allowlist','empty')
        expect(not backup.exists() and merged.read_text().splitlines()==['new-local.test','lists.example.test'],'successful empty replacement')
        call('f_list allowlist','failed','')
        expect(merged.read_text()=='new-local.test\n','local-only mode')
    return dict(cases=['fresh merge','remote-only backup','failed fetch with changed local entries','exact and descendant filtering',
                       'empty remote backup removal','local only'],network_used=False,daemon_started=False)
