"""Exercise the installed WSL REA launcher on the pinned, harmless arithmetic ELF."""
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import time

SAMPLE = 'd7bd97afebc13478dde286e091fcdcb778dd9611886576ff858562e2c18b0dff'


def need(condition, why):
    if not condition:
        raise ValueError(why)


def smoke(sample, out):
    need(out.is_dir() and hashlib.sha256(sample.read_bytes()).hexdigest() == SAMPLE, 'Wrong smoke input')
    def alarm(*_):
        raise TimeoutError('MCP response timed out')
    signal.signal(signal.SIGALRM, alarm)
    start = time.monotonic()
    with (out / 'wire.jsonl').open('x') as trace, (out / 'stderr.log').open('x') as err:
        p = subprocess.Popen(['/home/captain/.local/bin/rea', 'mcp'], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=err, text=True, encoding='utf-8')
        def record(direction, m):
            print(json.dumps(dict(direction=direction, message=m)), file=trace, flush=True)
        def send(method, params=None, seq=None):
            m = dict(jsonrpc='2.0', method=method)
            if params is not None:
                m['params'] = params
            if seq is not None:
                m['id'] = seq
            record('send', m)
            print(json.dumps(m), file=p.stdin, flush=True)
            if seq is None:
                return
            signal.alarm(240)
            try:
                while True:
                    q = json.loads(p.stdout.readline())
                    record('receive', q)
                    if 'id' not in q:
                        continue
                    need(q['id'] == seq and 'error' not in q and not q['result'].get('isError'),
                         'Unexpected or failed MCP response')
                    return q['result']
            finally:
                signal.alarm(0)
        def call(seq, name, args):
            return send('tools/call', dict(name=name, arguments=args), seq)['structuredContent']
        try:
            hello = send('initialize', dict(protocolVersion='2025-06-18', capabilities={},
                         clientInfo=dict(name='verified-default-launcher', version='1')), 1)
            need(hello['serverInfo'] == dict(name='rea', version='7.0.0'), 'Wrong server')
            send('notifications/initialized')
            opened = call(2, 'open_binary', dict(path=str(sample), provider_id='ghidra'))['result']
            need(opened['sha256'] == SAMPLE and opened['format'] == 'elf', 'Wrong binary opened')
            evidence = call(3, 'procedure_pseudo_code', dict(procedure='sum_of_inputs'))
            provider = evidence['provider']
            need(provider['id'] == 'ghidra' and provider['version'] == '12.2' and
                 evidence['subject']['identity']['sha256'] == SAMPLE and
                 'sum_of_inputs(' in evidence['normalized_result'] and 'return b + a;' in evidence['normalized_result'],
                 'Wrong decompiler or function')
            need(call(4, 'close_binary', {}) == {'result': None}, 'Failed to close sample')
            p.stdin.close()
            need(p.wait(timeout=30) == 0, 'MCP did not exit cleanly')
        finally:
            if not p.stdin.closed:
                p.stdin.close()
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
    return dict(server=hello['serverInfo'], provider=provider, sample_sha256=SAMPLE,
                evidence_id=evidence['evidence_id'], procedure='sum_of_inputs', closed=True,
                seconds=round(time.monotonic()-start, 3))


if __name__ == '__main__':
    sample, out = (Path(arg).resolve() for arg in sys.argv[1:])
    result = smoke(sample, out)
    with (out / 'result.json').open('x') as f:
        print(json.dumps(result, indent=2), file=f)
    print(json.dumps(result))
