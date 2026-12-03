"""Independently verify the saved stdio MCP arithmetic smoke transcript."""
import json
import sys


def correlated(records):
    seen = set()
    pending = None
    rows = []
    for row in records:
        direction, msg = row['direction'], row['message']
        if direction not in ('send', 'receive') or msg.get('jsonrpc') != '2.0':
            raise ValueError('Not a JSON-RPC 2.0 smoke record')
        if 'id' not in msg:
            if not isinstance(msg.get('method'), str) or 'result' in msg or 'error' in msg:
                raise ValueError('Malformed notification')
            continue
        seq = msg['id']
        if type(seq) is not int or seq <= 0:
            raise ValueError('Invalid smoke request ID')
        if direction == 'send':
            method = msg.get('method')
            if seq in seen or pending or not isinstance(method, str) or 'result' in msg or 'error' in msg:
                raise ValueError('Duplicated or out-of-order smoke request')
            seen.add(seq)
            pending = seq, method, msg.get('params', {})
        else:
            if not pending or pending[0] != seq or 'method' in msg or 'error' in msg or 'result' not in msg:
                raise ValueError('Unmatched or failed reply')
            rows.append((*pending[1:], msg['result']))
            pending = None
    if pending:
        raise ValueError('Unanswered smoke request')
    return rows


def check(records):
    from smoke import SAMPLE
    rows = [r for r in correlated(records) if r[0] != 'tools/list']
    if len(rows) != 4 or [r[0] for r in rows] != ['initialize'] + ['tools/call'] * 3:
        raise ValueError('Incomplete smoke exchange')
    if rows[0][2]['serverInfo'] != {'name': 'rea', 'version': '7.0.0'}:
        raise ValueError('Wrong REA server')
    op, info, close = rows[1:]
    if [r[1]['name'] for r in (op, info, close)] != ['open_binary', 'procedure_pseudo_code', 'close_binary']:
        raise ValueError('Wrong tools or call order')
    if any(r[2].get('isError') for r in (op, info, close)):
        raise ValueError('MCP reported a tool failure')
    opened, ev, closed = [r[2]['structuredContent'] for r in (op, info, close)]
    if (op[1]['arguments'].get('provider_id') != 'ghidra' or opened['result']['sha256'] != SAMPLE or
            opened['result']['format'] != 'elf' or info[1]['arguments'] != {'procedure': 'sum_of_inputs'} or
            ev['provider']['id'] != 'ghidra' or ev['provider']['version'] != '12.2' or
            ev['subject']['identity']['sha256'] != SAMPLE or 'sum_of_inputs(' not in ev['normalized_result'] or
            'return b + a;' not in ev['normalized_result'] or close[1]['arguments'] or closed != {'result': None}):
        raise ValueError('Wrong provider, sample, procedure or close result')
    return ev['evidence_id']


if __name__ == '__main__':
    for path in sys.argv[1:]:
        with open(path, encoding='utf-8') as f:
            print(check(map(json.loads, f)))
