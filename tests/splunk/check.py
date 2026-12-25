#!/usr/bin/env python3
"""Offline check of the Splunk add-on splunk/TA-auditd-modular on a log of the enricher (no Splunk needed).

A small simulator of the Splunk features the add-on uses: conf files (no line continuation, no duplicate keys), the
index-time transform, JSON fields named as KV_MODE = json names them, EXTRACT on _raw, the calculated fields (EVAL-,
run in parallel) with a subset of SPL eval as the SPL reference describes it (case() skips a null condition; if()
with a null predicate, an escape other than \\\\ or \\" in a string, or a boolean result are errors), the event types
and the tags. It checks that auditd_event_id equals EVENT.EventID, that every watcher record is parsed, and that
action, status, severity, type and message_type are values the CIM 6.4 data models list; it prints the share of
events of each event type that have each CIM field. It also fails when an EventID of rust/tables.json is neither
selected by an event type nor listed in the add-on's README as not in any data model. Few hosts have the records of the
container watcher in their log: one of each kind (container-records.txt) goes through the enricher (PATH, else the one that
was built here, else the installed one), and what the add-on makes of it is compared with what is written there.

Usage: python3 -I tests/splunk/check.py [--bin PATH] [LOG ...]     (default: /var/log/auditd-modular/audit.log*)
Exit status 1 when a check fails.
"""

import json, re, sys, glob, collections, urllib.parse

# ---------------------------------------------------------------- conf files
def conf(path):
    out = collections.OrderedDict(); st = None
    for line in open(path):
        line = line.rstrip('\n')
        s = line.strip()
        if not s or s.startswith('#'): continue
        if line.endswith('\\'): raise SystemExit(f'{path}: line continuation: {line[:60]}')
        m = re.match(r'^\[(.*)\]$', s)
        if m: st = m.group(1); out.setdefault(st, collections.OrderedDict()); continue
        k, _, v = line.partition('=')
        k = k.strip()
        if k in out[st]: raise SystemExit(f'{path}: duplicate {st}/{k}')
        out[st][k] = v.strip()
    return out

# ---------------------------------------------------------------- JSON flattening (KV_MODE = json)
def pairs(kv):
    d = {}
    for k, v in kv:
        if k in d:
            d[k] = d[k] + [v] if isinstance(d[k], list) and getattr(d[k], 'dup', False) else Dup([d[k], v])
        else: d[k] = v
    return d
class Dup(list): dup = True
def jsval(v):
    if isinstance(v, bool): return 'true' if v else 'false'
    return str(v)
def flatten(o, p, acc):
    if isinstance(o, Dup):
        for v in o: flatten(v, p, acc)
    elif isinstance(o, dict):
        for k, v in o.items(): flatten(v, (p + '.' if p else '') + k, acc)
    elif isinstance(o, list):
        for v in o: flatten(v, p + '{}', acc)
    elif o is not None:
        acc.setdefault(p, []).append(jsval(o))

# ---------------------------------------------------------------- eval
TOK = re.compile(r"""\s*(?:(?P<num>\d+(?:\.\d+)?)|(?P<str>"(?:[^"\\]|\\.)*")|(?P<fld>'[^']+')|(?P<id>[A-Za-z_][A-Za-z0-9_]*)|(?P<op>==|!=|<=|>=|[(),.=<>+*/-]))""")
def tokenize(s):
    pos = 0; out = []
    while pos < len(s):
        if s[pos:].strip() == '': break
        m = TOK.match(s, pos)
        if not m: raise SyntaxError(f'bad token at {s[pos:pos+30]!r}')
        pos = m.end()
        kind = m.lastgroup; val = m.group(kind)
        if kind == 'str':
            body = val[1:-1]
            for esc in re.findall(r'\\(.)', body):
                if esc not in '\\"': raise SyntaxError(f'undocumented escape \\{esc} in {val}')
            val = re.sub(r'\\(.)', r'\1', body)
        elif kind == 'fld': val = val[1:-1]
        elif kind == 'id' and val in ('AND', 'OR', 'NOT'): kind = 'kw'
        out.append((kind, val))
    return out

class P:
    def __init__(s, toks): s.t = toks; s.i = 0
    def peek(s): return s.t[s.i] if s.i < len(s.t) else (None, None)
    def eat(s, v=None):
        k, x = s.peek()
        if v is not None and x != v: raise SyntaxError(f'expected {v}, got {x}')
        s.i += 1; return k, x
    def expr(s):
        n = s.and_()
        while s.peek() == ('kw', 'OR'): s.eat(); n = ('or', n, s.and_())
        return n
    def and_(s):
        n = s.not_()
        while s.peek() == ('kw', 'AND'): s.eat(); n = ('and', n, s.not_())
        return n
    def not_(s):
        if s.peek() == ('kw', 'NOT'): s.eat(); return ('not', s.not_())
        return s.cmp()
    def cmp(s):
        n = s.cat()
        while s.peek()[1] in ('==', '=', '!=', '<', '>', '<=', '>='):
            op = s.eat()[1]; n = ('cmp', op, n, s.cat())
        return n
    def cat(s):
        n = s.add()
        while s.peek() == ('op', '.'): s.eat(); n = ('cat', n, s.add())
        return n
    def add(s):
        n = s.mul()
        while s.peek()[1] in ('+', '-'): op = s.eat()[1]; n = ('arith', op, n, s.mul())
        return n
    def mul(s):
        n = s.atom()
        while s.peek()[1] in ('*', '/'): op = s.eat()[1]; n = ('arith', op, n, s.atom())
        return n
    def atom(s):
        k, v = s.eat()
        if k == 'num': return ('lit', float(v) if '.' in v else int(v))
        if k == 'str': return ('lit', v)
        if k == 'fld': return ('field', v)
        if k == 'op' and v == '-':
            n = s.atom(); return ('arith', '-', ('lit', 0), n)
        if k == 'op' and v == '(':
            n = s.expr(); s.eat(')'); return n
        if k == 'id':
            if s.peek() == ('op', '('):
                s.eat(); args = []
                if s.peek() != ('op', ')'):
                    args.append(s.expr())
                    while s.peek() == ('op', ','): s.eat(); args.append(s.expr())
                s.eat(')'); return ('call', v, args)
            return ('field', v)
        raise SyntaxError(f'unexpected {v}')

def parse(src):
    p = P(tokenize(src)); n = p.expr()
    if p.i != len(p.t): raise SyntaxError(f'trailing tokens {p.t[p.i:]}')
    return n

def num(v):
    if isinstance(v, (int, float)) and not isinstance(v, bool): return v
    if isinstance(v, str) and re.fullmatch(r'-?\d+(\.\d+)?', v): return float(v) if '.' in v else int(v)
    return None
def scalar(v): return v[0] if isinstance(v, list) else v
FUNCS = set('coalesce case if in match replace urldecode mvindex mvcount mvjoin split tonumber round substr lower isnull isnotnull null true'.split())
def ev(n, f):
    t = n[0]
    if t == 'lit': return n[1]
    if t == 'field':
        v = f.get(n[1]); return None if v is None else (v[0] if len(v) == 1 else list(v))
    if t == 'or':
        a, b = ev(n[1], f), ev(n[2], f); return True if a is True or b is True else (False if a is False and b is False else None)
    if t == 'and':
        a, b = ev(n[1], f), ev(n[2], f); return False if a is False or b is False else (True if a is True and b is True else None)
    if t == 'not':
        a = ev(n[1], f); return None if a is None else not a
    if t == 'cmp':
        a, b = scalar(ev(n[2], f)), scalar(ev(n[3], f))
        if a is None or b is None: return None
        na, nb = num(a), num(b)
        if isinstance(a, (int, float)) or isinstance(b, (int, float)):
            if na is None or nb is None: return False
            a, b = na, nb
        elif isinstance(a, str) and isinstance(b, str):
            pass
        op = n[1]
        return {'==': a == b, '=': a == b, '!=': a != b, '<': a < b, '>': a > b, '<=': a <= b, '>=': a >= b}[op]
    if t == 'cat':
        a, b = scalar(ev(n[1], f)), scalar(ev(n[2], f))
        if a is None or b is None: return None
        return str(a) + str(b)
    if t == 'arith':
        a, b = num(scalar(ev(n[2], f))), num(scalar(ev(n[3], f)))
        if a is None or b is None: return None
        return a + b if n[1] == '+' else a - b if n[1] == '-' else a * b if n[1] == '*' else a / b if b else None  # x / 0 is null
    if t == 'call':
        name, args = n[1], n[2]
        if name not in FUNCS: raise SyntaxError(f'function {name} not simulated')
        if name == 'case':
            if len(args) % 2: raise SyntaxError('case() needs pairs')
            for i in range(0, len(args), 2):
                c = ev(args[i], f)
                if c is not None and not isinstance(c, bool): raise TypeError(f'case condition not boolean: {c!r}')
                if c is True: return ev(args[i + 1], f)
            return None
        if name == 'if':
            c = ev(args[0], f)
            if c is None: raise TypeError('if() with a null predicate (undocumented)')
            return ev(args[1] if c else args[2], f)
        if name == 'coalesce':
            for a in args:
                v = ev(a, f)
                if v is not None: return v
            return None
        if name == 'null': return None
        if name == 'true': return True
        a = [ev(x, f) for x in args]
        if name == 'isnull': return a[0] is None
        if name == 'isnotnull': return a[0] is not None
        if name == 'in':
            if a[0] is None: return None
            for x in a[1:]:
                if not isinstance(x, str): raise TypeError('in(): list values must be quoted strings')
            return str(scalar(a[0])) in a[1:]
        if name == 'match':
            if a[0] is None: return None
            return re.search(a[1], str(scalar(a[0]))) is not None
        if name == 'replace':
            if a[0] is None: return None
            rep = lambda s: re.sub(a[1], a[2], str(s))
            return [rep(x) for x in a[0]] if isinstance(a[0], list) else rep(a[0])
        if name == 'urldecode': return None if a[0] is None else urllib.parse.unquote(str(scalar(a[0])))
        if name == 'lower': return None if a[0] is None else (str(a[0]).lower() if not isinstance(a[0], list) else [x.lower() for x in a[0]])
        if name == 'mvcount':
            if a[0] is None: return None
            return len(a[0]) if isinstance(a[0], list) else 1
        if name == 'mvindex':
            if a[0] is None: return None
            L = a[0] if isinstance(a[0], list) else [a[0]]
            i = a[1]
            return L[i] if -len(L) <= i < len(L) else None
        if name == 'mvjoin':
            if a[0] is None: return None
            return a[1].join(a[0]) if isinstance(a[0], list) else str(a[0])
        if name == 'split':
            if a[0] is None: return None
            parts = str(a[0]).split(a[1]); return parts if len(parts) > 1 else parts[0]
        if name == 'tonumber': return None if a[0] is None else num(str(scalar(a[0])))
        if name == 'round': return None if a[0] is None else round(a[0], a[1] if len(a) > 1 else 0)
        if name == 'substr':
            if a[0] is None: return None
            s = str(a[0]); st = a[1]
            st = st - 1 if st > 0 else len(s) + st
            return s[st:] if len(a) < 3 else s[st:st + a[2]]
    raise SyntaxError(f'node {t}')

def as_field(v):
    if v is None: return None
    if isinstance(v, bool): raise TypeError('an EVAL returned a boolean')
    if isinstance(v, float) and v.is_integer() and False: v = int(v)
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]

# ---------------------------------------------------------------- the app
class App:
    def __init__(s, d):
        props = conf(d + '/default/props.conf')['auditd_modular:json']
        tr = conf(d + '/default/transforms.conf')
        s.idx = [(re.compile(tr[v.strip()]['REGEX']), tr[v.strip()]['FORMAT']) for k, v in props.items() if k.startswith('TRANSFORMS-')]
        s.extracts = []
        for k, v in props.items():
            if k.startswith('EXTRACT-'):
                s.extracts.append((k, re.compile(v.replace('(?<', '(?P<'))))
        s.evals = [(k[5:], parse(v), v) for k, v in props.items() if k.startswith('EVAL-')]
        s.et = conf(d + '/default/eventtypes.conf')
        s.tags = conf(d + '/default/tags.conf')
    def index(s, raw):
        out = {}
        for rx, fmt in s.idx:
            m = rx.search(raw[:4096])
            if m:
                k, _, v = fmt.partition('::'); out[k] = [m.expand(v.replace('$', '\\'))]
        return out
    def fields(s, raw, st='auditd_modular:json', host='lab-host'):
        f = {'_raw': [raw], 'host': [host], 'sourcetype': [st]}
        f.update(s.index(raw))
        for k, rx in s.extracts:               # EXTRACT on _raw
            m = rx.search(raw)
            if m:
                for g, v in m.groupdict().items():
                    if v: f[g] = [v]
        try:
            d = json.loads(raw, object_pairs_hook=pairs)
            acc = {}; flatten(d, '', acc)
            for k, v in acc.items(): f.setdefault(k, v)
        except ValueError: pass
        base = dict(f); out = {}
        for name, tree, src in s.evals:        # in parallel: each sees only the fields before EVAL
            v = as_field(ev(tree, base))
            out[name] = v
        for k, v in out.items():
            if v is None: f.pop(k, None)
            else: f[k] = v
        f['eventtype'] = [n for n, st_ in s.et.items() if s.match_et(st_['search'], f)]
        f['tag'] = sorted({t for e in f['eventtype'] for t, on in s.tags.get('eventtype=' + e, {}).items() if on == 'enabled'})
        return f
    def match_et(s, q, f):
        q = q.replace('sourcetype="auditd_modular:json"', '').strip()
        def has(k, val):
            vs = f.get(k)
            if vs is None: return False
            if val == '*': return True
            return any(x == val for x in vs)
        conds = re.findall(r'(\S+) IN \(([^)]*)\)|\(([^()]*)\)|(\S+?)=(\S+)', q)
        for in_f, in_v, grp, k, v in conds:
            if in_f:
                vals = [x.strip().strip('"') for x in in_v.split(',')]
                if not any(has(in_f, x) for x in vals): return False
            elif grp and '=' in grp:
                if not any(has(*w.split('=', 1)) for w in grp.split(' OR ')): return False
            elif grp:
                words = [w for w in grp.split(' OR ')]
                low = f['_raw'][0]
                if not any(re.search(r'(?<![A-Za-z0-9])' + re.escape(w) + r'(?![A-Za-z0-9])', low, re.I) for w in words): return False
            else:
                if not has(k, v): return False
        return True


REQ = {
    'auditd_modular_process': 'action dest parent_process_id parent_process_name parent_process process process_exec process_id process_name process_path process_guid user',
    'auditd_modular_filesystem': 'action dest file_name file_path user process_id process_guid',
    'auditd_modular_listening_port': 'dest dest_port state user process_id',
    'auditd_modular_service': 'dest service service_name status',
    'auditd_modular_network_traffic': 'action dest dest_ip dest_port src direction user process_id',
    'auditd_modular_network_flow': 'action dest dest_port src direction transport bytes_out bytes_in bytes user process_id process',
    'auditd_modular_dns': 'message_type query query_type record_type dest src src_port transport answer_count',
    'auditd_modular_change_audit': 'action status change_type object_category object dest',
    'auditd_modular_change_account': 'action status change_type object_category object user src_user dest command',
    'auditd_modular_change_network': 'action status change_type object_category object user dest command',
    'auditd_modular_change_endpoint': 'action status change_type object_category user dest command',
    'auditd_modular_authentication': 'action app dest src user',
    'auditd_modular_host_alert': 'severity type app dest id signature signature_id description',
    'auditd_modular_alert': 'severity type app dest id signature signature_id description',
}
CHANGE_ACTIONS = {'acl_modified', 'cleared', 'created', 'deleted', 'modified', 'stopped', 'lockout', 'read', 'logoff',
                  'updated', 'started', 'restarted', 'unlocked'}
ALLOWED = {  # CIM 6.4 prescribed values
    'auditd_modular_filesystem': {'action': {'acl_modified', 'created', 'deleted', 'modified', 'read'}},
    'auditd_modular_network_traffic': {'action': {'allowed', 'blocked', 'teardown'}, 'direction': {'inbound', 'outbound'},
                                       'transport': {'icmp', 'tcp', 'udp'}},
    'auditd_modular_network_flow': {'action': {'allowed'}, 'direction': {'inbound', 'outbound'}},
    'auditd_modular_dns': {'message_type': {'Query', 'Response'}},
    'auditd_modular_service': {'status': {'critical', 'started', 'stopped', 'warning'}},
    'auditd_modular_alert': {'severity': {'critical', 'high', 'medium', 'low', 'informational', 'unknown'},
                             'type': {'alarm', 'alert', 'event', 'task', 'warning', 'unknown'}},
    'auditd_modular_host_alert': {'severity': {'high', 'medium', 'low'}, 'type': {'alert'}},
    'auditd_modular_authentication': {'action': {'success', 'failure', 'pending', 'error'}},
    'auditd_modular_change_audit': {'action': CHANGE_ACTIONS, 'status': {'success', 'failure'}},
    'auditd_modular_change_account': {'action': CHANGE_ACTIONS, 'status': {'success', 'failure'}},
    'auditd_modular_change_network': {'action': CHANGE_ACTIONS, 'status': {'success', 'failure'}},
    'auditd_modular_change_endpoint': {'action': CHANGE_ACTIONS, 'status': {'success', 'failure'}},
}
WATCHERS = (('auditd-modular-dnswatch QUERY', 'amod_dns_type'), ('auditd-modular-connwatch ACCEPT', 'amod_conn_raddr'),
            ('auditd-modular-procwatch KILLED', 'amod_signal'), ('auditd-modular-hostwatch ', 'amod_host_finding'),
            ('auditd-modular-hostwatch SOCKET_SHELL', 'amod_pid'), ('auditd-modular-hostwatch HIDDEN_PROCESS', 'amod_pid'),
            ('auditd-modular-hostwatch MEMORY_OPEN', 'amod_target_pid'), ('auditd-modular-enumwatch PROCESS_LIST', 'amod_list_how'),
            ('auditd-modular-enumwatch HOST_', 'amod_enum_what'), ('auditd-modular-hostwatch CPU_NETWORK', 'amod_pid'),
            ('auditd-modular-enumwatch NAMESPACE_CLONE', 'amod_namespaces'), ('auditd-modular-enumwatch MEMORY_ACCESS', 'amod_target_pid'),
            ('auditd-modular-enumwatch AGENT_CONNECT', 'amod_agent'), ('auditd-modular-enumwatch LISTEN_UNBOUND', 'amod_listen_port'),
            ('auditd-modular-flowwatch FLOW', 'amod_flow_sent'), ('auditd-modular-flowwatch LARGE_UPLOAD', 'amod_flow_sent'),
            ('auditd-modular-flowwatch NEW_SENDER', 'amod_flow_program'),
            *(('auditd-modular-collectwatch ' + r, 'amod_collect_program') for r in ('DEVICE_OPEN', 'SERVER_CONNECT', 'PASSWORD_PROMPT', 'LIBRARY_HOOK', 'BULK_READ',
                                                                                  'MOUNT_READ', 'ARCHIVE_WRITTEN', 'FILES_COPIED', 'ARP_CLAIM', 'DHCP_SERVER', 'DATABASE_CONNECT')),
            *(('auditd-modular-stealthwatch ' + r, 'amod_stealth_program') for r in ('PROGRAM', 'PROCESS signs', 'VIRTUAL_MACHINE', 'DISK_WRITE', 'FIRMWARE_OPEN', 'PACKET_LISTENER')),
            *(('auditd-modular-stealthwatch ' + r, 'amod_stealth_record') for r in ('HIDDEN_MODULE', 'KERNEL_HOOK', 'PROCESS_COVERED', 'FILE_DISK', 'ACCOUNT', 'SERVICE', 'KNOCK')),
            *(('auditd-modular-contwatch ' + r, 'amod_pid') for r in ('START', 'JOIN', 'PROGRAM', 'ESCAPE', 'MOUNT', 'NAMESPACE', 'FILE_', 'FORGED')),
            *(('auditd-modular-contwatch ' + r, 'amod_cont_record') for r in ('STOP', 'ENGINE', 'KUBE')))

def eventid_coverage(repo, app):
    """Every EventID of the project (rust/tables.json) is either selected by an event type or listed in the add-on's
    README as not in any data model: a new or renumbered EventID fails here until the add-on is updated."""
    import json
    ids = {k for k in json.load(open(repo + '/rust/tables.json'))['event_names'] if k.isdigit()}
    mapped = set()
    for st in app.et.values():
        q = st.get('search', '')
        mapped |= set(re.findall(r'auditd_event_id=(\d+)', q))
        for grp in re.findall(r'auditd_event_id IN \(([^)]*)\)', q):
            mapped |= set(re.findall(r'\d+', grp))
    readme = open(repo + '/splunk/TA-auditd-modular/README.md').read()
    part = readme.split('Not in any data model', 1)[1].split('Why:', 1)[0]
    unmapped = set(re.findall(r'(\d+)\s+[A-Z][A-Za-z]+', part))
    fails = []
    for i in sorted(ids - mapped - unmapped, key=int):
        fails.append(f'EventID {i} is neither in an event type nor listed as unmapped in the add-on README')
    for i in sorted(mapped - ids, key=int):
        fails.append(f'event type selects EventID {i}, which rust/tables.json does not have')
    for i in sorted(unmapped - ids, key=int):
        fails.append(f'README lists EventID {i} as unmapped, which rust/tables.json does not have')
    for i in sorted(mapped & unmapped, key=int):
        fails.append(f'EventID {i} is both in an event type and listed as unmapped')
    return len(ids), fails

def container_records(repo, app, binary, given):
    """The records of container-records.txt, as the enricher writes them: few hosts have them in their log. The sender is the
    watcher's service, by a process that has ended (the kernel gives no number as high as this one)."""
    import json, os, subprocess, tempfile
    text = [l.rstrip('\n') for l in open(repo + '/tests/splunk/container-records.txt') if not l.startswith('#')]
    records = list(zip(text[::2], text[1::2]))
    with tempfile.TemporaryDirectory(prefix='amod-splunk.') as d:
        with open(d + '/in', 'w') as f:
            for i, (r, _) in enumerate(records):
                user = {'pid': 4999999, 'uid': 0, 'auid': 4294967295, 'ses': 4294967295, 'subj': 'unconfined', 'msg': 'auditd-modular-contwatch ' + r, 'UID': 'root', 'AUID': 'unset',
                        'PID': {'EVENT_ID': '1798136399.000:3999', 'systemd_service': ['auditd-modular-contwatch']}}
                if r.startswith('! '):  # sent from a container, by a user that has no name on the host
                    user.update(msg=r[2:], uid=33, PID={'EVENT_ID': '1798136399.000:4000', 'container': {'id': '4f0c1d2e3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5'}})
                    del user['UID']
                line = json.dumps({'ID': f'1798136400.{i:03}:{5000 + i}', 'USER': user}, separators=(',', ':'))
                if "' pid=1 msg='" in r:  # the text ends its own quotes: what follows is read as more fields
                    line = line.replace("' pid=1 msg='", '","pid":1,"msg":"')
                f.write(line + '\n')
        subprocess.run([binary, '--input', d + '/in', '--output', d + '/out', '--state', d + '/state', '--once', '--proc-max-age', '0', '--config', 'none'],
                       check=True, stderr=subprocess.DEVNULL)
        lines = open(d + '/out').read().splitlines()
    if not lines or '"EventID":171' not in lines[0]:
        # the installed one can be older, and so can a build that is not repeated yet
        old = binary.startswith('/usr/local/') or not given and os.path.getmtime(binary) < os.path.getmtime(repo + '/rust/tables.json')
        text = f'{binary} does not know the container watcher'
        return ('not checked: ' + text, []) if old else (text, [text + ': build it anew'])
    fails = []
    for (r, want), raw in zip(records, lines):
        f = app.fields(raw)
        for w in want[2:].split(' | '):
            k, _, v = w.partition('=')
            is_ = ','.join(f.get(k) or [])
            if is_ != v: fails.append(f'{r[:60]}: {k} is {is_!r}, not {v!r}')
        for et in f['eventtype']:
            for k, ok in ALLOWED.get(et, {}).items():
                fails += [f'{r[:60]}: {k}={v} is not a CIM value' for v in f.get(k, []) if v not in ok]
    if len(lines) != len(records): fails.append(f'{len(records)} container records, {len(lines)} events')
    return f'{len(records)} records of the container watcher', fails

def main():
    repo = __import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.dirname(__import__('os').path.abspath(__file__))))
    app = App(repo + '/splunk/TA-auditd-modular')
    args = sys.argv[1:]
    binary = next((b for b in (repo + '/rust/target/release/auditd-modular-enrich', '/usr/local/sbin/auditd-modular-enrich') if __import__('os').path.exists(b)), '')
    if args[:1] == ['--bin']: binary, args = args[1], args[2:]
    logs = args or sorted(glob.glob('/var/log/auditd-modular/audit.log*'))
    n = 0; fails = collections.Counter(); cnt = collections.Counter(); cover = collections.defaultdict(collections.Counter)
    for p in logs:
        for raw in open(p, errors='replace'):
            raw = raw.rstrip('\n')
            if not raw: continue
            n += 1
            try: f = app.fields(raw)
            except Exception as e:
                fails['error: ' + repr(e)[:120]] += 1; continue
            eid = (f.get('EVENT.EventID') or [None])[0]
            if raw.startswith('{"ID":"') and (f.get('auditd_event_id') or [None])[0] != eid:
                fails['auditd_event_id differs from EVENT.EventID'] += 1
            msg = (f.get('USER.msg.text') or f.get('USER.msg') or [''])[0]
            for prefix, field in WATCHERS:
                if msg.startswith(prefix) and field not in f: fails['watcher record not parsed: ' + prefix] += 1
            for et in f['eventtype']:
                cnt[et] += 1
                for r in REQ[et].split():
                    if r in f: cover[et][r] += 1
                for k, ok in ALLOWED.get(et, {}).items():
                    for v in f.get(k, []):
                        if v not in ok: fails[f'{et}: {k}={v} is not a CIM value'] += 1
    print(f'{n} lines, {len(app.evals)} calculated fields, {len(app.extracts)} extractions, {len(app.et)} event types')
    if binary:
        said, bad = container_records(repo, app, binary, sys.argv[1:2] == ['--bin'])
        print(said)
        for b in bad: fails[b] += 1
    nids, cov = eventid_coverage(repo, app)
    if not cov: print(f'{nids} EventIDs in rust/tables.json: each in an event type or listed as unmapped')
    for c in cov: fails[c] += 1
    for et in REQ:
        c = cnt[et]
        line = ', '.join(f'{r} {100 * cover[et][r] // c}%' for r in REQ[et].split()) if c else ''
        print(f'{et}: {c} events  {line}')
    for k, v in fails.items(): print(f'FAIL {k}: {v}')
    print('FAIL' if fails else 'OK')
    return 1 if fails else 0

if __name__ == '__main__':
    sys.exit(main())
