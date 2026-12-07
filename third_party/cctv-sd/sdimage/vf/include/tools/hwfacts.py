#!/usr/bin/env python3
"""hwfacts.py - list, lint and check the hardware facts of the vendor-free media stack.

Every hardware-specific constant, struct layout and register offset of a vf component lives in
ONE place, its hw/ header (or a data file), and carries a one-line tag (grammar: hw/README.md):

    #define XM_VENC_GET_STREAM 0xc1884506u /*@hw VERIFIED ioctl dev=/dev/venc ev="swann_2505ac 0x48b2a0" */
    #define XM_VI_CREATE_PIPE  0x4030490du /*@hw UNVERIFIED ioctl dev=/dev/vi src="third-party" expect="+20:u32=2304,+24:u32=1728" */
    /*@hw-struct xm_vi_pipe_cfg UNVERIFIED size=48 check="..." */
    uint32_t in_width; /*@hw UNVERIFIED */            (a field inside a struct)

Commands (Python 3 standard library only; run with python3 -I):
    hwfacts.py list    DIR|FILE...                 every fact: file:line status name value
    hwfacts.py summary DIR|FILE...                 counts per file and status
    hwfacts.py lint    DIR|FILE...                 rules below; exit 1 on a violation
    hwfacts.py check   --trace T.json DIR|FILE...  compare with an xmtrace recording
                                                   (xmtrace_decode.py LOG --json T.json)

lint rules: in */hw/*.h every object-like #define with a numeric or string value has a tag;
a VERIFIED tag has ev=; an UNVERIFIED tag has check= or src=; ioctl tags have dev=; the status
is VERIFIED, UNVERIFIED or CONTRADICTED; a tag has a subject (#define, @hw-struct, struct field).

check: for every ioctl fact, the recording's IOCTL records with the same request number (on dev=,
if given) are counted; expect="+OFF:TYPE=VALUE,..." (TYPE u8/u16/u32/u64/s32, little-endian)
is tested on the bytes the app passed IN, out="+OFF:TYPE=VALUE" on the bytes the kernel gave
back. Result per fact: CONFIRMED (seen, every expectation held in at least one call), SEEN (seen,
nothing to compare), CONTRADICTED (seen, an expectation never held), NOT-SEEN. Requests the app
made on tracked devices that no fact names are listed as UNKNOWN: candidates for new facts.
Exit 1 if anything is CONTRADICTED.
"""
import ast
import json
import os
import re
import struct
import sys

STATUSES = ('VERIFIED', 'UNVERIFIED', 'CONTRADICTED')
TAG = re.compile(r'/\*@hw(-struct)?\s+(.*?)\*/')
DEFINE = re.compile(r'^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(\s+|\()(.*)$')
STRUCT_OPEN = re.compile(r'^\s*(?:typedef\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{')
FIELD = re.compile(r'^\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?[A-Za-z_][A-Za-z0-9_]*\s*\**\s*'
                   r'([A-Za-z_][A-Za-z0-9_]*)\s*(\[[^\]]*\])?\s*;')
TOKEN = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=("([^"]*)"|\S+)|(\S+)')
EXPECT = re.compile(r'^\+(0x[0-9a-fA-F]+|\d+):(u8|u16|u32|u64|s32)=(-?0x[0-9a-fA-F]+|-?\d+)$')
FMT = {'u8': '<B', 'u16': '<H', 'u32': '<I', 'u64': '<Q', 's32': '<i'}


class Fact:
    def __init__(self, file, line, kind, name, status, attrs, flags, value):
        self.file, self.line, self.kind, self.name = file, line, kind, name
        self.status, self.attrs, self.flags, self.value = status, attrs, flags, value

    def where(self):
        return '%s:%d' % (self.file, self.line)


def parse_attrs(text):
    """'VERIFIED ioctl dev=/dev/x ev="a b"' -> (status, {k: v}, {flags}, [problems])"""
    attrs, flags, problems, status = {}, set(), [], None
    for m in TOKEN.finditer(text):
        if m.group(1):
            attrs[m.group(1)] = m.group(3) if m.group(3) is not None else m.group(2)
        else:
            w = m.group(4)
            if status is None and w in STATUSES:
                status = w
            elif w.isidentifier():
                flags.add(w)
            else:
                problems.append('bad token %r' % w)
    return status, attrs, flags, problems


_BINOPS = {ast.LShift: lambda a, b: a << b, ast.RShift: lambda a, b: a >> b,
           ast.BitOr: lambda a, b: a | b, ast.BitAnd: lambda a, b: a & b,
           ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b}


def _ev(node):
    """evaluate an ast of integer literals and the operators above only (no names, no calls)"""
    if isinstance(node, ast.Expression):
        return _ev(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
        a, b = _ev(node.left), _ev(node.right)
        if isinstance(node.op, (ast.LShift, ast.RShift)) and not 0 <= b < 64:
            raise ValueError('shift')
        return _BINOPS[type(node.op)](a, b)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.Invert, ast.USub)):
        v = _ev(node.operand)
        return ~v if isinstance(node.op, ast.Invert) else -v
    raise ValueError('not a constant expression')


def c_int(expr):
    """value of a simple C integer expression (literals with u/l suffixes, << >> | & + - * ~ ())"""
    e = re.sub(r'/\*.*?\*/', '', expr).strip()
    e = re.sub(r'\b(0x[0-9a-fA-F]+|\d+)[uUlL]+\b', r'\1', e)
    if not e or not re.fullmatch(r'[0-9a-fA-FxX\s()<>|&+\-*~]+', e):
        return None
    try:
        v = _ev(ast.parse(e, mode='eval'))
    except (SyntaxError, ValueError, RecursionError):
        return None
    return v & 0xffffffffffffffff


def scan_file(path, facts, problems):
    struct_name = None
    pending_struct = None
    with open(path, encoding='utf-8', errors='replace') as f:
        lines = f.read().split('\n')
    in_hw = '/hw/' in path.replace('\\', '/') and path.endswith('.h')
    for no, line in enumerate(lines, 1):
        m_open = STRUCT_OPEN.match(line)
        if m_open:
            struct_name = m_open.group(1)
        tags = list(TAG.finditer(line))
        d = DEFINE.match(line)
        if in_hw and d and d.group(2) != '(' and not tags:
            val = d.group(3).split('/*')[0].strip()
            if val and (re.search(r'\d', val) or val.startswith('"')):
                problems.append('%s:%d: #define %s has no @hw tag' % (path, no, d.group(1)))
        for t in tags:
            is_struct = bool(t.group(1))
            text = t.group(2).strip()
            if is_struct:
                parts = text.split(None, 1)
                if not parts:
                    problems.append('%s:%d: empty @hw-struct' % (path, no))
                    continue
                name, text = parts[0], (parts[1] if len(parts) > 1 else '')
                status, attrs, flags, probs = parse_attrs(text)
                fact = Fact(path, no, 'struct', name, status, attrs, flags, None)
                pending_struct = name
            else:
                status, attrs, flags, probs = parse_attrs(text)
                if d and line.index(t.group(0)) > line.index('define'):
                    val = d.group(3).split('/*')[0].strip()
                    fact = Fact(path, no, 'const', d.group(1), status, attrs, flags, c_int(val))
                    if fact.value is None and val.startswith('"'):
                        fact.value = val.strip('"')
                else:
                    fm = FIELD.match(line)
                    owner = struct_name or pending_struct
                    if fm and owner:
                        fact = Fact(path, no, 'field', owner + '.' + fm.group(1), status, attrs, flags, None)
                    else:
                        problems.append('%s:%d: @hw tag without a subject' % (path, no))
                        continue
            for p in probs:
                problems.append('%s:%d: %s' % (path, no, p))
            facts.append(fact)
        if struct_name and re.match(r'^\s*\}', line):
            struct_name = None
            pending_struct = None


def collect(paths):
    facts, problems = [], []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(x for x in dirs if not x.startswith('.') and x != 'tests')
                for fn in sorted(files):
                    if fn.endswith(('.h', '.c', '.inc')):
                        scan_file(os.path.join(root, fn), facts, problems)
        elif os.path.isfile(p):
            scan_file(p, facts, problems)
        else:
            problems.append('%s: no such file or directory' % p)
    return facts, problems


def lint(facts, problems):
    out = list(problems)
    for f in facts:
        if f.status not in STATUSES:
            out.append('%s: %s: status missing (VERIFIED / UNVERIFIED / CONTRADICTED)' % (f.where(), f.name))
        if f.status == 'VERIFIED' and not f.attrs.get('ev'):
            out.append('%s: %s: VERIFIED without ev="evidence"' % (f.where(), f.name))
        if f.status == 'UNVERIFIED' and f.kind != 'field' and not (f.attrs.get('check') or f.attrs.get('src')):
            out.append('%s: %s: UNVERIFIED without check= or src=' % (f.where(), f.name))
        if 'ioctl' in f.flags:
            if not f.attrs.get('dev'):
                out.append('%s: %s: ioctl without dev=' % (f.where(), f.name))
            if not isinstance(f.value, int):
                out.append('%s: %s: ioctl value is not a number' % (f.where(), f.name))
        for key in ('expect', 'out'):
            for e in filter(None, (f.attrs.get(key) or '').split(',')):
                if not EXPECT.match(e.strip()):
                    out.append('%s: %s: bad %s item %r' % (f.where(), f.name, key, e))
    return out


def check_bytes(hexstr, spec):
    """all items of spec ('+20:u32=2304,...') hold in the bytes -> True/False; None = too short"""
    data = bytes.fromhex(hexstr or '')
    for e in filter(None, spec.split(',')):
        m = EXPECT.match(e.strip())
        off, typ, want = int(m.group(1), 0), m.group(2), int(m.group(3), 0)
        size = struct.calcsize(FMT[typ])
        if off + size > len(data):
            return None
        got = struct.unpack_from(FMT[typ], data, off)[0]
        if typ != 's32':
            want &= (1 << (8 * size)) - 1
        if got != want:
            return False
    return True


def check(facts, trace):
    recs = [r for r in trace.get('records', []) if r.get('type') == 'IOCTL']
    by_req = {}
    for r in recs:
        by_req.setdefault(r.get('req'), []).append(r)
    results, named = [], set()
    tracked_paths = set()
    for f in facts:
        if 'ioctl' not in f.flags or not isinstance(f.value, int):
            continue
        named.add(f.value)
        dev = f.attrs.get('dev')
        if dev:
            tracked_paths.add(dev)
        calls = [r for r in by_req.get(f.value, []) if not dev or r.get('path') == dev]
        if not calls:
            results.append((f, 'NOT-SEEN', ''))
            continue
        exp_in, exp_out = f.attrs.get('expect'), f.attrs.get('out')
        if not exp_in and not exp_out:
            results.append((f, 'SEEN', '%d calls' % len(calls)))
            continue
        good = 0
        short = 0
        for r in calls:
            ok_in = check_bytes(r.get('before'), exp_in) if exp_in else True
            ok_out = check_bytes(r.get('after'), exp_out) if exp_out else True
            if ok_in is None or ok_out is None:
                short += 1
            elif ok_in and ok_out:
                good += 1
        if good:
            results.append((f, 'CONFIRMED', '%d of %d calls match' % (good, len(calls))))
        elif short == len(calls):
            results.append((f, 'SEEN', '%d calls, argument bytes not recorded' % len(calls)))
        else:
            sample = calls[0].get('before', '')[:96]
            results.append((f, 'CONTRADICTED', '%d calls, none match; first in=%s' % (len(calls), sample)))
    unknown = {}
    for r in recs:
        p = r.get('path') or ''
        if r.get('req') in named:
            continue
        if tracked_paths and p not in tracked_paths:
            continue
        unknown.setdefault((p, r.get('req')), 0)
        unknown[(p, r.get('req'))] += 1
    return results, unknown


def main(argv):
    if len(argv) < 2 or argv[1] not in ('list', 'summary', 'lint', 'check'):
        print(__doc__)
        return 64
    cmd, args = argv[1], argv[2:]
    trace = None
    if cmd == 'check':
        if len(args) < 2 or args[0] != '--trace':
            print('usage: hwfacts.py check --trace T.json DIR...')
            return 64
        with open(args[1], encoding='utf-8') as f:
            trace = json.load(f)
        args = args[2:]
    facts, problems = collect(args or ['.'])
    if cmd == 'list':
        for f in facts:
            v = ('0x%x' % f.value) if isinstance(f.value, int) else (f.value or '')
            print('%s  %-12s %-7s %-40s %s' % (f.where(), f.status or '?', f.kind, f.name, v))
        return 0
    if cmd == 'summary':
        per = {}
        for f in facts:
            per.setdefault(f.file, {}).setdefault(f.status or '?', 0)
            per[f.file][f.status or '?'] += 1
        for fn, c in sorted(per.items()):
            print('%-60s %s' % (fn, '  '.join('%s %d' % kv for kv in sorted(c.items()))))
        return 0
    if cmd == 'lint':
        out = lint(facts, problems)
        for o in out:
            print(o)
        print('hwfacts lint: %d facts, %d problems' % (len(facts), len(out)))
        return 1 if out else 0
    results, unknown = check(facts, trace)
    bad = 0
    for f, state, note in results:
        print('%-12s %-12s %-40s 0x%08x %s  (%s)' % (state, f.status, f.name, f.value, note, f.where()))
        bad += state == 'CONTRADICTED'
    for (p, req), n in sorted(unknown.items(), key=lambda kv: (kv[0][0], kv[0][1] or 0)):
        print('UNKNOWN      %-12s %-40s 0x%08x %d calls' % ('-', p, req or 0, n))
    print('hwfacts check: %d ioctl facts, %d contradicted, %d unknown requests' % (len(results), bad, len(unknown)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
