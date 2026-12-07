#!/usr/bin/env python3
"""test_hwfacts.py - tests of hwfacts.py with a synthetic hw header and a synthetic recording."""
import importlib.util
import io
import json
import os
import contextlib
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location('hwfacts', os.path.join(HERE, 'hwfacts.py'))
hf = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hf)

HDR = r'''
#ifndef X_HW_H
#define X_HW_H
#define XM_GOOD    0xc0506d14u /*@hw VERIFIED ioctl dev=/dev/mmz_userdev ev="app 0x49e4ac" */
#define XM_PIPE    0x4030490du /*@hw UNVERIFIED ioctl dev=/dev/vi src="third-party" expect="+20:u32=2304,+24:u32=1728" */
#define XM_WRONG   0x40044900u /*@hw UNVERIFIED ioctl dev=/dev/vi src="third-party" expect="+0:u32=7" */
#define XM_ABSENT  0x00004901u /*@hw UNVERIFIED ioctl dev=/dev/vi src="third-party" */
#define XM_OUTV    0x80204509u /*@hw UNVERIFIED ioctl dev=/dev/venc src="x" out="+16:u32=458752" */
#define XM_SIZE    (61u << 20) /*@hw VERIFIED ev="S97media" */
#define XM_NAME    "/dev/vi"   /*@hw VERIFIED ev="xm_vi.ko" */
#define XM_NOTAG   0x1234
#define XM_NOEV    5           /*@hw VERIFIED */
#define XM_NOCHECK 6           /*@hw UNVERIFIED */
#define XM_BADEXP  7           /*@hw UNVERIFIED src="x" expect="20=u32" */
#define XM_FN(x)   ((x) + 1)
/*@hw-struct xm_pipe_cfg UNVERIFIED size=48 src="third-party" */
struct xm_pipe_cfg {
    uint32_t bypass;          /*@hw UNVERIFIED */
    uint32_t in_width[2];     /*@hw VERIFIED ev="xm_vi.ko 0x4d9c" */
};
/*@hw VERIFIED ev="orphan" */
#endif
'''

TRACE = {'records': [
    {'type': 'IOCTL', 'path': '/dev/mmz_userdev', 'req': 0xc0506d14, 'before': '00' * 80, 'after': '00' * 80},
    {'type': 'IOCTL', 'path': '/dev/vi', 'req': 0x4030490d,
     'before': ('00' * 20) + (2304).to_bytes(4, 'little').hex() + (1728).to_bytes(4, 'little').hex() + '00' * 20,
     'after': ''},
    {'type': 'IOCTL', 'path': '/dev/vi', 'req': 0x40044900, 'before': '01000000', 'after': ''},
    {'type': 'IOCTL', 'path': '/dev/venc', 'req': 0x80204509, 'before': '',
     'after': '00' * 16 + (458752).to_bytes(4, 'little').hex() + '00' * 12},
    {'type': 'IOCTL', 'path': '/dev/vi', 'req': 0x40044907, 'before': '52020000', 'after': ''},
    {'type': 'OPEN', 'path': '/dev/vi'},
]}

fails = 0


def expect(cond, what):
    global fails
    if not cond:
        fails += 1
        print('FAIL:', what)


with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, 'hw'))
    p = os.path.join(d, 'hw', 'x_hw.h')
    with open(p, 'w') as f:
        f.write(HDR)
    facts, problems = hf.collect([d])
    names = {x.name: x for x in facts}
    expect(names['XM_GOOD'].value == 0xc0506d14 and 'ioctl' in names['XM_GOOD'].flags, 'ioctl value')
    expect(names['XM_SIZE'].value == 61 << 20, 'expression value')
    expect(names['XM_NAME'].value == '/dev/vi', 'string value')
    expect(names['xm_pipe_cfg'].kind == 'struct' and names['xm_pipe_cfg'].attrs['size'] == '48', 'struct')
    expect('xm_pipe_cfg.in_width' in names and names['xm_pipe_cfg.in_width'].status == 'VERIFIED', 'array field')
    expect('xm_pipe_cfg.bypass' in names, 'field')
    lint = hf.lint(facts, problems)
    text = '\n'.join(lint)
    expect('XM_NOTAG has no @hw tag' in text, 'untagged define found')
    expect('XM_NOEV: VERIFIED without ev' in text, 'missing evidence found')
    expect('XM_NOCHECK: UNVERIFIED without check= or src=' in text, 'missing check found')
    expect('XM_BADEXP: bad expect item' in text, 'bad expect found')
    expect('without a subject' in text, 'orphan tag found')
    expect('XM_FN' not in text and 'X_HW_H' not in text, 'function-like macro and guard exempt')
    expect(len(lint) == 5, 'exactly 5 lint problems, got %d: %s' % (len(lint), lint))
    results, unknown = hf.check(facts, TRACE)
    state = {f.name: s for f, s, _ in results}
    expect(state.get('XM_GOOD') == 'SEEN', 'seen without expectations: %s' % state.get('XM_GOOD'))
    expect(state.get('XM_PIPE') == 'CONFIRMED', 'expectation confirmed: %s' % state.get('XM_PIPE'))
    expect(state.get('XM_WRONG') == 'CONTRADICTED', 'expectation contradicted: %s' % state.get('XM_WRONG'))
    expect(state.get('XM_ABSENT') == 'NOT-SEEN', 'not seen: %s' % state.get('XM_ABSENT'))
    expect(state.get('XM_OUTV') == 'CONFIRMED', 'output expectation: %s' % state.get('XM_OUTV'))
    expect(('/dev/vi', 0x40044907) in unknown, 'unknown request listed: %s' % unknown)
    # the command line
    t = os.path.join(d, 't.json')
    with open(t, 'w') as f:
        json.dump(TRACE, f)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = hf.main(['hwfacts.py', 'check', '--trace', t, d])
    expect(rc == 1 and 'CONTRADICTED' in buf.getvalue(), 'check exit code 1 on a contradiction')
    with contextlib.redirect_stdout(io.StringIO()):
        expect(hf.main(['hwfacts.py', 'lint', d]) == 1, 'lint exit code')
        expect(hf.main(['hwfacts.py', 'list', d]) == 0, 'list')
    expect(hf.c_int('__import__("os")') is None and hf.c_int('(1 << 3) | 0x10u') == 0x18, 'c_int safe')

# the real shared headers must be clean
facts, problems = hf.collect([os.path.dirname(HERE)])
lint = hf.lint(facts, problems)
expect(not lint, 'shared headers lint clean: %s' % lint)
expect(any(f.name == 'XM_MMB_IOC_USER_REMAP' and f.status == 'VERIFIED' for f in facts), 'shared facts found')
print('test_hwfacts: %s (%d facts in the shared headers)' % ('FAILED' if fails else 'ok', len(facts)))
sys.exit(1 if fails else 0)
