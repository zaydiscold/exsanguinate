"""Copies Ghidra's engine sources and fixes the faults that crash it, so its answers can be compared there too.

judge_patch.py CPP_DIR OUT_DIR
"""
import os, sys
src, out = sys.argv[1:3]
def patch(name, pairs):
    s = open(os.path.join(src, name)).read()
    for a, b in pairs:
        assert s.count(a) == 1, (name, a, s.count(a))
        s = s.replace(a, b)
    open(os.path.join(out, name), 'w').write(s)
os.makedirs(out, exist_ok=True)
patch('context.hh', [('int4 breadcrumb[32];', 'int4 breadcrumb[80];'),
    # the same limits as pkg/sleigh, checked: 256 parts, 64 levels
    ('  ConstructState *opstate = &state[alloc++];', '  if (alloc >= 256 || walker.depth >= 64) throw LowlevelError("Instruction is too large");\n  ConstructState *opstate = &state[alloc++];')])
patch('sleigh.cc', [('pos->initialize(75,20,constspace);', 'pos->initialize(256,64,constspace);'),
    # delaySlot leaves `walker` on a local when the delayed instruction has no p-code
    ('    build(walker->getConstructor()->getTempl(),-1); // Build the whole delay slot\n',
     '    try { build(walker->getConstructor()->getTempl(),-1); } catch(...) { walker = tmp; throw; }\n')])
