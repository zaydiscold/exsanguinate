# callees after which we end a block and Ghidra falls through
import re,subprocess,collections,sys
for f in ['ls_x64','ls_arm','bash_x64','bw_arm']:
    ours={}; 
    for l in open('fz/cfg.'+f):
        t=l.split()
        if t[0]!='function': ours[int(t[1],16)]=len(t)-2
    dis=subprocess.run(['./bw','disasm','corpus/thin/'+f],capture_output=True,text=True).stdout.splitlines()
    last={};prev=None
    for l in dis:
        m=re.match(r'0x([0-9a-f]+)\s+(.*)',l)
        if not m: continue
        if prev: last[int(m[1],16)]=prev
        prev=m[2]
    c=collections.Counter()
    for l in open('fz/gb_%s.txt'%f):
        t=l.split()
        if t[0]=='F':continue
        e=int(t[1],16)
        if ours.get(e)==0 and any('FALL' in x for x in t[2:]): c[last.get(e)]+=1
    names={l.split()[0]:l.split()[2] for l in subprocess.run(['./bw','functions','corpus/thin/'+f],capture_output=True,text=True).stdout.splitlines()}
    print(f,[(k,names.get((k or '').split()[-1]),v) for k,v in c.most_common(9)])
