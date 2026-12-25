"""Compares pkg/binfmt's archive reader with an independent reader and with llvm-ar, file by file.
usage: ar_diff.py PROGRAM LIST"""
import subprocess, sys, os, collections
from concurrent.futures import ThreadPoolExecutor
prog, lst = sys.argv[1], sys.argv[2]
AR='/opt/homebrew/opt/llvm/bin/llvm-ar'
def ours(p):
    r=subprocess.run([prog,'ar',p],capture_output=True)
    if r.returncode: return ('crash',r.returncode,r.stderr[-300:])
    L=r.stdout.split(b'\n')
    if L[0].endswith(b' none'): return ('none',)
    ms=[l.split(b' ',6)[1:] for l in L[1:] if l.startswith(b'M ')]
    return ('ok',ms)
def judge(p):
    r=subprocess.run([AR,'t',p],capture_output=True)
    return r.returncode, r.stdout.split(b'\n')[:-1], r.stderr[-200:]
def one(p):
    with open(p,'rb') as f: magic=f.read(8)
    if magic not in (b'!<arch>\n',b'!<thin>\n'): return p,'not an archive',magic
    a,b=ours(p),judge(p)
    if a[0]=='crash': return p,'crash',a
    if a[0]=='none': return p,('refused, llvm-ar reads it' if b[0]==0 else 'both refuse'),b[2]
    if b[0]!=0: return p,'only we read it',b[2]
    names=[m[5] for m in a[1] if m[3]==b'false' and m[4]==b'false']
    j=[os.path.basename(x) if magic[2:6]==b'thin' else x for x in b[1]]
    n2=[x for x in names if not x.startswith(b'__.SYMDEF') and x!=b'']
    if n2==j: return p,'same',len(j)
    return p,'names differ',(len(n2),len(j),[x for x in zip(n2,j) if x[0]!=x[1]][:2])
with ThreadPoolExecutor(4) as ex: rs=list(ex.map(one,open(lst).read().split('\n')[:-1]))
c=collections.Counter(r[1] for r in rs); print(dict(c)); print('members compared',sum(r[2] for r in rs if r[1]=='same'))
shown=collections.Counter()
for r in rs:
    if r[1] not in('same',) and shown[r[1]]<8: shown[r[1]]+=1; print(r[1],r[0],r[2])
