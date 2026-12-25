"""Verifies and signs Mach-O files with pkg/binfmt and asks codesign about each.
usage: sign_diff.py PROGRAM WORKDIR LIST COUNT"""
import subprocess,sys,os,random,shutil,collections
from concurrent.futures import ThreadPoolExecutor
prog,wd,lst,n=sys.argv[1:]; os.makedirs(wd,exist_ok=True)
fs=[l for l in open(lst).read().split('\n') if l and os.path.exists(l) and os.path.getsize(l)<2e6 and open(l,'rb').read(4)==b'\xcf\xfa\xed\xfe']
fs=random.Random(5).sample(fs,min(int(n),len(fs)))
def cs(p): r=subprocess.run(['codesign','-v','--strict',p],capture_output=True,text=True); return r.returncode==0,r.stderr.strip()[-120:]
def one(j):
    i,f=j; p=f'{wd}/{i}'; shutil.copyfile(f,p); os.chmod(p,0o755); out=[]
    v=subprocess.run([prog,'verify',p],capture_output=True,text=True).stdout.strip().split(' ',1)[1]; ok,why=cs(p)
    out.append(('verify '+('ok' if v.startswith('ok') else v.split('{')[0].strip())+' / codesign '+('ok' if ok else 'no'),f,why))
    s=subprocess.run([prog,'sign',p],capture_output=True,text=True).stdout.strip().split(' ',1)[1]
    if s=='signed':
        q=p+'.signed'; os.chmod(q,0o755); ok,why=cs(q)
        v=subprocess.run([prog,'verify',q],capture_output=True,text=True).stdout.strip().split(' ',1)[1]
        out.append(('sign, codesign '+('ok' if ok else 'no')+', own '+('ok' if v.startswith('ok') else v),f,why)); os.remove(q)
    else: out.append(('sign '+s,f,''))
    os.remove(p); return out
with ThreadPoolExecutor(3) as ex: R=[x for r in ex.map(one,enumerate(fs)) for x in r]
c=collections.Counter(r[0] for r in R)
for k,v in c.most_common(): print(v,k,'|',*next((os.path.basename(r[1]),r[2]) for r in R if r[0]==k))
