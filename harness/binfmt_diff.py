"""binfmt_diff.py DUMPER FILE...: every symbol, relocation and named export against llvm-readobj, field by field."""
import sys,subprocess,json,collections
from concurrent.futures import ThreadPoolExecutor
L='/opt/homebrew/opt/llvm/bin/llvm-readobj'; d=sys.argv[1]
def llvm(f):
    if open(f,'rb').read(4)==b'\x7fELF':
        j=json.loads(subprocess.run([L,'--elf-output-style=JSON','--symbols','--dyn-symbols','--section-headers','--relocations','--expand-relocs',f],capture_output=True).stdout)[0]
        sec=[s['Section'] for s in j['Sections']]; tab={}
        for s in sec: tab.setdefault(s['Type']['Name'],[]).append(s['Index'])
        out=[]
        for key,kind in (('DynamicSymbols','SHT_DYNSYM'),('Symbols','SHT_SYMTAB')):
            for r in j.get(key,[]):
                s=r['Symbol']; n=s['Name']['Name']
                if kind=='SHT_DYNSYM': n=n.split('@')[0]
                info=(s['Binding']['Value']<<4)|s['Type']['Value']
                if s['Type']['Value']==3 and s['Name'].get('Value',0)==0: n=''   # llvm prints the section's name
                out.append(('S',tab[kind][0],s['Value'],s['Size'],info,s['Other']['Value'],s['Section']['Value'],n))
        for g in j.get('Relocations',[]):
            for r in g['Relocs']:
                r=r['Relocation']; out.append(('R',g['SectionIndex'],r['Offset'],r['Type']['Value'],r['Symbol']['Value'],None if r.get('Addend') is None else r['Addend']%(1<<64)))
        return out
    out=[];cur={}
    for l in subprocess.run([L,'--coff-exports',f],capture_output=True).stdout.decode('utf8','replace').splitlines():
        l=l.strip()
        if l=='Export {': cur={}
        elif l=='}' and cur:
            if 'Ordinal' in cur and (cur.get('Name') or cur.get('RVA','0x0')!='0x0'): out.append(('E',int(cur['Ordinal']),int(cur.get('RVA','0x0'),16),cur.get('Name','')+(' -> '+cur['ForwardedTo'] if 'ForwardedTo' in cur else ''),))
            cur={}
        elif ': ' in l: k,v=l.split(': ',1); cur[k]=v
    return out
def ours(f):
    out=[]; ref=[]
    p=subprocess.run([d,f],capture_output=True)
    if p.returncode: ref.append(f'exit {p.returncode} '+p.stderr.decode()[:150])
    for l in p.stdout.decode('utf8','replace').split('\n'):
        if l.startswith('S '): w=l.split(' ',7); out.append(('S',*map(int,w[1:7]),w[7]))
        elif l.startswith('R '):
            w=l.split(' '); a=None if w[5]=='-' else int(w[5])
            out.append(('R',int(w[1]),int(w[2]),int(w[3]),int(w[4]),a))
        elif l.startswith('E '): w=l.split(' ',3); out.append(('E',int(w[1]),int(w[2]),w[3]))
        elif l: ref.append(l)
    return out,ref
def one(f):
    # llvm prints no RVA for a forwarded export, so those rows are compared by ordinal, name and forwarder
    fw=lambda r:(*r[:2],None,r[3]) if r[0]=='E' and ' -> ' in r[3] else r
    a=collections.Counter(map(fw,llvm(f))); o,ref=ours(f); b=collections.Counter(map(fw,o))
    return f,a,b,ref
tot=collections.Counter()
with ThreadPoolExecutor(4) as x:
    for f,a,b,ref in x.map(one,sys.argv[2:]):
        tot['files']+=1; miss=a-b; extra=b-a
        for k in 'SRE': tot[k+' llvm']+=sum(v for r,v in a.items() if r[0]==k); tot[k+' same']+=sum(v for r,v in (a&b).items() if r[0]==k)
        if ref: tot['refused']+=1; print(f.split('/',1)[-1],ref)
        elif miss or extra: tot['files that differ']+=1; print(f.split('/',1)[-1],'missing',sum(miss.values()),list(miss)[:2],'extra',sum(extra.values()),list(extra)[:2])
print(dict(tot))
