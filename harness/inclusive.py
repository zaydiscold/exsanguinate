"""inclusive.py SAMPLE_FILE [N]: samples per function, callees included, from the output of Apple's `sample`."""
import re,collections,sys
inc=collections.Counter(); st=[]
for l in open(sys.argv[1]):
    if l.startswith('Total number'): break
    m=re.match(r'^([ +!:|]*)(\d+) (\S+)',l)
    if not m: continue
    d=len(m[1]); n=int(m[2]); f=re.sub(r'\$[0-9a-f]{20,}|_[0-9a-f]{40,}','',m[3]).replace('blood$','')
    while st and st[-1][0]>=d: st.pop()
    if all(f!=x[1] for x in st): inc[f]+=n
    st.append((d,f))
for f,n in inc.most_common(int(sys.argv[2]) if len(sys.argv)>2 else 30): print(n,f)
