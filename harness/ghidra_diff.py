"""Compare bw a64-words with Ghidra's ListWords.java output: mnemonic, then operands with number style normalised.
usage: ghidra_diff.py BW_TXT GHIDRA_TXT"""
import sys,re,collections
MASK=2**32-1
def norm(t):
    """Same meaning, same text: case, spaces, number base, 32-bit view of negatives, hs/cs, lo/cc, lsl by zero."""
    t=t.lower().replace('#','')
    t=re.sub(r'(?<![\w.])(-?)(0x[0-9a-f]+|\d+)(?![\w.])',lambda m:str((int(m[2],0)*(-1 if m[1] else 1))&MASK),t)
    t=re.sub(r'\bcs\b','hs',re.sub(r'\bcc\b','lo',t))
    t=re.sub(r',\s*lsl\s*0?\s*(?=\]|$)','',t)
    return re.sub(r'\s','',t)
n=mn=full=0; D=collections.Counter(); E={}; O=collections.Counter(); X={}
for i,(a,g) in enumerate(zip(open(sys.argv[1]),open(sys.argv[2]))):
    a=a.rstrip('\n'); g=g.rstrip('\n').split(' ',1)[1]; n+=1
    am=a.split(None,1)[0]; gm=g.split(None,1)[0].lower(); gm={'b.cs':'b.hs','b.cc':'b.lo'}.get(gm,gm)
    if am==gm:
        mn+=1
        if norm(' '.join(a.split()[1:]))==norm(' '.join(g.split()[1:])): full+=1
        else: O[am]+=1; X.setdefault(am,(i*4,a,g))
    else: D[am,gm]+=1; E.setdefault((am,gm),(i*4,a,g))
print(n,'words; same mnemonic',mn,'; same mnemonic and operands',full)
for k,c in D.most_common(25): print(c,k,E[k])
print('operand text differs:')
for k,c in O.most_common(40): print(c,X[k])
