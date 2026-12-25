"""Function starts: bw functions against Ghidra's ListFunctions.java output, on the same file.
usage: functions_diff.py BW FILE GHIDRA_TXT"""
import sys,subprocess,collections
ours={}
for l in subprocess.run([sys.argv[1],'functions',sys.argv[2]],capture_output=True,text=True,check=True).stdout.splitlines():
    a,n,name=l.split(' ',2); ours[int(a,16)]=(int(n),name)
g={}; ext=0
for l in open(sys.argv[3]):
    a,n,name,th,blk=l.rstrip('\n').split('\t')
    if blk=='EXTERNAL': ext+=1; continue
    g[int(a,16)]=(int(n),name,th,blk)
both=ours.keys()&g.keys()
print(f'ours {len(ours)}, ghidra {len(g)} (+{ext} external), both {len(both)}, only ours {len(ours.keys()-g.keys())}, only ghidra {len(g.keys()-ours.keys())}')
print(' only ours:',[(hex(a),)+ours[a] for a in sorted(ours.keys()-g.keys())[:12]])
print(' only ghidra:',[(hex(a),)+g[a] for a in sorted(g.keys()-ours.keys())[:12]])
