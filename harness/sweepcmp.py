"""sweepcmp.py OLD NEW: outputs that differ between two sweephash runs, and time and memory per command."""
import sys,json
o,n=[{(r['cmd'],r['file']):r for r in json.load(open(p))} for p in sys.argv[1:3]]
k=[x for x in n if x in o]; d=[x for x in k if (o[x]['rc'],o[x].get('sha'))!=(n[x]['rc'],n[x].get('sha'))]
print('compared',len(k),'same',len(k)-len(d),'missing in old',len(n)-len(k)); [print('DIFF',*x) for x in d[:8]]
for c in dict.fromkeys(x[0] for x in k):
    s=lambda t,f:sum(t[x].get(f,0) for x in k if x[0]==c); m=lambda t:max(t[x].get('mb',0) for x in k if x[0]==c)
    print(c,'user s %.1f -> %.1f'%(s(o,'user'),s(n,'user')),'max MB %.0f -> %.0f'%(m(o),m(n)))
