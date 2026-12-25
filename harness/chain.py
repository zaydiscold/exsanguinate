import sys,re
d={};order=[]
for l in open(sys.argv[1]):
    if l.startswith('block'): cur=l.strip(); order.append(cur); continue
    m=re.match(r'  %(\d+) = (.*)',l); d[m[1]]=(m[2],cur)
def show(i,dep,seen):
    if i in seen or dep>9 or i not in d: return
    seen.add(i); print('  '*dep+'%'+i,'=',d[i][0][:150],' [',d[i][1].split(' next')[0],']')
    for j in re.findall(r'%(\d+)(?!\d*:)',d[i][0]): show(j,dep+1,seen)
n=0
for i,(t,b) in d.items():
    if t.startswith('jump.') and ' %' in t:
        show(i,0,set()); bn=b.split()[1]
        for c in order:
            if re.search(r' next.*\b%s\b'%bn,c):
                for k,(u,bb) in d.items():
                    if bb==c and u.startswith('cjump'): show(k,1,set())
        n+=1
        if n>=int(sys.argv[2]): break
