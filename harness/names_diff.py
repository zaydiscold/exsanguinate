"""names_diff.py BW LIST [SHOW]: demangle every line with bw and with llvm-cxxfilt and compare."""
import sys,subprocess,collections,time,re
bw,lst=sys.argv[1:3]; show=int(sys.argv[3]) if len(sys.argv)>3 else 8
n=open(lst,'rb').read().split(b'\n')[:-1]
t=time.time(); a=subprocess.run([bw,'names',lst],capture_output=True); ta=time.time()-t
if a.returncode: print('bw failed',a.returncode,a.stderr[:300]); sys.exit(1)
a=a.stdout.split(b'\n')[:-1]
t=time.time(); b=subprocess.run(['/opt/homebrew/opt/llvm/bin/llvm-cxxfilt','-_'],stdin=open(lst,'rb'),capture_output=True).stdout.split(b'\n')[:-1]; tb=time.time()-t
assert len(a)==len(b)==len(n),(len(a),len(b),len(n))
same=sum(x==y and y!=z for x,y,z in zip(a,b,n)); plain=sum(x==y==z for x,y,z in zip(a,b,n))
gave=[(z,y) for x,y,z in zip(a,b,n) if x==z!=y]; only=[(z,y,x) for x,y,z in zip(a,b,n) if x!=y and y==z]; bad=[(z,y,x) for x,y,z in zip(a,b,n) if x!=y and x!=z and y!=z]
print(f'names {len(n)} same {same} neither readable {plain} we gave up {len(gave)} different {len(bad)} only ours {len(only)} seconds ours {ta:.2f} llvm {tb:.2f}')
gave.sort(key=lambda g:len(g[0])); bad.sort(key=lambda g:len(g[0]))
for z,y in gave[:show]: print(' GAVE',z.decode(),'\n     ',y.decode()[:300])
for z,y,x in bad[:show]: print(' DIFF',z.decode(),'\n  llvm',y.decode()[:400],'\n  ours',x.decode()[:400])
