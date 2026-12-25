"""Compares pkg/binfmt's DWARF 2-4 line tables with llvm-dwarfdump, row by row.
usage: lines_diff.py PROGRAM WORKDIR SOURCE.c..."""
import subprocess,sys,os,re,collections
prog,wd,*src=sys.argv[1:]; B='/opt/homebrew/opt/llvm/bin/'; LD='/opt/homebrew/bin/ld.lld'
tot=collections.Counter()
for s in src:
  for t in ('x86_64-apple-macos12','arm64-apple-macos12'):
    for v in (2,3,4):
      for o in ('-O0','-O2'):
        b=f"{wd}/{os.path.basename(s)}.{t[:3]}.{v}{o}"
        r=subprocess.run(['/usr/bin/clang','-target',t,o,f'-gdwarf-{v}','-w','-c',s,'-o',b+'.o'],capture_output=True)
        if r.returncode: tot['no compile']+=1; continue
        r=subprocess.run(['/usr/bin/clang','-target',t,'-dynamiclib','-undefined','dynamic_lookup',b+'.o','-o',b+'.dylib'],capture_output=True)
        if r.returncode: tot['no link']+=1; print(r.stderr[:200]); continue
        subprocess.run(['/usr/bin/dsymutil','--flat',b+'.dylib','-o',b+'.so'],capture_output=True)
        subprocess.run([B+'llvm-objcopy','--dump-section','__DWARF,__debug_line='+b+'.sec',b+'.so','/dev/null'],capture_output=True)
        ours=subprocess.run([prog,'lines',b+'.sec'],capture_output=True,text=True).stdout.split('\n')
        if not ours[0].endswith('ok 1') and ' ok ' not in ours[0]: tot['refused']+=1; print('refused',b); continue
        O=[tuple(l.split()) for l in ours[1:] if l and l[0]!='P']
        d=subprocess.run([B+'llvm-dwarfdump','--debug-line',b+'.so'],capture_output=True,text=True).stdout
        J=[(str(int(m[1],16)),m[2],m[3],m[4],'true' if 'is_stmt' in m[5] else 'false','true' if 'end_sequence' in m[5] else 'false') for m in re.finditer(r'^(0x[0-9a-f]{16})\s+(\d+)\s+(\d+)\s+(\d+)\s+\d+\s+\d+(.*)$',d,re.M)]
        # Sequences of removed functions start at address 0; ours leaves them out by design.
        K=[];cur=[]
        for r in J:
            cur.append(r)
            if r[5]=='true':
                if cur[0][0]!='0': K+=cur
                cur=[]
        tot['files']+=1; tot['rows']+=len(K); tot['removed rows']+=len(J)-len(K)
        if O==K: tot['same files']+=1
        else: tot['differ']+=1; print('DIFF',b,len(O),len(K),next(((x,y) for x,y in zip(O,K) if x!=y),None))
print(dict(tot))
