"""roundtrip.py BW SOURCE.c LIB.dylib ARCH TRIALS [--plant]: decompile, compile the C again, and run both on the same inputs.

Each function of SOURCE.c marked `F` is called TRIALS times in the original library and in the recompiled C, with the same
arguments and the same memory. The return value, all memory it was given and the library's globals must agree.
--plant changes one operator in every function first, to see that the check notices."""
import sys,re,subprocess,os,tempfile,concurrent.futures as cf
bw,src,lib,arch,trials=sys.argv[1:6]; plant='--plant' in sys.argv; keep='--keep' in sys.argv
CL='/opt/homebrew/opt/llvm/bin/clang'; here=os.path.dirname(os.path.abspath(__file__))
sdk=subprocess.run(['xcrun','--show-sdk-path'],capture_output=True,text=True).stdout.strip()
protos={}
for m in re.finditer(r'^F (.+?)(\w+)\(([^)]*)\)\s*\{',open(src).read(),re.M):
    ps=[]
    for a in m[3].split(','):
        a=a.strip()
        ps.append('p' if '*' in a else 'd' if a.startswith('double') else 'f' if a.startswith('float') else 'i')
    r=m[1].strip().replace('__attribute__((noinline)) ',''); r='p' if '*' in m[1] else r
    protos[m[2]]=(r,ps)
size={'int':4,'unsigned':4,'uint32_t':4,'short':2,'unsigned char':1,'long':8,'unsigned long':8,'size_t':8,'uint64_t':8,'int64_t':8,'two':8,'uint8_t':1,'p':8,'void':0,'double':8,'float':4}
text=subprocess.run([bw,'decomp',lib],capture_output=True,text=True)
if text.returncode: print('bw failed',text.stderr[-400:]); sys.exit(1)
funcs={}; why={}
for part in re.split(r'^(?=// 0x)',text.stdout,flags=re.M):
    m=re.match(r'// 0x[0-9a-f]+(?: not complete: (.*))?\n(\w+) (\w+)\(',part)
    if m: funcs[m[3]]=part; why[m[3]]=m[1]
sig={}
addr={l.split()[2].lstrip('_') if l.split()[2]!='___stack_chk_fail' else '__stack_chk_fail':l.split()[0] for l in subprocess.run([bw,'functions',lib],capture_output=True,text=True).stdout.splitlines()}
addr={re.sub(r'^_','',l.split()[2]):l.split()[0] for l in subprocess.run([bw,'functions',lib],capture_output=True,text=True).stdout.splitlines()}
for l in subprocess.run([bw,'sigs',lib],capture_output=True,text=True).stdout.splitlines():
    t=l.split(); n=re.sub(r'^_','',t[0]); i=t.index('floats'); fl=[x for x in re.search(r'floats([ 48]*) (?:void|int|f32|f64)',l)[1].split()]; ret=[x for x in t[i+1:] if x in('void','int','f32','f64')][0]
    sig[n]='((%s(*)(%s))(image+%s))'%('pair' if 'pair' in t else {'void':'void','int':'uint64_t','f32':'float','f64':'double'}[ret],(','.join(['uint64_t']*int(t[2])+['float' if x=='4' else 'double' for x in fl]) or 'void')+(',uint64_t'*(int(t[t.index('stack')+1])//8) if 'stack' in t and int(t[t.index('stack')+1])<4096 else '')+(',...' if '...' in t else ''),addr[n])
d=tempfile.mkdtemp(prefix='rt'); base=[CL,'-isysroot',sdk,'-arch',arch,'-w','-fwrapv','-fno-strict-aliasing','-fno-builtin','-ffp-contract=off','-std=gnu11']
def build(n):
    t=funcs[n]; body=t.split('\n',1)[1]
    head,rest=body.split('\n',1); head=head.replace(' '+n+'(',' bw_'+n+'(',1)
    if plant:
        cut=rest.find('uint8_t *frame_end ='); cut=rest.index('\n',cut) if cut>=0 else 0
        new,k=re.subn(r'(?<!frame_end) (\+|-|<|>|==|!=|&|\^|\*) (?=[\w(])',lambda m:{'+':' - ','-':' + ','<':' >= ','>':' <= ','==':' != ','!=':' == ','&':' | ','^':' | ','*':' + '}[m[1]],rest[cut:],count=1)
        if not k: return n,'nothing to change'
        rest=rest[:cut]+new
    names=set(re.findall(r'\w+',rest)); pre=''.join('#undef %s\n#define %s %s\n'%(x,x,sig[x]) for x in names if x in sig)
    pre+=''.join('#define %s ((uint64_t)(image+0x%s))\n'%(x,x[5:]) for x in names if x.startswith('data_'))
    open(f'{d}/{n}.c','w').write('#include "%s/decomp_rt.h"\n'%here+pre+head+'\n'+rest)
    r=subprocess.run(base+['-O1','-c',f'{d}/{n}.c','-o',f'{d}/{n}.o'],capture_output=True,text=True)
    return n,'' if r.returncode==0 else r.stderr.strip().split('\n')[0]
assert all(sum(c in 'pi' for c in ps)<=12 and sum(c not in 'pi' for c in ps)<=4 for r,ps in protos.values()), 'more arguments than the caller passes'
todo=[n for n in protos if n in funcs]; ok=[]; bad={n:'missing from the output' for n in protos if n not in funcs}
for n in todo:
    if why[n]: bad[n]='gave up: '+why[n]
with cf.ThreadPoolExecutor(6) as ex:
    for n,e in ex.map(build,[n for n in todo if not why[n]]):
        if e: bad[n]='did not compile: '+e if e!='nothing to change' else e
        else: ok.append(n)
main=['#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\n#include <string.h>\n#include <dlfcn.h>\n#include <setjmp.h>\n#include <signal.h>\n#include <sys/time.h>\n#include <mach-o/getsect.h>\n#include <mach-o/dyld.h>\n#include <sys/mman.h>\n#include <sys/resource.h>\n#include <sys/wait.h>\n#include <unistd.h>\nunsigned char*image;\n']
main+=['extern void bw_%s(void);\n'%n for n in ok]
main.append('''static const int plant=PLANT; static sigjmp_buf jb; static void h(int s){siglongjmp(jb,s);}
#define N 16384
static _Alignas(64) unsigned char A[N],R[N]; static unsigned char*B; static unsigned char *G; static unsigned long GN; static unsigned char G0[65536],G1[65536];
static uint64_t seed=88172645463325252ull; static uint64_t rnd(void){seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;return seed;}
typedef uint64_t (*fi)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,double,double,double,double);
typedef double (*fd)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,double,double,double,double);
struct T{const char*n;void*o;void*w;const char*p;int size;int real;};
static int go(void*f,struct T*t,uint64_t*a,double*d,uint64_t*r,int ms){
  struct itimerval v={{0,0},{0,ms*1000}},z={{0,0},{0,0}}; int s=sigsetjmp(jb,1);
  if(s==0){setitimer(ITIMER_REAL,&v,0); if(t->real){double x=((fd)f)(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],a[11],d[0],d[1],d[2],d[3]);memcpy(r,&x,8);}else *r=((fi)f)(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],a[11],d[0],d[1],d[2],d[3]);}
  setitimer(ITIMER_REAL,&z,0); return s;}
int main(int c,char**v){ void*L=dlopen(v[1],RTLD_NOW); if(!L){puts(dlerror());return 2;}
 const struct mach_header_64*mh=0; for(uint32_t i=0;i<_dyld_image_count();i++)if(strstr(_dyld_get_image_name(i),v[2])){mh=(void*)_dyld_get_image_header(i);image=(unsigned char*)_dyld_get_image_vmaddr_slide(i);}
 G=getsegmentdata(mh,"__DATA",&GN); if(!G)GN=0; if(GN>65536)GN=65536; memcpy(G0,G,GN);
 B=(unsigned char*)mmap(0,N+(32u<<20),PROT_NONE,MAP_ANON|MAP_PRIVATE,-1,0)+(16u<<20); mprotect(B,N,PROT_READ|PROT_WRITE);
 stack_t ss={malloc(1<<16),1<<16,0}; sigaltstack(&ss,0); struct sigaction sa={0}; sa.sa_handler=h; sa.sa_flags=SA_ONSTACK|SA_NODEFER; int sg[]={SIGSEGV,SIGBUS,SIGILL,SIGTRAP,SIGFPE,SIGALRM,SIGABRT}; for(int i=0;i<7;i++)sigaction(sg[i],&sa,0);
 struct T ts[]={
''')
for n in ok:
    r,ps=protos[n]; main.append(' {"%s",dlsym(L,"%s"),(void*)bw_%s,"%s",%d,%d},\n'%(n,n,n,''.join(ps),size[r],r in('double','float')))
main.append('''}; int trials=atoi(v[3]);
 for(unsigned q=0;q<sizeof ts/sizeof*ts;q++){struct T*t=ts+q; fflush(stdout); int pid=fork(); if(pid){int st;waitpid(pid,&st,0);if(!WIFEXITED(st))printf("BAD %s same 0 different 1 skipped 0 varied 0 ended by signal %d\\n",t->n,WTERMSIG(st));continue;} struct rlimit rl={plant?5:60,plant?5:60}; setrlimit(RLIMIT_CPU,&rl); sigaltstack(&ss,0); int same=0,skip=0,diff=0,distinct=0; uint64_t last=0; char why[200]="";
  for(int k=0;k<trials;k++){ int mode=rnd()%4; int ptrs=strchr(t->p,'p')!=0;
   for(int i=0;i<N;i++)A[i]=mode==0?rnd():mode==1?"ab cdeiou\\"#\\\\\\n-19 7"[rnd()%20]:0; if(mode>=2)for(int i=0;i<N;i+=4)*(int*)(A+i)=mode==2?(int)(rnd()%64)-16:(int)(rnd()%2000)-1000; if(k%5==4)for(int i=0;i<N;i+=8)*(double*)(A+i)=(double)((int)(rnd()%2000)-1000)/8;
   for(int i=0;i<N;i+=512+(int)(rnd()%64)*8)memset(A+i+(mode==1?rnd()%60:0),0,mode==1?1:4); A[N-1]=0; for(int i=4000;i<N;i+=4096)memset(A+i,0,64);
   uint64_t a[12]={0};double d[4]={0};int ni=0,nd=0,np=0;
   for(const char*p=t->p;*p;p++){ if(*p=='p')a[ni++]=(uint64_t)(B+1024+4096*np++); else if(*p=='i'){int z=rnd()%10; a[ni++]=!ptrs&&k%4==1?rnd()%128:!ptrs&&k%4==2?rnd()%8:z<6||ptrs&&z<9?(uint64_t)(int64_t)((int)(rnd()%44)-4):ptrs?(uint64_t)(rnd()%100):z<8?(uint64_t)(int64_t)(int)rnd():z==8?(uint64_t)rnd():(uint64_t[]){0x7fffffff,0xffffffff80000000ull,0xffffffffffffffffull,0,1,255,256,65535}[rnd()%8];}
    else {double x=rnd()%8==0?(double[]){0.0,-0.0,1e9,-1e9}[rnd()%4]:(double)((int)(rnd()%4000)-2000)/16; if(*p=='f'){float f=x;uint32_t b;memcpy(&b,&f,4);uint64_t w=b;memcpy(&d[nd++],&w,8);}else d[nd++]=x;}}
   uint64_t r0=0,r1=0; memcpy(B,A,N); memcpy(G,G0,GN); int s0=go(t->o,t,a,d,&r0,90); memcpy(R,B,N); memcpy(G1,G,GN);
   if(s0){skip++;continue;}
   memcpy(B,A,N); memcpy(G,G0,GN); int s1=go(t->w,t,a,d,&r1,900); uint64_t m=t->size==8?~0ull:t->size==0?0:(1ull<<(t->size*8))-1;
   if(t->real&&t->size==8){double x,y;memcpy(&x,&r0,8);memcpy(&y,&r1,8);if(x!=x&&y!=y)r1=r0;} if(t->real&&t->size==4){float x,y;memcpy(&x,&r0,4);memcpy(&y,&r1,4);if(x!=x&&y!=y)r1=r0;}
   int mem=memcmp(B,R,N)!=0,gl=memcmp(G,G1,GN)!=0;
   if(s1||mem||gl||((r0^r1)&m)){ if(!diff++)snprintf(why,200,"signal %d memory %d globals %d want %llx got %llx args %llx %llx %llx",s1,mem,gl,r0&m,r1&m,a[0],a[1],a[2]); if(plant)break; }
   else {same++; if((r0&m)!=last||memcmp(R,A,N))distinct++; last=r0&m;}
  }
  printf("%s %s same %d different %d skipped %d varied %d %s\\n",diff?"BAD":same?"ok":"none",t->n,same,diff,skip,distinct,why); fflush(stdout); _exit(0);
 } return 0;}
''')
open(f'{d}/main.c','w').write(''.join(main))
if ok:
    r=subprocess.run(base+['-O0','-DPLANT=%d'%plant,f'{d}/main.c']+[f'{d}/{n}.o' for n in ok]+['-o',f'{d}/t'],capture_output=True,text=True)
    if r.returncode: print(r.stderr[:1500]); sys.exit(1)
    r=subprocess.run([f'{d}/t',os.path.abspath(lib),os.path.basename(lib),trials],capture_output=True,text=True)
    out=r.stdout.splitlines()
    if r.returncode: print('runner exit',r.returncode,r.stderr[:300])
else: out=[]
good=[l for l in out if l.startswith('ok')]; wrong=[l for l in out if l.startswith('BAD')]
runs=sum(int(l.split()[3]) for l in out)
print(os.path.basename(lib),'functions',len(protos),'agree',len(good),'differ',len(wrong),'not compared',len(protos)-len(good)-len(wrong),'runs agreeing',runs,'gotos',sum(funcs[n].count('goto ') for n in todo),'lines',sum(funcs[n].count('\n') for n in todo))
if plant: print('  unnoticed:',[l.split()[1] for l in good],'nothing to change:',[n for n in bad if bad[n]=='nothing to change'])
else:
    for l in wrong: print('  ',l)
    for l in out:
        if l.startswith('none') or (l.startswith('ok') and int(l.split()[9])<3): print('   weak',l)
    for n,e in bad.items(): print('  ',n,e.replace(d,''))
if keep: print(d)
else: subprocess.run(['rm','-r',d])
