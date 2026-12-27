# Decompiler rules and heritage

## Exsanguinate second pass

Compared on macOS arm64, 2026-12-27, against the same Ghidra 12.0.3 XML corpus with the paired Blood compiler at 2be9cb629007127ce459b0fe6cb4359863f5cc9d. The baseline is integration commit 0003f5e, including its AArch64 copy fix.

| Native C | Emitted | Refused | Passed | Mismatch | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: |
| Integrated baseline | 51 | 11 | 148 | 264 | 118 |
| Second pass | 55 | 7 | 169 | 293 | 68 |

The test set has 62 programs and 530 checks. Matching by XML file and check index found 21 gains and zero losses. Four newly emitted programs expose 50 previously skipped comparisons. One of those checks passes, for absence of an error in deindirect. The other gains are 17 conversions and three global formats. Division and modulo remain 108/108.

* The signature analysis respects external void results in argument recovery and at merges of call clobbers. It keeps selected XML bodies separate from library-name guesses. Narrow stores discard unrelated upper register lanes. The native trials accept declared aggregate and pointer-to-array arguments as opaque ABI slots. This enables deindirect, enum, union_datatype and ptrtoarray. Pointee layout, enum member names, and unprototyped calls remain incomplete. In particular the pointer enum functions still expose extra incoming registers to an unknown external call.
* Straight-line constant call arguments use the method-zero dynamic hash of a CALL or a preceding COPY. The renderer checks the address, value, slot and width, external declaration, and raw arguments. Invalid mappings leave the affected calls unchanged. Direct scalar stores support formats from simple integer typedefs. The native lifter lacks the matching Ghidra sequence number for a force varnode override. The last displayformat store uses octal 0252 in place of binary 0b10101010. Both store 170.
* The remaining refusals cover three missing instruction translations, two unresolved jump tables, one hidden result pointer and one unsupported fixture. No speed or memory comparison was made in this shared run.

### Verification

The build reported 313/313 tests and zero lint findings. The 32-library recompile suite covered 1,072/1,072 agreeing configurations, 321,067 agreeing invocations and zero untested configurations. After the first working build, the final binary reproduced all 96 inputs byte for byte across functions, sigs and decomp. The division suite again yielded 22/22 direct quotients and 188,496 correct returns on each architecture. Local signed checks agreed on 998,104 returns. The two comparison trees agreed with compiled Ghidra and original bytes in 7,290 comparisons.

Local x86-64 drivers placed the XML code chunks at their relative offsets and rebound external calls to event recorders in both implementations. Across 10,000 inputs per function, deindirect and ptrToArray agreed on call order, arguments and the pointer return, and fillin and access agreed on buffers and return values. Five enum functions agreed in 50,000 event checks, passing zero for unused extra registers. The 17 conversion calls agreed with original bytes and compiled Ghidra C on callee and argument bits. Four corrupted conversion directives affected only the selected call. All four displayformat stores matched compiled Ghidra C. These checks cover the selected functions, not all emitted code. Drivers and generated test cases stay local in the ignored build directory.

```sh
D=/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests
python3 -I harness/build.py --compiler blood-dev-head --test --lint
python3 -B harness/decompiler_native_check.py build/exsanguinate --fixtures "$D"
python3 -B harness/divopt_check.py build/exsanguinate
build/exsanguinate datatest trial "$D/convert.xml"
# Local second-pass artifacts in this worktree
sh build/rt/run.sh build/stage2
python3 -B build/pass2_identical.py
python3 -B build/pass2delta.py
python3 -B build/pass2_calls.py
python3 -B build/pass2enum.py
python3 -B build/pass2logic.py
python3 -B build/signed_check.py build/exsanguinate
```

## First pass

Measured on macOS arm64 on 2026-12-27 with Ghidra 12.0.3. The initial release used the earlier native decompiler. The initial binary used Blood 0.0.24 and the final binary used Blood 0.0.25. Both used the same checked-out harness and standard library tree. Rebuilding the base on the final compiler gave byte-identical results for the native fixture report and all 96 inputs to the round-trip harness (functions, signatures and decompiled code for 32 libraries). This is a partial port. The native decompiler still uses its existing AArch64 and x86-64 lifters. The separate `pcode-ssa` command runs SLEIGH directly through the same SSA and simplification machinery. It prints the graph, including observable stores, branch edges, and register values at return or slice exit. It assumes no ABI.

## Coverage

* The function graph keeps definitions, uses, predecessors, dominators, ordered memory operations and call effects. Heritage places candidate merges for normalized register, flag and promoted stack ranges on iterated dominance frontiers, renames on demand, and fills loop inputs after all blocks have definitions.
* The opcode registry runs ordered rule families and batches retries for transitive users of replacements, including new expressions. Nonzero masks reach a fixed point over loop back edges before rewriting. Conditional facts propagate through conjunctions, disjunctions and earlier computations to dominated uses and individual incoming phi edges. Determined branches trigger reachability, predecessor and memory repair. Pure common expressions can be shared within one block. Merge elimination checks the value on every incoming edge in predecessor order.
* Value rules cover constants, nonzero masks, boolean algebra, comparisons and circular ranges, shifts, extension, deferred subvariable replacement, piece extraction and joining, additive terms, reciprocal division and remainder, paired precision arithmetic and exact floating conversions. Split operations include independently stored halves with matched carries or borrows, complementary shifts with a proven count bound and comparisons ordered by high word then unsigned low word. The arithmetic checks include signed bias, bounds of the reciprocal error and operand widths.
* When the script permits it, fully backed read-only data loads become constants before rebuilding the final graph. Volatile directives, ambiguous mappings, executable ranges and conflicting direct writes prevent this. String recovery checks consecutive SSA stores for boundaries, overlap and intervening memory effects. Explicit integer map addr ranges are checked for overlapping extents and name collisions. An array subscript needs a unique SSA term matching each byte stride. The native trial printer recovers scalar array updates only with an explicit matching prototype and proven load and store order. An intervening store through another pointer blocks the rewrite.
* Raw p-code handles scalar 1, 2, 4 and 8 byte ranges, overlapping register writes, paired 16 byte registers and selected 16 byte unique temporaries, address-based branches, intra-instruction branches, loops and returns. It refuses unsupported operations including calls, user operations, indirect branches, dynamic divisors, memory operations wider than eight bytes, registers wider than sixteen bytes and non-byte-addressed memory. Register slots are sized per function. Up to 64 distinct scalar unique ranges can cross branches within one instruction. The XML trial printer and raw path use independent input decoders.

## Results

| 62 eligible native XML fixtures | Emitted | Refused | Checks passed | Mismatch | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: |
| Base | 51 | 11 | 59 | 353 | 118 |
| Lane | 51 | 11 | 148 | 264 | 118 |
| Ghidra C++ captured checks | 62 | 0 | 528 | 2 | 0 |

The 530 checks concern text. The base and lane refer to this worktree alone. Other lanes on the integration branch may have different outcomes. Ghidra's two failures are in floatprint. Division went from 34 to 68 of 68, modulo from 0 to 40 of 40. All original checks still pass. The additional 89 matches include scalar and pointer stores from conditional constants, a mapped global in a loop, and a three-dimensional array. An intermediate two-dimensional array regression was fixed by matching the address terms against declared row-major strides. Emission coverage is unchanged.

| Recompile and execute | Result |
| --- | --- |
| Existing unsigned division check, each architecture, base and lane | 22/22 direct quotients, 188,496 correct returns |
| Existing s/u/v/w, 2 architectures × 4 optimization levels, base and lane | 1,069 of 1,072 function configurations agree, 3 differ, 0 untested. Agreeing invocations totaled 320,170 on the base and 320,167 on the lane |
| Fresh signed 32/64-bit quotients and remainders, both architectures | 998,104 of 998,104 returns agree with an integer oracle, 41/41 direct quotients and 41/41 direct remainders per build |
| Original divopt and modulo fixture bytes vs compiled native C | 50,000 calls covering 1,080,000 updates, zero whole-buffer differences |
| Three heapstring functions vs original bytes | 768 of 768 guarded buffers agree |
| All three floatconv functions vs original bytes | 300,000 of 300,000 return bit patterns agree |
| Native vs Ghidra C++ recompiled two- and three-dimensional arrays and conditional stores | 210,075 comparisons of state and observable return bits, zero mismatches |
| Original orcompare bytes vs recompiled Ghidra C++ and native C | 7,290 of 7,290 results agree for both comparison trees across five memory values |
| Original arm64 dylib vs recompiled Ghidra headless C vs recompiled native C | 336,446 of 336,446 signed results agree across all three, 82/82 functions present |

This measurement preceded [the indexed copy fix](returns.md). The three differences here are arm64 cpy at O1, O2 and Os, 300 return discrepancies each. Its destination register is unchanged at exit and return type recovery misses it. The memory checks agree. The harness skips individual inputs when the original raises a signal or reaches its timeout. The exact number of agreeing invocations varied slightly over repeated runs.

All 308 Blood tests passed, with no lint findings in the build and the extra check of the changed bw modules. The regular suite includes 10,000 deterministic mixed-width graphs. A separate staged run covered 100,000 graphs with additional operand reversals, comparing 14 values on six input pairs per graph. That run exposed a wide right shift incorrectly restoring high bits from a narrower OR. The corrected rule defers this rewrite to the nonzero-mask pass and the expanded run now passes. The two orcompare checks still prefer the opposite branch order. The native code removes the redundant flag computations and gives the same results as the reference on the tested inputs.

The two XML arithmetic files also have 108/108 identical assignment lines after trimming indentation. On their five functions the direct SLEIGH sweeps match 11,531 lines of stock disassembly and p-code byte for byte. The simplified graph matches all 108 ordered non-stack updates in Ghidra C, comparing base, displacement, width, operation, sign and constant. The raw comparison trims post-return padding using the reference instruction boundaries. On the fresh arm64 signed dylib the simple direct-return recognizer counts 35 divisions and 34 remainders in Ghidra C and 41 of each in native C. The other Ghidra expressions also run correctly.

### Single-run measurements

| Same input within each group | Wall s | Maximum resident bytes |
| --- | ---: | ---: |
| Ghidra C++ gtest, divopt and modulo together | 0.08 | 39,387,136 |
| Native trial, divopt | 0.00 | 5,275,648 |
| Native trial, modulo | 0.00 | 5,029,888 |
| Ghidra headless, 82-function arm64 dylib | 4.55 | 603,504,640 |
| Native decomp, same dylib | 0.00 | 4,554,752 |

These are process measurements. A displayed 0.00 is below timer resolution. Ghidra headless includes project import and analysis. Its log also mentioned an unrelated script compilation failure, but the selected script produced all 82 functions. The C++ driver includes running the XML tests. There is no speed ratio inferred from these runs.

## Reproduce

Run from the checkout root with the installed dev Blood compiler, clang, Rosetta and Ghidra. The short drivers below are included inline so they can be extracted to ignored build files. Use a fresh capture directory since the C++ capture appends results. The baseline driver temporarily stages source files from e3f670f in the private build tree. It restores the lane sources on exit. For the initial compiler comparison only, save the earlier binary in `build/baseline` and its fixture report in `build/before`. For the baseline execution check repeat the sample loop with `build/base25` as the executable. The bare native check runs synthetic cases only.

```sh
python3 -I harness/build.py --compiler blood-dev-head --test --lint
DB=$(python3 -B -c "import sys;sys.path.insert(0,'harness'); from build import private_store; print(private_store())")
(cd build/workspace && BLOOD_DB="$DB" BLOOD_OFFLINE=1 BLOOD_JOBS=2 BLOOD_NO_VERDICT_CACHE=1 python3 -B ../../harness/slot.py blood -- blood-dev-head lint apps/bw/rules_*.blood apps/bw/heritage_*.blood apps/bw/ssa.blood apps/bw/divopt.blood)
G=/Applications/ghidra_12.0.3
D="$G/Ghidra/Features/Decompiler/src/decompile/datatests"
python3 -B harness/decompiler_native_check.py build/exsanguinate
python3 -B harness/decompiler_native_check.py build/exsanguinate --fixtures "$D" >build/after
tail -1 build/after
python3 -B harness/dtprint_check.py build/exsanguinate
python3 -B harness/dtprint_proto_check.py build/exsanguinate
for case in image script match corpus; do python3 -B harness/decompiler_${case}_check.py build/exsanguinate; done
python3 -B harness/divopt_check.py build/exsanguinate
mkdir -p build/rt
for i in s u v w; do
  cp harness/samples/$i.c build/rt/
  sh harness/samples/build.sh build/rt/$i
  for a in arm64 x86_64; do for o in 0 1 2 s; do
    python3 -B harness/roundtrip.py build/exsanguinate build/rt/$i.c build/rt/${i}_${a}_$o.dylib "$a" 300
  done; done
done >build/rt/after
awk '/functions/{a+=$3;b+=$5;c+=$7;d+=$13}END{print a,b,c,d}' build/rt/after

P="$G/Ghidra/Processors"
printf '\023\005\020\000\023\005\065\000\147\200\000\000' >build/raw-r
build/exsanguinate pcode-ssa "$P/RISCV/data/languages/riscv.lp64d.sla" build/raw-r 0
python3 -B - <<'PY'
from pathlib import Path
import re
for file,body in re.findall(r'\x60{3}python\n# (build/\w+\.py)\n(.*?)\n\x60{3}',Path('docs/lanes/decomp-rules.md').read_text(),re.S):
    Path(file).write_text(body+'\n')
PY
python3 -B build/stress.py
zsh harness/ghidra_engine.sh "$PWD/build/gd"
zsh harness/stock_judge.sh "$PWD/build/gd"
mkdir -p build/ghproj build/scripts build/measure build/selected
cp build/gd/datatests/divopt.xml build/gd/datatests/modulo.xml build/selected/
python3 -B - <<'PY'
from pathlib import Path
import sys
sys.path.insert(0,'harness')
from stock_datatests import capture
capture(Path('build/gd').resolve(),Path('/Applications/ghidra_12.0.3'),Path('build/measure').resolve())
PY
/usr/bin/time -l build/gd/gtest -sleighpath "$G" -path "$PWD/build/selected" datatests >build/measure/cpp.log 2>build/measure/cpp.time
for f in divopt modulo; do
  /usr/bin/time -l build/exsanguinate datatest trial build/selected/$f.xml >build/measure/$f.c 2>build/measure/$f.time
done
python3 -B build/raw_check.py
python3 -B build/wide_check.py
python3 -B build/fixture_check.py build/exsanguinate
python3 -B build/string_check.py
python3 -B build/float_check.py
python3 -B build/array_check.py
python3 -B build/logic_check.py
python3 -B build/base_check.py
python3 -B build/deltas.py
python3 -B build/signed_check.py build/exsanguinate
clang -O2 -arch arm64 -dynamiclib build/signed.c -o build/orig64.dylib
cp ~/ghidra_scripts/DecompileAllToArg.java build/scripts/
python3 -B harness/slot.py ghidra -- /usr/bin/time -l "$G/support/analyzeHeadless" "$PWD/build/ghproj" Arithmetic -import "$PWD/build/orig64.dylib" -scriptPath "$PWD/build/scripts" -postScript DecompileAllToArg.java "$PWD/build/measure" -deleteProject >build/measure/headless.log 2>build/measure/headless.time
/usr/bin/time -l build/exsanguinate decomp build/orig64.dylib >build/measure/native64.c 2>build/measure/native64.time
grep -E 'real|maximum resident' build/measure/*.time
python3 -B build/compare.py
```

## Remaining work

1. Generalize raw p-code to memory heritage, indirect effects, calls, additional spaces and a typed C handoff.
2. Finish the remaining rule families, including type-driven pointer and aggregate transformations, full subflow graphs and general double-precision propagation through memory and joins.
3. Close the 11 fixture refusals and the remaining text mismatches together with the lifter, structuring and type lanes. Keep checking compiled results, especially unchanged return registers.

## Comparison drivers

<details>
<summary>raw_check.py</summary>

```python
# build/raw_check.py
from pathlib import Path
import subprocess as sp
P=Path('/Applications/ghidra_12.0.3/Ghidra/Processors')
cfg={'a':('AARCH64','AARCH64',[]),'r':('RISCV','riscv.lp64d',[]),'x':('x86','x86-64',['longMode=1','addrsize=2','opsize=1'])}
for name,key,data,want in [
 ('arm','a','200080d2010080d20000018bc0035fd6','register:4000:8 = 0x1'),
 ('x','x','b80100000083c003c3','register:0:8 = 0x4'),
 ('r','r','130510001305350067800000','register:2050:8 = 0x4'),
 ('diamond','a','600000b4200080d202000014400080d2c0035fd6','phi.8 0x1 0x2'),
 ('lohi','x','48b88877665544332211b4aab0bbc3','register:0:8 = 0x112233445566aabb'),
 ('loop','a','000080d200040091010400d1c1ffffb5c0035fd6','phi.8 0x0 %'),
 ('add','x','4889f8488d04c04801f0c3','mul.8 register:38:8 0x9'),
 ('cmov','x','480f44c1c3','phi.8 register:0:8 register:8:8'),
 ('bsr','x','480fbdc3c3','phi.8 0x3f %'),
 ('bsf','x','0fbcc3c3','phi.8 0x0 %'),
 ('zerobsr','x','48c7c300000000480fbdc3c3','register:0:8 = 0x3f'),
 ('pxor','x','660fefc066480f7ec1c3','register:8:8 = 0x0'),
 ('packedleft','x','48b8887766554433221166480f6ec0660f73f804660f73d80466480f7ec1c3','register:8:8 = 0x1122334455667788'),
 ('packedright','x','48b8887766554433221166480f6ec0660f73d80466480f7ec1c3','register:8:8 = 0x11223344'),
 ('unknown','a','00000094',None)]:
 d,l,flags=cfg[key]; sla=P/d/'data/languages'/(l+'.sla')
 raw=Path('build/raw-'+name);raw.write_bytes(bytes.fromhex(data))
 args=[sla,raw,'0']
 stock=sp.check_output(['build/gd/stock-judge',*args,'sweep',*flags])
 native=sp.check_output(['build/exsanguinate','sweep',*args,*flags])
 assert stock==native,(name,stock,native)
 result=sp.run(['build/exsanguinate','pcode-ssa',*args,*flags],text=True,capture_output=True)
 if want is None: assert result.returncode==1 and not result.stdout
 else: assert result.returncode==0 and (want if want.endswith('%') else want+'\n') in result.stdout
 print(name, len(stock.splitlines()), 'raw lines match and SSA check passed')
```

</details>

<details>
<summary>wide_check.py</summary>

```python
# build/wide_check.py
from pathlib import Path
import re,subprocess as sp,xml.etree.ElementTree as ET
root=Path('/Applications/ghidra_12.0.3/Ghidra')
sla=root/'Processors/x86/data/languages/x86-64.sla'
flags=['longMode=1','addrsize=2','opsize=1']
total=lines=0
for case in ['divopt','modulo']:
 fixture=root/'Features/Decompiler/src/decompile/datatests'/(case+'.xml')
 tree=ET.parse(fixture);chunk=tree.find('.//bytechunk')
 data=bytes.fromhex(chunk.text);base=int(chunk.get('offset'),0)
 stock=Path('build/measure/'+case+'.xml.text').read_text()
 syms=sorted((int(s.get('offset'),0)-base,s.get('name')) for s in tree.findall('.//symbol'))
 for j,(off,name) in enumerate(syms):
  raw=Path('build/raw-'+name);raw.write_bytes(data[off:syms[j+1][0] if j+1<len(syms) else len(data)])
  args=[sla,raw,'0']
  listing=sp.check_output(['build/gd/stock-judge',*args,'sweep',*flags],text=True)
  ret=re.search(r'^([0-9a-f]+) (\d+)\|RET\|',listing,re.M)
  raw.write_bytes(raw.read_bytes()[:int(ret[1],16)+int(ret[2])])
  listing=sp.check_output(['build/gd/stock-judge',*args,'sweep',*flags])
  assert listing==sp.check_output(['build/exsanguinate','sweep',*args,*flags])
  lines+=len(listing.splitlines())
  graph=sp.check_output(['build/exsanguinate','pcode-ssa',*args,*flags],text=True)
  part=stock.split('void '+name+'(')[1].split('}')[0]
  regs=['register:'+s+':8' for s in ['38','30','10','8']]
  params={p:(regs[k],int(t[-1]),'s' if t[0]=='i' else 'u') for k,(t,p) in enumerate(re.findall(r'(u?int[48]) \*(\w+)',part.split(')')[0]))}
  want=[];got=[];defs={}
  for p,index,op,value in re.findall(r'\*?(\w+)(?:\[(\d+)\])? = .*? ([%/&]) (\w+);',part):
   reg,w,sign=params[p]
   k={'%':'rem'+sign,'/':'div'+sign,'&':'and'}[op]
   want.append((reg,w*int(index or 0),f'{k}.{w}',int(value,0)))
  for line in graph.splitlines():
   if not line.startswith('  %'):continue
   id,_,op,*args=line.split();defs[id]=(op,args)
   if not op.startswith('store.'): continue
   addr,val=args;reg=addr;diff=0
   if addr.startswith('%'):
    add,(reg,imm)=defs[addr];assert add=='add.8';diff=int(imm,0)
   if reg=='register:20:8': continue
   k,(src,v)=defs[val];load,[p]=defs[src]
   assert p==addr and load=='load.'+op[-1] and k[-1]==op[-1]
   got.append((reg,diff,k,int(v,0)))
  assert got==want and got,(name,got,want)
  total+=len(got);print(name,len(got))
print(total,'typed updates match Ghidra and',lines,'raw lines identical')
```

</details>

<details>
<summary>fixture_check.py</summary>

```python
# build/fixture_check.py
import xml.etree.ElementTree as ET
from pathlib import Path
import subprocess as sp
import sys
root=Path('build/gd/datatests')
asm='.text\n'
c='#include <stdint.h>\n#include <string.h>\n#include <stdio.h>\n'
for case in ['divopt','modulo']:
 path=root/(case+'.xml')
 tree=ET.parse(path)
 chunk=tree.find('.//bytechunk')
 code=bytes.fromhex(chunk.text)
 base=int(chunk.get('offset'),0)
 symbols={int(s.get('offset'),0)-base:s.get('name') for s in tree.findall('.//symbol')}
 for i,b in enumerate(code):
  if i in symbols:
   name=symbols[i]
   asm+=f'.globl _ref_{name}\n_ref_{name}:\n'
   c+=f'extern void ref_{name}(void*'+(',void*'*3 if name=='remtest' else '')+');\n'
  asm+=f'.byte {b}\n'
 c+=sp.check_output([sys.argv[1],'datatest','trial',path],text=True)
c+='''
static uint64_t state=12357;
static uint64_t sample(void){state=state*6364136223846793005ull+1; return state;}
int main(void){
 uint64_t a[4][32],b[4][32];
 const uint64_t corner[]={0,1,-1,INT32_MIN,INT32_MAX,INT64_MIN,INT64_MAX,UINT32_MAX,UINT64_MAX,255,256,65535,65536};
 for(int n=0;n<10000;n++){
  for(int i=0;i<4;i++)for(int j=0;j<32;j++)a[i][j]=n<13?corner[n]:sample();
  memcpy(b,a,sizeof a);
  ref_divoptu(a[0]); divoptu(b[0]);
  ref_divopti(a[1]); divopti((int64_t*)b[1]);
  ref_modoptu(a[2]); modoptu(b[2]);
  ref_modopti(a[3]); modopti((int64_t*)b[3]);
  if(memcmp(a,b,sizeof a)){printf("division mismatch %d\\n",n);return 1;}
  for(int i=0;i<4;i++)for(int j=0;j<32;j++)a[i][j]=n<13?corner[n]:sample();
  memcpy(b,a,sizeof a);
  ref_remtest(a[0],a[1],a[2],a[3]);
  remtest((int64_t*)b[0],(int32_t*)b[1],b[2],(uint32_t*)b[3]);
  if(memcmp(a,b,sizeof a)){printf("modulo mismatch %d\\n",n);return 1;}
 }
 puts("50000 function calls, 1080000 element updates, all buffers equal");
}
'''
Path('build/fixture.s').write_text(asm)
Path('build/fixture.c').write_text(c)
sp.run(['clang','-arch','x86_64','-O2','-fno-strict-aliasing','-Werror','build/fixture.c','build/fixture.s','-o','build/fixture_rt'],check=True)
sp.run(['build/fixture_rt'],check=True)
```

</details>

<details>
<summary>string_check.py</summary>

```python
# build/string_check.py
import subprocess as sp, xml.etree.ElementTree as ET,re
from pathlib import Path
f=Path('/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests/heapstring.xml')
c=sp.check_output(['build/exsanguinate','datatest','trial',f],text=True)
out='#include <stdint.h>\n#include <string.h>\n'; asm='.text\n'
for name,x in [('fillin',0x100000),('overlap',0x1000a0),('fillin_wide',0x1000c5)]:
 code=bytes.fromhex(ET.parse(f).find(f'.//bytechunk[@offset="{hex(x)}"]').text)
 asm+=f'.globl _ref_{name}\n_ref_{name}:\n.byte '+','.join(map(str,code))+'\n'
 out+=f'extern void ref_{name}(void*);\n'+re.search(r'void '+name+r'\(.*?\n\}',c,re.S)[0]+'\n'
out+='''
int main(void){
 unsigned char a[512],b[512],*p,*q;
 for(int i=0;i<256;i++){
   memset(a,i,sizeof a); memcpy(b,a,sizeof a); p=a+i; q=b+i;
   ref_fillin(&p); fillin((uintptr_t)&q); if(memcmp(a,b,sizeof a)) return 1;
   ref_overlap(&p); overlap((uintptr_t)&q); if(memcmp(a,b,sizeof a)) return 2;
   ref_fillin_wide(&p); fillin_wide((uintptr_t)&q); if(memcmp(a,b,sizeof a)) return 3;
 }
}
'''
Path('build/heap.s').write_text(asm)
Path('build/heap.c').write_text(out)
sp.run(['clang','-arch','x86_64','-O2','-Werror','build/heap.c','build/heap.s','-o','build/heap'],check=True)
sp.run(['build/heap'],check=True)
print('768 heap string writes and guard buffers agree')
```

</details>

<details>
<summary>float_check.py</summary>

```python
# build/float_check.py
from pathlib import Path
import subprocess as sp,xml.etree.ElementTree as ET
fixture=Path('build/gd/datatests/floatconv.xml')
graph=sp.check_output(['build/exsanguinate','datatest','trial',fixture],text=True)
assert 'if (' not in graph and graph.count('(double)')==2
code={int(n.get('offset'),0):bytes.fromhex(n.text) for n in ET.parse(fixture).findall('.//bytechunk')}
asm='.text\n'
c='#include "../harness/decomp_rt.h"\n#include <stdint.h>\n#include <string.h>\n'
for fn,ty,addr,const,args in [('rand_calc','float',0x100000,0x1000a4,'uint32_t'),('rand_ulong','double',0x1000aa,0x100110,'uint64_t'),('ulconv_win','double',0x140020194,0x1400201d8,','.join(['uint64_t']*4))]:
 data=code[addr].ljust(const-addr,b'\0')+code[const]
 asm+=f'.globl _ref_{fn}\n_ref_{fn}:\n.byte '+','.join(map(str,data))+'\n'
 c+=f'extern {ty} ref_{fn}({args});\n'
 c+=f'static const _Alignas(8) unsigned char data_{const:x}[]={{'+','.join(map(str,code[const]))+'};\n'
c+=graph+'''
int main(void){
 uint64_t r=9;
 for(uint64_t i=0;i<100000;i++){
   r=r*6364136223846793005ull+1;
   uint64_t x=i<8192?i:i<16384?(1ull<<63)+i-12288:i<24576?-i+16384:r;
   float a=ref_rand_calc(x),b=rand_calc(x);
   double d=ref_rand_ulong(x),e=rand_ulong(x);
   double f=ref_ulconv_win(1,2,3,x),g=ulconv_win(1,2,3,x);
   if(memcmp(&a,&b,4)||memcmp(&d,&e,8)||memcmp(&f,&g,8))return 1;
 }
}
'''
Path('build/fcheck.s').write_text(asm)
Path('build/fcheck.c').write_text(c)
sp.run(['clang','-arch','x86_64','-O2','-fno-strict-aliasing','-Werror','build/fcheck.c','build/fcheck.s','-o','build/fcheck'],check=True)
sp.run(['build/fcheck'],check=True)
print('300000 original and recompiled floating results agree bit for bit')
```

</details>

<details>
<summary>array_check.py</summary>

```python
# build/array_check.py
from pathlib import Path
import subprocess as sp
for name,shape,rows,cols in [('twodim','[3][5]',3,5),('threedim','[100][200][10]',100,10),('condmulti','',0,0),('condconst','',0,0)]:
 stock=Path('build/measure/'+name+'.xml.text').read_text()
 native=sp.check_output(['build/exsanguinate','datatest','trial','build/gd/datatests/'+name+'.xml'],text=True)
 src='#include <stdint.h>\n#include <string.h>\ntypedef int32_t int4;\n'
 names=['array_access','myarray','globindex'] if shape else ['glob1','glob2','glob3','glob4','condconst_multi','condconst1','condconst_copy','condconst_conn']
 symbols='int4 myarray'+shape+',globindex;\n' if shape else 'int4 glob1,glob2,glob3,glob4;\n'
 for n in names:src+=f'#define {n} ref_{n}\n'
 src+=symbols+stock
 for n in names:src+=f'\n#undef {n}\n'
 src+=symbols+native+'\nint main(void){uint32_t r=1;\n'
 if shape:
  src+=f'''
   for(unsigned j=0;j<sizeof(myarray);j++) ((unsigned char*)myarray)[j]=(r=r*1664525+1013904223)>>24;
   memcpy(ref_myarray,myarray,sizeof myarray);
   for(int k=0;k<{rows};k++)for(int i=0;i<{cols};i++)for(int j=0;j<{cols};j++){{
     globindex=ref_globindex=k;
     if((uint32_t)ref_array_access(i,j)!=(uint32_t)array_access(i,j))return 1;
     if(memcmp(ref_myarray,myarray,sizeof myarray))return 2;
   }}
  '''
 else:
  src+='''
   for(int i=0;i<100000;i++){
    int4 a=i%4==0?0:i%4==1?10:(int4)(r=r*1664525+1013904223);
    int4 b=i%7==0?7:i%7==1?10:(int4)(r=r*1664525+1013904223);
    glob1=ref_glob1=r; glob2=ref_glob2=~r;glob3=ref_glob3=r; glob4=ref_glob4=~r;
  '''
  if name=='condmulti':src+='if((uint32_t)ref_condconst_multi(a,b)!=(uint32_t)condconst_multi(a,b))return 3;\n'
  else:
   ptr='p' if '*ptr,' in native else '(uintptr_t)p'
   src+=f'''
     int4 p[7]={{1,2,3,4,5,6,7}},q[7]; memcpy(q,p,sizeof p);
     condconst1({ptr},a,r,b); ref_condconst1(q,a,r,b);
     if(memcmp(p,q,sizeof p))return 4;
     condconst_copy(a);ref_condconst_copy(a);
     if((uint32_t)condconst_conn(a,b)!=(uint32_t)ref_condconst_conn(a,b))return 5;
   '''
  src+='if(glob1!=ref_glob1||glob2!=ref_glob2||glob3!=ref_glob3||glob4!=ref_glob4)return 6;}\n'
 src+='}\n'
 Path('build/globals.c').write_text(src)
 sp.run(['clang','-O2','-Werror','-fwrapv','build/globals.c','-o','build/globals'],check=True)
 sp.run(['build/globals'],check=True)
 print(name,rows*cols*cols if shape else 100000,'state comparisons passed')
```

</details>

<details>
<summary>logic_check.py</summary>

```python
# build/logic_check.py
from pathlib import Path
import subprocess as sp
import xml.etree.ElementTree as ET
path=Path('build/gd/datatests/orcompare.xml')
tree=ET.parse(path)
chunk=tree.find('.//bytechunk')
code=bytes.fromhex(chunk.text)
base=int(chunk.get('offset'),0)
symbols={int(s.get('offset'),0)-base:s.get('name') for s in tree.findall('.//symbol')}
stock=Path('build/measure/orcompare.xml.text').read_text()
native=sp.check_output(['build/exsanguinate','datatest','trial',path],text=True)
asm='.text\n'
src='''#include <stdint.h>
typedef int32_t int4;
typedef uint32_t uint4;
static uint32_t word;
#define data_101000 (&word)
#define iRam0000000000101000 word
#define comp2 stock2
#define comp3 stock3
'''+stock+'''
#undef comp2
#undef comp3
'''+native
vals=[0,1,7,0x80000000,0xffffffff]
test='''int main(void) {
 uint32_t values[]={0,1,10,20,100,200,300,0x80000000,0xffffffff};
 for (int i=0;i<9;i++)for(int j=0;j<9;j++)for(int k=0;k<9;k++){
    uint32_t a=values[i],b=values[j],c=values[k],x,y;
'''
for idx,v in enumerate(vals):
 for i,b in enumerate(code):
  if i in symbols:
   sym=f'original{idx}_{symbols[i]}'
   asm+=f'.globl _{sym}\n_{sym}:\n'
   src+=f'extern uint32_t {sym}(uint32_t,uint32_t'+(',uint32_t' if symbols[i]=='comp3' else '')+');\n'
  asm+=f'.byte {b}\n'
 asm+=f'.space {0x1000-len(code)}\n.long {v}\n'
 test+=f'''
    word={v}u;
    x=original{idx}_comp2(a,b);y=original{idx}_comp3(a,b,c);
    if(comp2(a,b)!=x||stock2(a,b)!=x||comp3(a,b,c)!=y||stock3(a,b,c)!=y)return 1;
 '''
Path('build/logic.s').write_text(asm)
Path('build/logic.c').write_text(src+test+'}}\n')
sp.run(['clang','-arch','x86_64','-O2','-Werror','build/logic.c','build/logic.s','-o','build/logic'],check=True)
sp.run(['build/logic'],check=True)
print('7290 original, native and Ghidra split flag returns agree')
```

</details>

<details>
<summary>stress.py</summary>

```python
# build/stress.py
from pathlib import Path
import subprocess as sp
import os,sys
sys.path.insert(0,'harness')
from build import private_store
work=Path('build/workspace')
tests=work/'apps/bw/rules_tests.blood'
src=tests.read_text()
assert src==Path('source/apps/bw/rules_tests.blood').read_text()
name='bw.rewritten mixed-width expressions agree with the IL interpreter'
env=dict(os.environ,BLOOD_DB=str(private_store()),BLOOD_OFFLINE='1',BLOOD_JOBS='2',BLOOD_NO_VERDICT_CACHE='1')
expanded=src.replace('for trial in 0u64..10000 {','for trial in 0u64..100000 {').replace('            let value = match k {','''            if rule_random(mut seed) % 4 == 0 {
                let t = a; a = b; b = t
            }
            let value = match k {''')
assert expanded!=src and expanded.count('let t = a; a = b; b = t')==1
try:
 tests.write_text(expanded)
 sp.run(['python3','-B','../../harness/slot.py','blood','--','blood-dev-head','test',name,'--engine','native'],cwd=work,env=env,check=True)
finally:
 tests.write_text(src)
```

</details>

<details>
<summary>base_check.py</summary>

```python
# build/base_check.py
from pathlib import Path
import os,subprocess as sp,sys,shutil
sys.path.insert(0,'harness')
from build import private_store,stage as prepare,DEFAULT_TREE
env=dict(os.environ,BLOOD_DB=str(private_store()),BLOOD_OFFLINE='1',BLOOD_JOBS='2',BLOOD_NO_VERDICT_CACHE='1')
compiler=Path(shutil.which('blood-dev-head')).resolve()
out=Path('build/base25').resolve()
stage=Path('build/workspace').resolve()
try:
 files=sp.check_output(['git','diff','--name-only','e3f670f','HEAD','--','source/'],text=True).splitlines()
 for name in files:
  p=stage/Path(name).relative_to('source')
  src=sp.run(['git','show','e3f670f:'+name],capture_output=True)
  if src.returncode==0:p.write_bytes(src.stdout)
  else:
   assert src.stderr.startswith(b'fatal: path') and b'not in' in src.stderr,src.stderr
   p.unlink()
 sp.run(['python3','-B',str(Path('harness/slot.py').resolve()),'blood','--',compiler,'build','sang.main','--release','-o',out],cwd=stage,env=env,check=True)
finally:
 prepare(DEFAULT_TREE,stage)
D='/Applications/ghidra_12.0.3/Ghidra/Features/Decompiler/src/decompile/datatests'
log=sp.check_output(['python3','-B','harness/decompiler_native_check.py',out,'--fixtures',D])
print(log.splitlines()[-1])
Path('build/before25').write_bytes(log)
if Path('build/before').is_file():
 assert log==Path('build/before').read_bytes()
if not Path('build/baseline').is_file():
 raise SystemExit(0)
count=0
for f in sorted(Path('build/rt').glob('*_*.dylib')):
 for cmd in ['functions','sigs','decomp']:
  assert sp.check_output([out,cmd,f])==sp.check_output(['build/baseline',cmd,f]),(f,cmd)
  count+=1
print(count,'baseline roundtrip inputs identical across compiler builds')
assert count==96
```

</details>

<details>
<summary>deltas.py</summary>

```python
# build/deltas.py
import re,subprocess as sp,json
from pathlib import Path
def checks(binary):
 passed=set()
 for case in re.findall(r'^([a-z_0-9]+\.xml):',Path('build/after').read_text(),re.M):
  path='build/gd/datatests/'+case
  r=sp.run([binary,'datatest','trial',path],capture_output=True)
  if r.returncode:
   assert r.returncode==2 and b'InvalidSpec' in r.stderr
   continue
  Path('build/delta.c').write_bytes(r.stdout)
  m=sp.run([binary,'datatest','check',path,'build/delta.c'],capture_output=True)
  for i,row in enumerate(json.loads(m.stdout)['checks']):
   if row['status']=='pass':passed.add((case,i))
 return passed
old,new=map(checks,['build/base25','build/exsanguinate'])
print('before',len(old),'after',len(new),'gained',len(new-old),'lost',sorted(old-new))
assert len(old)==59 and old<=new
```

</details>

<details>
<summary>signed_check.py</summary>

```python
# build/signed_check.py
from pathlib import Path
import sys,re,subprocess,random,struct
ds=[2,3,4,5,6,7,8,9,10,13,17,19,31,37,41,53,60,81,89,91,93,95,97,99,101,103,107,111,112,115,119,121,123,125,127,128,137,257,1000,1009,65537]
p=Path('build')
def run(args,**kw):
 return subprocess.run(args,check=True,capture_output=True,**kw).stdout
rng=random.Random(34)
xs=[0,1,2,3,-1,-2,-3,2**31-1,-2**31,2**63-1,-2**63]+[rng.getrandbits(64) for _ in range(2048)]
for d in ds:
 for b in [31,32,63,64]:
  for i in [-1,0,1]:
   v=2**b//d*d+i
   xs.extend([v,-v])
data=b''.join(struct.pack('<Q',x%(1<<64)) for x in xs)
for arch in ['arm64','x86_64']:
 for w in [32,64]:
  funcs=[(f'fn_{o}_{d}',op,d) for d in ds for o,op in [('q','/'),('r','%')]]
  (p/'signed.c').write_text('#include <stdint.h>\n'+''.join(f'int{w}_t {name}(int{w}_t a) {{return a {op} {d};}}\n' for name,op,d in funcs))
  run(['clang','-O2','-arch',arch,'-dynamiclib',p/'signed.c','-o',p/'signed.dylib'])
  c=run([sys.argv[1],'decomp',p/'signed.dylib']).decode()
  (p/f'signed-{arch}-{w}.c').write_text(c)
  (p/'signed-recompiled.c').write_text('#include "decomp_rt.h"\n#include <stdio.h>\n'+c+'\nint main(){uint64_t a;while(fread(&a,8,1,stdin)){uint64_t v[]={'+','.join(name+'(a)' for name,_,_ in funcs)+'};fwrite(v,sizeof(v),1,stdout);}}')
  subprocess.run(['clang','-Iharness','-O2','-fwrapv',p/'signed-recompiled.c','-o',p/'signed-test'],check=True)
  out=run([p/'signed-test'],input=data)
  assert len(out)==8*len(funcs)*len(xs)
  bad={}
  for x,row in zip(xs,struct.iter_unpack('<'+'Q'*len(funcs),out)):
   x=(x+2**(w-1))%2**w-2**(w-1)
   for (name,op,d),result in zip(funcs,row):
    q=abs(x)//d*(-1 if x<0 else 1); want=q if op=='/' else x-q*d
    if (result-want)%2**w: bad.setdefault(name,(x,result,want))
  print(arch,w,len(xs)*len(funcs),'returns',c.count(' / '),'quotients',c.count(' % '),'remainders','bad',bad,flush=True)
  assert not bad
```

</details>

<details>
<summary>compare.py</summary>

```python
# build/compare.py
from pathlib import Path
import re
from collections import Counter
m=Path('build/measure')
checks=Counter()
names=re.findall(r'^([a-z_0-9]+\.xml):',Path('build/after').read_text(),re.M)
for n in names:checks.update((m/(n+'.expected')).read_text().splitlines())
print('C++ reference',len(names),checks)
for f in ['divopt','modulo']:
 def rows(path):
  return [x.strip() for x in path.read_text().splitlines() if ' = ' in x]
 a,b=rows(m/(f+'.xml.text')),rows(m/(f+'.c'))
 print(f,len(a),len(b),sum(i==j for i,j in zip(a,b)))
 assert a==b
for f in ['orig64.dylib_decompiled.c','native64.c']:
 text=(m/f).read_text()
 names=set(re.findall(r'\b_?(fn_[qr]_\d+)\(',text))
 direct=Counter()
 for name,kind,d,expr in re.findall(r'\b_?(fn_([qr])_(\d+))\([^)]*\)\s*\{([^}]+)\}',text):
  match=re.search(r'return\s+(?:param_1|a1)\s*([/%])\s*(?:\(int64_t\))?(0x[0-9a-f]+|[0-9]+)(?:ull)?;',expr)
  if not match:continue
  assert match[1]==('/' if kind=='q' else '%') and int(match[2],0)==int(d)
  direct[kind]+=1
 print(f,len(names),direct)
import subprocess as sp,ctypes as ct,random
cc='#include <stdint.h>\ntypedef unsigned long ulong;\n#define SUB168(x,b) ((int64_t)(((__int128)(x)) >> ((b)*8)))\n#define SEXT816(x) ((__int128)(int64_t)(x))\n'
cc+=(m/'orig64.dylib_decompiled.c').read_text()+(m/'native64.c').read_text()
(m/'both.c').write_text(cc)
sp.run(['clang','-O2','-arch','arm64','-fwrapv','-dynamiclib',m/'both.c','-o',m/'both.dylib'],check=True)
both=ct.CDLL(str((m/'both.dylib').resolve()))
orig=ct.CDLL(str(Path('build/orig64.dylib').resolve()))
rng=random.Random(9876);n=0
values=[0,1,-1,2,-2,2**63-1,-2**63]+[rng.getrandbits(64) for i in range(4096)]
assert len(names)==82
for name in sorted(names):
 funcs=[getattr(orig,name),getattr(both,name),getattr(both,'_'+name)]
 for f in funcs:f.argtypes=[ct.c_int64];f.restype=ct.c_int64
 for x in values:
  got=[f(x) for f in funcs]
  assert got[0]==got[1]==got[2],(name,x,got)
  n+=1
print(n,'original, native and Ghidra returns equal')
```

</details>
