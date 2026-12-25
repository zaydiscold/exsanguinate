"""lift_rows.py: writes the rows of lift_tests.blood. Every expected value comes from Unicorn, none from bw."""
import subprocess,re,sys
from unicorn import *; from unicorn.arm64_const import *; from unicorn.x86_const import *
MC='/opt/homebrew/opt/llvm/bin/llvm-mc'
A='''add x0, x1, x2|adds x0, x1, x2|subs w0, w1, w2|sbcs x0, x1, x2|adcs w0, w1, w2|and x0, x1, #0xff00|bics x0, x1, x2, lsl #3|orn w0, w1, w2, ror #7|eon x0, x1, x2|madd x0, x1, x2, x0|msub w0, w1, w2, w0|smulh x0, x1, x2|umulh x0, x1, x2|smull x0, w1, w2|umsubl x0, w1, w2, x0|sdiv x0, x1, x2|udiv w0, w1, w2|lslv x0, x1, x2|asrv w0, w1, w2|rorv x0, x1, x2|ubfx x0, x1, #5, #20|sbfiz x0, x1, #9, #13|bfi x0, x1, #12, #8|bfxil w0, w1, #4, #9|extr x0, x1, x2, #17|clz x0, x1|cls w0, w1|rbit x0, x1|rev x0, x1|rev16 w0, w1|rev32 x0, x1|csel x0, x1, x2, hi|csinc w0, w1, w2, lt|csneg x0, x1, x2, vs|ccmp x1, x2, #5, ne|ccmn w1, #7, #10, cs|movk x0, #0x1234, lsl #32|movn w0, #0x55|add x0, x1, w2, sxth #2|sub x0, x1, w2, uxtb|crc32cx w0, w1, x2|tst w1, w2'''.split('|')
X='''add rax, rcx|adc eax, ecx|sub ax, cx|sbb al, cl|cmp rax, rcx|and rax, rcx|or al, cl|xor ax, cx|neg rax|not ecx|inc eax|dec al|imul rax, rcx|imul eax, ecx, 77|lea rax, [rcx + 4*rdx + 9]|shl rax, 7|shr eax, 3|sar ax, 5|rol rax, 13|ror eax, 9|rcl eax, 1|rcr rax, 1|shld rax, rcx, 11|shrd eax, ecx, 5|bt rax, 17|bts eax, 3|btr rax, 40|btc eax, 31|bsf rax, rcx|bsr eax, ecx|popcnt rax, rcx|bswap rax|movzx eax, cl|movsx rax, cx|movsxd rax, ecx|cdqe|xchg rax, rcx|xadd rax, rcx|cmpxchg rcx, rdx|setg al|cmovle rax, rcx|cmovb eax, ecx|test eax, ecx|cbw|andn rax, rcx, rdx|blsr eax, ecx|tzcnt rax, rcx|lzcnt eax, ecx'''.split('|')
def asm(t,lines):
    r=subprocess.run([MC,'-triple='+t,'-show-encoding']+(['-mattr=+crc'] if 'arm' in t else ['-x86-asm-syntax=intel','-mattr=+bmi,+lzcnt,+popcnt']),input='\n'.join(lines),capture_output=True,text=True)
    e=[bytes(int(x,16) for x in m.split(',')) for m in re.findall(r'encoding: \[([^\]]*)\]',r.stdout)]; assert len(e)==len(lines),r.stderr; return e
V=[(0x0123456789abcdef,0xfedcba9876543210,0x8000000000000025,0b0101),(0xffffffffffffffff,3,0x7fffffff80000001,0b1010)]
undef={'imul':0b10011,'shl':0b1000,'shr':0b1000,'sar':0b1000,'rol':0b1000,'ror':0b1000,'shld':0b1000,'shrd':0b1000,'bt':0b11001,'bts':0b11001,'btr':0b11001,'btc':0b11001,'bsf':0b11101,'bsr':0b11101,'andn':0b10000,'blsr':0b10000,'tzcnt':0b11001,'lzcnt':0b11001}
def go(arm,code,v):
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM) if arm else Uc(UC_ARCH_X86,UC_MODE_64)
    if arm:
        u.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    u.mem_map(0x1000,0x1000); u.mem_write(0x1000,code)
    regs=[UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2] if arm else [UC_X86_REG_RAX,UC_X86_REG_RCX,UC_X86_REG_RDX]
    for r,x in zip(regs,v): u.reg_write(r,x)
    n,z,c,o=[(v[3]>>i)&1 for i in range(4)]
    if arm: u.reg_write(UC_ARM64_REG_NZCV,n<<31|z<<30|c<<29|o<<28)
    else: u.reg_write(UC_X86_REG_EFLAGS,2|n<<7|z<<6|c|o<<11)
    u.emu_start(0x1000,0x1000+len(code),count=1)
    f=u.reg_read(UC_ARM64_REG_NZCV if arm else UC_X86_REG_EFLAGS)
    fl=(f>>31&1|(f>>30&1)<<1|(f>>29&1)<<2|(f>>28&1)<<3) if arm else (f>>7&1|(f>>6&1)<<1|(f&1)<<2|(f>>11&1)<<3|(f>>2&1)<<4)
    return u.reg_read(regs[0]),u.reg_read(regs[1]),fl
for name,arm,t,lines in(('A64',1,'arm64-apple-macos',A),('X64',0,'x86_64-apple-macos',X)):
    print('---',name)
    for l,c in zip(lines,asm(t,lines)):
        for i,v in enumerate(V):
            a,b,f=go(arm,c,v); print('        ("%s", "%s", %d, 0x%x, 0x%x, %d, %d),'%(c.hex(),l,i,a,b,f,0 if arm else undef.get(l.split()[0],0)))
