// slajudge: decodes raw bytes with Ghidra's own SLEIGH engine and prints text and p-code, one instruction after another.
// slajudge FILE.sla CODE BASE sweep|time [NAME=VALUE ...]     links against the objects made by ghidra_engine.sh
#include "loadimage.hh"
#include "sleigh.hh"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
using namespace ghidra;

struct Raw : public LoadImage {
  std::string data; uintb base;
  Raw(void) : LoadImage("raw") {}
  void loadFill(uint1 *p,int4 n,const Address &a) {
    uintb off = a.getOffset() - base;
    for(int4 i=0;i<n;++i) p[i] = (off + i < data.size()) ? (uint1)data[off+i] : 0;
  }
  string getArchType(void) const { return "raw"; }
  void adjustVma(long) {}
};
static bool quiet = false;
static uint8 check = 0, ops = 0;
static std::string out;
static void put(const char *s,size_t n) { out.append(s,n); if (out.size() > (1u<<20)) { fwrite(out.data(),1,out.size(),stdout); out.clear(); } }
static void mix(uint8 v) { check = (check ^ v) * 0x100000001b3ull; }
static std::string lead;   // address and length, printed once the text is known to work
struct Text : public AssemblyEmit {
  void dump(const Address &a,const string &m,const string &b) {
    if (quiet) { for(char c : m) mix((uint1)c); for(char c : b) mix((uint1)c); return; }
    put(lead.data(),lead.size()); put("|",1); put(m.data(),m.size()); put("|",1); put(b.data(),b.size()); put("\n",1);
  }
};
struct Ops : public PcodeEmit {
  static void vn(const VarnodeData &v,bool isSpace) {
    char t[64];
    if (isSpace) { const string &n(((AddrSpace *)(uintp)v.offset)->getName()); put(" <",2); put(n.data(),n.size()); put(">",1); return; }
    const string &n(v.space->getName()); put(" ",1); put(n.data(),n.size());
    int k = snprintf(t,sizeof t,":%llx:%x",(unsigned long long)v.offset,v.size); put(t,k);
  }
  void dump(const Address &a,OpCode opc,VarnodeData *o,VarnodeData *v,int4 n) {
    ops += 1;
    bool mem = opc == CPUI_LOAD || opc == CPUI_STORE;
    if (quiet) {
      mix(opc); if (o) { mix(o->space->getIndex()); mix(o->offset); mix(o->size); }
      for(int4 i=0;i<n;++i) { mix(v[i].space->getIndex()); mix(mem && i==0 ? ((AddrSpace *)(uintp)v[i].offset)->getIndex() : v[i].offset); mix(v[i].size); }
      return;
    }
    char t[16]; int k = snprintf(t,sizeof t," %d",(int)opc); put(t,k);
    if (o) vn(*o,false); else put(" -",2);
    for(int4 i=0;i<n;++i) vn(v[i],mem && i==0);
    put("\n",1);
  }
};

int main(int argc,char **argv) {
  if (argc < 5) { fprintf(stderr,"usage: slajudge FILE.sla CODE BASE sweep|time [NAME=VALUE ...]\n"); return 2; }
  quiet = !strcmp(argv[4],"time");
  AttributeId::initialize(); ElementId::initialize();
  Raw raw; { std::ifstream f(argv[2],std::ios::binary); std::stringstream b; b << f.rdbuf(); raw.data = b.str(); }
  raw.base = strtoull(argv[3],0,0);
  ContextInternal ctx; Sleigh tr(&raw,&ctx);
  auto t0 = std::chrono::steady_clock::now();
  try {
    DocumentStorage store; std::istringstream s(std::string("<sleigh>") + argv[1] + "</sleigh>");
    store.registerTag(store.parseDocument(s)->getRoot());
    tr.initialize(store);
    for(int i=5;i<argc;++i) { std::string a(argv[i]); size_t k = a.find('='); ctx.setVariableDefault(a.substr(0,k),(uintm)strtoull(a.c_str()+k+1,0,0)); }
  } catch(LowlevelError &e) { fprintf(stderr,"slajudge: %s\n",e.explain.c_str()); return 1; }
  auto t1 = std::chrono::steady_clock::now();
  Text text; Ops emit; uintb at = 0; uint8 good = 0; int4 step = tr.getAlignment(); if (step < 1) step = 1;
  while(at < raw.data.size()) {
    Address a(tr.getDefaultCodeSpace(),raw.base + at);
    char t[64]; int4 len = 0;
    try {
      len = tr.instructionLength(a);
      if (!quiet) { int k = snprintf(t,sizeof t,"%llx %d",(unsigned long long)(raw.base+at),len); lead.assign(t,k); }
      tr.printAssembly(text,a);
      good += 1; mix(len);
      try { tr.oneInstruction(emit,a); }
      catch(UnimplError &) { if (quiet) mix(1); else put(" unimpl\n",8); }
      catch(BadDataError &) { if (quiet) mix(2); else put(" bad\n",5); }
      catch(LowlevelError &) { if (quiet) mix(3); else put(" error\n",7); }
    }
    catch(LowlevelError &) { if (quiet) mix(4); else { int k = snprintf(t,sizeof t,"%llx bad\n",(unsigned long long)(raw.base+at)); put(t,k); } len = 0; }
    at += len > 0 ? len : step;
  }
  fwrite(out.data(),1,out.size(),stdout);
  auto t2 = std::chrono::steady_clock::now();
  if (quiet) printf("load %.4f decode %.4f instructions %llu ops %llu check %016llx\n",std::chrono::duration<double>(t1-t0).count(),
    std::chrono::duration<double>(t2-t1).count(),(unsigned long long)good,(unsigned long long)ops,(unsigned long long)check);
  return 0;
}
