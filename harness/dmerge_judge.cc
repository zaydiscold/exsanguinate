// Ghidra action.cc, variable.cc and merge.cc. Snapshot the live objects around apply().
#include "coreaction.hh"
#include "funcdata.hh"
#include "libdecomp.hh"
#include <memory>
#include <sstream>
#include <map>
#include <random>
#define main decomp_console_main
#include "consolemain.cc"
#undef main

using namespace ghidra;
using namespace std;
namespace dm {
const unsigned nil = ~0U;
const vector<string> stages = {"pipeline","assignhigh","mergerequired","markexplicit","markimplied",
    "mergemultientry","mergecopy","dominantcopy","markindirectonly","mergeadjacent","mergetype","hideshadow","copymarker",
    "mapglobals","namevars","restructure_varnode"};
template<class T> unsigned indexOf(map<T*,unsigned>& ids,T* p) {
  if (!p) return nil;
  return ids.emplace(p,ids.size()).first->second;
}
struct Snapshot {
  map<Varnode*,unsigned> vs;
  map<const PcodeOp*,unsigned> os;
  map<Datatype*,unsigned> ts;
  map<Symbol*,unsigned> syms;
  map<SymbolEntry*,unsigned> entries;
  map<VariableGroup*,unsigned> groups;
  unsigned var(Varnode *v) { return indexOf(vs,v); }
  unsigned op(const PcodeOp *p) {
    if ((uintptr_t)p <= 2) return nil-(uintptr_t)p;
    return indexOf(os,p);
  }
  unsigned type(Datatype *t) { return indexOf(ts,t); }
  vector<Varnode*> vars(Funcdata &fd) {
    vector<Varnode*> all(fd.beginLoc(),fd.endLoc());
    sort(all.begin(),all.end(),[](Varnode *a,Varnode *b){ return a->getCreateIndex()<b->getCreateIndex(); });
    for(auto v:all) var(v);
    return all;
  }
  void read(Funcdata &fd,unsigned stage,ostream &s) {
    auto arch=fd.getArch();
    const auto &cfg=fd.getBasicBlocks();
    auto all=vars(fd);
    vector<PcodeOp*> ops(fd.beginOpAlive(),fd.endOpAlive());
    for(auto p:ops) op(p);
    s<<stage<<' '<<arch->getDefaultCodeSpace()->getIndex()<<' '<<arch->getUniqueSpace()->getIndex()
     <<' '<<fd.vbank.uniqid<<' '<<fd.obank.getUniqId()<<' '<<arch->translate->isBigEndian()
     <<' '<<arch->max_implied_ref<<' '<<arch->max_term_duplication<<' '<<cfg.getSize();
    for(int i=0;i<cfg.getSize();++i) {
      auto b=static_cast<BlockBasic*>(cfg.getBlock(i));
      s<<' '<<b->getStart().getOffset()<<' '<<b->getStop().getOffset()<<' '<<(b->getImmedDom()?b->getImmedDom()->getIndex():nil)
       <<' '<<b->sizeIn();
      for(int j=0;j<b->sizeIn();++j) s<<' '<<b->getIn(j)->getIndex();
      s<<' '<<distance(b->beginOp(),b->endOp());
      for(auto i=b->beginOp();i!=b->endOp();++i) s<<' '<<op(*i);
    }
    s<<' '<<all.size();
    for(auto v:all) {
      auto e=v->getSymbolEntry();
      auto sym=e?e->getSymbol():nullptr;
      bool iop=v->getSpace()->getType()==IPTR_IOP;
      s<<' '<<(iop?nil-1:v->getSpace()->getIndex())<<' '<<(iop?op(PcodeOp::getOpFromConst(v->getAddr())):v->getOffset())
       <<' '<<v->getSize()<<' '<<v->getFlags()<<' '<<type(v->getType())<<' '<<indexOf(entries,e)
       <<' '<<indexOf(syms,sym)<<' '<<(sym && sym->isIsolated())
       <<' '<<(sym && (sym->getType()->getMetatype()==TYPE_STRUCT || sym->getType()->getMetatype()==TYPE_UNION))
       <<' '<<unsigned(!sym || e->isDynamic() || sym->getCategory()==Symbol::equate ||
             (sym->getType()->getSize()==v->getSize() && e->getAddr()==v->getAddr() && !e->isPiece()) ?
             -1 : v->getAddr().overlapJoin(0,e->getAddr(),sym->getType()->getSize())+e->getOffset())<<' '<<distance(v->beginDescend(),v->endDescend());
      for(auto i=v->beginDescend();i!=v->endDescend();++i) s<<' '<<op(*i);
    }
    s<<' '<<ops.size();
    for(auto p:ops) {
      s<<' '<<p->getAddr().getOffset()<<' '<<p->getTime()<<' '<<int(p->code())<<' '<<p->flags<<' '<<p->addlflags
       <<' '<<var(p->getOut())<<' '<<p->numInput();
      for(int i=0;i<p->numInput();++i) s<<' '<<var(p->getIn(i));
      s<<' '<<type(p->code()==CPUI_COPY && p->getIn(0)->getType()->getMetatype()==TYPE_PARTIALUNION ?
          p->getIn(0)->getTypeReadFacing(p) : nullptr)
       <<' '<<type(p->getOut() && p->getOut()->getType()->getMetatype()==TYPE_PARTIALUNION ?
          p->getOut()->getTypeDefFacing() : nullptr);
      if ((stage==9 || stage==0) && p->getOut() && !p->isCall()) {
        s<<' '<<type(p->outputTypeLocal());
        for(int i=0;i<p->numInput();++i) s<<' '<<type(p->inputTypeLocal(i));
      }
    }
    s<<' '<<fd.numCalls();
    for(int i=0;i<fd.numCalls();++i) s<<' '<<op(fd.getCallSpecs(i)->getOp());
    vector<const LoadGuard*> guards;
    for(auto &g:fd.getStoreGuards()) if(g.isValid(CPUI_STORE)) guards.push_back(&g);
    s<<' '<<guards.size();
    for(auto g:guards) s<<' '<<op(g->getOp())<<' '<<arch->getStackSpace()->getIndex()<<' '<<g->getMinimum()<<' '<<g->getMaximum();
    auto &merge=fd.getMerge();
    s<<' '<<merge.copyTrims.size();
    for(auto p:merge.copyTrims) s<<' '<<op(p);
    vector<PcodeOp*> roots;
    for(auto p:merge.protoPartial) if(!p->isDead()) roots.push_back(p);
    s<<' '<<roots.size();
    for(auto p:roots) s<<' '<<op(p);
    vector<HighVariable*> highs;
    if(fd.isHighOn()) for(auto v:all) if(!v->isAnnotation() && v->getHigh()->getInstance(0)==v) highs.push_back(v->getHigh());
    s<<' '<<highs.size();
    for(auto h:highs) {
      s<<' '<<h->numInstances()<<' '<<h->getNumMergeClasses()<<' '<<indexOf(syms,h->getSymbol())
       <<' '<<unsigned(h->getSymbolOffset())<<' '<<(h->getSymbol() && h->getSymbol()->isIsolated())
       <<' '<<indexOf(groups,h->piece?h->piece->group:nullptr)<<' '<<(h->piece?h->piece->getOffset():0);
      for(int i=0;i<h->numInstances();++i) s<<' '<<var(h->getInstance(i))<<' '<<h->getInstance(i)->getMergeGroup();
    }
    for(auto h:highs) {
      bool dirty=(h->highflags & HighVariable::coverdirty)!=0;
      const Cover &cover=h->internalCover;
      s<<' '<<(dirty?nil:unsigned(distance(cover.begin(),cover.end())));
      if(!dirty) for(auto i=cover.begin();i!=cover.end();++i)
        s<<' '<<i->first<<' '<<op(i->second.getStart())<<' '<<op(i->second.getStop());
    }
    vector<vector<Varnode*>> multi;
    if(stage==5) {
      auto scope=fd.getScopeLocal();
      for(auto it=scope->beginMultiEntry();it!=scope->endMultiEntry();++it) {
        multi.emplace_back();
        for(int j=0;j<(*it)->numEntries();++j) {
          auto e=(*it)->getMapEntry(j);
          if(e->getSize()==(*it)->getType()->getSize()) fd.findLinkedVarnodes(e,multi.back());
        }
      }
    }
    s<<' '<<multi.size();
    for(auto &list:multi) { s<<' '<<list.size(); for(auto v:list) s<<' '<<var(v); }
    vector<Datatype*> types;
    for(auto &t:ts) if(t.first) types.push_back(t.first);
    stable_sort(types.begin(),types.end(),[](Datatype *a,Datatype *b){return a->typeOrderBool(*b)<0;});
    s<<' '<<types.size();
    int rank=0;
    Datatype *last=nullptr;
    for(auto t:types) {
      if(last && t->typeOrderBool(*last)!=0) ++rank;
      s<<' '<<type(t)<<' '<<rank<<' '<<type(t->hasStripped()?t->getStripped():t)<<' '<<t->isEnumType()<<' '<<(t->getMetatype()==TYPE_PARTIALUNION || t->getMetatype()==TYPE_PARTIALSTRUCT);
      last=t;
    }
  }
  void dump(Funcdata &fd,ostream &s) {
    auto all=vars(fd);
    vector<PcodeOp*> added;
    for(auto it=fd.beginOpAlive();it!=fd.endOpAlive();++it) if(!os.count(*it)) added.push_back(*it);
    sort(added.begin(),added.end(),[](PcodeOp *a,PcodeOp *b){return a->getTime()<b->getTime();});
    for(auto p:added) op(p);
    for(auto v:all) {
      if(v->isAnnotation()) continue;
      auto h=v->getHigh();
      s<<" V"<<var(v)<<'.'<<(v->getFlags()&(Varnode::explict|Varnode::implied|Varnode::indirectonly|Varnode::proto_partial));
      if(h->getInstance(0)!=v) continue;
      h->updateCover();
      s<<" H"<<var(h->getNameRepresentative())<<'.'<<var(h->getTypeRepresentative())<<'.'<<type(h->getType());
      for(int i=0;i<h->numInstances();++i) s<<','<<var(h->getInstance(i))<<'.'<<h->getInstance(i)->getMergeGroup();
      const auto &c=h->getCover();
      for(auto it=c.begin();it!=c.end();++it) s<<'/'<<it->first<<'.'<<op(it->second.getStart())<<'.'<<op(it->second.getStop());
      if(h->piece) s<<'+'<<h->piece->getOffset()<<'.'<<h->piece->group->getSize();
    }
    const auto &cfg=fd.getBasicBlocks();
    for(int i=0;i<cfg.getSize();++i) {
      auto b=static_cast<BlockBasic*>(cfg.getBlock(i));
      s<<" B"<<i;
      for(auto it=b->beginOp();it!=b->endOp();++it) {
        auto p=*it;
        s<<" O"<<op(p)<<'.'<<p->getAddr().getOffset()<<'.'<<int(p->code())<<'.'<<bool(p->flags & PcodeOp::nonprinting)<<'.'<<var(p->getOut());
        if(p->getOut()) s<<'.'<<p->getOut()->getSpace()->getIndex()<<'.'<<p->getOut()->getOffset()<<'.'<<p->getOut()->getSize();
        for(int j=0;j<p->numInput();++j) s<<','<<var(p->getIn(j));
      }
    }
  }
};
bool tracing=false;
Snapshot snap;
ostringstream record;
int stage(const string &name) {
  auto it=find(stages.begin(),stages.end(),name);
  return it==stages.end() ? -1 : it-stages.begin();
}
void before(Funcdata &fd,int n) {
  snap=Snapshot();
  record.str("");
  snap.read(fd,n,record);
}
void after(Funcdata &fd) {
  record<<"|";
  snap.dump(fd,record);
  cout<<"\nDM "<<record.str()<<"\n";
}
void hook(Funcdata &fd,const string &name,bool begin) {
  if(!tracing) return;
  int n=stage(name);
  if(n<=0 || n>12) return;
  if(begin) before(fd,n); else after(fd);
}
void generated(Funcdata &fd,unsigned seed,int only) {
  mt19937 rng(seed);
  auto arch=fd.getArch();
  auto ram=arch->getDefaultCodeSpace();
  auto stack=arch->getStackSpace();
  auto &cfg=const_cast<BlockGraph&>(fd.getBasicBlocks());
  unsigned mode=seed%10;
  bool diamond=mode==3 || mode==4 || mode==8;
  vector<BlockBasic*> blocks;
  for(int i=0;i<(diamond?4:1);++i) {
    auto b=cfg.newBlockBasic(&fd);
    fd.setBasicBlockRange(b,Address(ram,i*256),Address(ram,i*256+255));
    blocks.push_back(b);
  }
  cfg.setStartBlock(blocks[0]);
  if(diamond) for(int i:{1,2}) { cfg.addEdge(blocks[0],blocks[i]);cfg.addEdge(blocks[i],blocks[3]); }
  vector<FlowBlock*> roots;
  cfg.structureLoops(roots);
  cfg.calcForwardDominator(roots);
  fd.opHeritage();
  int size=1<<(rng()%3);
  auto off=uintb(0)-64-uintb(rng()%128)*8;
  auto input=[&](int n) {
    auto v=fd.setInputVarnode(fd.newVarnode(size,Address(arch->getUniqueSpace(),n*16)));
    if(rng()%2) v->setFlags(Varnode::directwrite);
    return v;
  };
  auto x=input(1),y=input(2);
  int time=0;
  auto make=[&](int b,OpCode code,vector<Varnode*> args,int width,int delta)->Varnode* {
    auto p=fd.newOp(args.size(),Address(ram,b*256+(++time)*4));
    fd.opSetOpcode(p,code);
    for(int i=0;i<args.size();++i) fd.opSetInput(p,args[i],i);
    Varnode *v=nullptr;
    if(width) {
      if(delta<0) v=fd.newUniqueOut(width,p);
      else {
        v=fd.newVarnodeOut(width,Address(stack,off+delta),p);
        v->setFlags(Varnode::addrtied);
      }
    }
    fd.opInsertEnd(p,blocks[b]);
    return v;
  };
  auto c=[&](){return fd.newConstant(size,rng()&calc_mask(size));};
  auto a=make(0,CPUI_INT_ADD,{x,c()},size,mode<3||mode==5?0:-1);
  for(unsigned i=0,n=rng()%4;i<n;++i) a=make(0,CPUI_INT_XOR,{a,c()},size,-1);
  Varnode *z=nullptr;
  if(diamond) {
    auto l=make(1,mode==8?CPUI_COPY:CPUI_INT_ADD,mode==8?vector<Varnode*>{a}:vector<Varnode*>{a,c()},size,mode==4?0:-1);
    auto r=make(2,CPUI_INT_ADD,{y,c()},size,mode==4?size:-1);
    auto p=blocks[3]->getIn(0)==blocks[1]?vector<Varnode*>{l,r}:vector<Varnode*>{r,l};
    if(mode==3) p[0]=a;
    z=make(3,CPUI_MULTIEQUAL,p,size,-1);
    z=make(3,CPUI_INT_ADD,{z,a},size,-1);
  } else if(mode==2 || mode==6) {
    auto pair=make(0,CPUI_PIECE,{a,y},size*2,mode==2?0:-1);
    if(mode==6) {
      a->setProtoPartial();y->setProtoPartial();
      pair->getDef()->addlflags |= PcodeOp::concat_root;
      fd.getMerge().registerProtoPartialRoot(pair);
    }
    z=make(0,CPUI_SUBPIECE,{pair,fd.newConstant(4,size)},size,mode==2?size:-1);
  } else if(mode==5 || mode==7) {
    auto ptr=fd.newConstant(8,rng()%256);
    auto space=fd.newVarnodeSpace(ram);
    auto read=make(0,CPUI_LOAD,{space,ptr},size,-1);
    if(mode==5) {
      auto call=fd.newOp(1,Address(ram,++time*4));
      fd.opSetOpcode(call,CPUI_CALL);
      fd.opSetInput(call,fd.newCodeRef(Address(ram,1024)),0);
      fd.opInsertEnd(call,blocks[0]);
      fd.qlst.push_back(new FuncCallSpecs(call));
    } else make(0,CPUI_STORE,{fd.newVarnodeSpace(ram),fd.newConstant(8,ptr->getOffset()),y},0,-1);
    auto b=make(0,CPUI_COPY,{read},size,mode==5?0:-1);
    z=make(0,CPUI_INT_ADD,{a,b},size,-1);
  } else {
    auto b=make(0,mode==9?CPUI_COPY:CPUI_INT_ADD,mode==9?vector<Varnode*>{a}:vector<Varnode*>{y,c()},size,mode<2?0:-1);
    z=make(0,CPUI_INT_ADD,{mode==1?y:a,b},size,-1);
  }
  make(diamond?3:0,CPUI_RETURN,{fd.newConstant(8,0),z},0,-1);
  vector<unique_ptr<Action>> acts;
#define ACT(k) acts.emplace_back(new Action##k("merge"))
  ACT(AssignHigh); ACT(MergeRequired); ACT(MarkExplicit); ACT(MarkImplied); ACT(MergeMultiEntry);
  ACT(MergeCopy); ACT(DominantCopy); ACT(MarkIndirectOnly); ACT(MergeAdjacent); ACT(MergeType); ACT(HideShadow); ACT(CopyMarker);
#undef ACT
  if(!only) before(fd,0);
  for(int i=1;i<=acts.size();++i) {
    if(only==i) before(fd,i);
    acts[i-1]->apply(fd);
    if(only==i) break;
  }
  after(fd);
}
}
int main(int argc,char **argv) {
  if(argc==1) { dm::tracing=true; return decomp_console_main(argc,argv); }
  int seed=0;
  try {
    startDecompilerLibrary(argv[1]);
    DocumentStorage store;
    istringstream image(R"(<binaryimage arch="x86:LE:64:default:gcc"><bytechunk space="ram" offset="0">c3</bytechunk></binaryimage>)");
    store.registerTag(store.parseDocument(image)->getRoot());
    unique_ptr<Architecture> owner(ArchitectureCapability::getCapability("xml")->buildArchitecture("merge","",&cerr));
    owner->init(store);
    Funcdata fd("merge","merge",owner->symboltab->getGlobalScope(),Address(owner->getDefaultCodeSpace(),0),nullptr);
    fd.startProcessing(); fd.clear();
    int start=stoi(argv[2]),count=stoi(argv[3]),only=stoi(argv[4]);
    for(seed=start;seed<start+count;++seed) { dm::generated(fd,seed,only);fd.clear(); }
    return 0;
  } catch(const LowlevelError &e) { cerr<<seed<<" "<<e.explain<<'\n'; }
    catch(const exception &e) { cerr<<seed<<" "<<e.what()<<'\n'; }
  return 1;
}
