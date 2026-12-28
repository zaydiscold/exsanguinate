// Ghidra action.cc, variable.cc and merge.cc. Snapshot the live objects around apply().
#include "coreaction.hh"
#include "funcdata.hh"
#include "dynamic.hh"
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
  uintm nextTime=0;
  unsigned nextVar=0, varBase=0, opBase=0;
  bool captured=false;
  unsigned var(Varnode *v) {
    if(captured && v && v->getCreateIndex()>=nextVar) return varBase+v->getCreateIndex()-nextVar;
    return indexOf(vs,v);
  }
  unsigned op(const PcodeOp *p) {
    if ((uintptr_t)p <= 2) return nil-(uintptr_t)p;
    if(captured && p->getTime()>=nextTime) return opBase+p->getTime()-nextTime;
    return indexOf(os,p);
  }
  unsigned type(Datatype *t) { return indexOf(ts,t); }
  vector<Varnode*> vars(Funcdata &fd) {
    vector<Varnode*> all(fd.beginLoc(),fd.endLoc());
    sort(all.begin(),all.end(),[](Varnode *a,Varnode *b){ return a->getCreateIndex()<b->getCreateIndex(); });
    for(auto v:all) var(v);
    return all;
  }
  static void stringIn(ostream &s,const string &str) {
    s<<' '<<str.size();
    for(unsigned char c:str) s<<' '<<unsigned(c);
  }
  static void stringOut(ostream &s,const string &str) {
    for(unsigned char c:str) s<<hex<<setw(2)<<setfill('0')<<int(c);
    s<<dec;
  }
  static void ranges(ostream &s,const RangeList &list) {
    s<<' '<<distance(list.begin(),list.end());
    for(auto &r:list) s<<' '<<r.getSpace()->getIndex()<<' '<<r.getFirst()<<' '<<r.getLast();
  }
  static vector<Symbol*> symbols(Funcdata &fd) {
    vector<Symbol*> all;
    vector<Scope*> scopes{fd.getScopeLocal(),fd.getArch()->symboltab->getGlobalScope()};
    for(size_t i=0;i<scopes.size();++i) {
      auto scope=static_cast<ScopeInternal*>(scopes[i]);
      for(auto sym:scope->nametree) all.push_back(sym);
      for(auto it=scope->childrenBegin();it!=scope->childrenEnd();++it)
        if(it->second->isGlobal()) scopes.push_back(it->second);
    }
    stable_sort(all.begin(),all.end(),[](Symbol *a,Symbol *b) {
      if(a->getScope()->isGlobal()!=b->getScope()->isGlobal()) return !a->getScope()->isGlobal();
      return a->getName()<b->getName();
    });
    return all;
  }
  void typeKey(ostream &s,Datatype *t) {
    if(t->getMetatype()==TYPE_ARRAY) {
      auto child=static_cast<TypeArray*>(t)->getBase();
      s<<'a'<<t->getSize()/child->getAlignSize()<<'_';
      typeKey(s,child);
    } else s<<'t'<<type(t);
  }
  void dumpSymbols(Funcdata &fd,ostream &s) {
    for(auto sym:symbols(fd)) {
      s<<" S"<<sym->getScope()->isGlobal()<<'.';
      stringOut(s,sym->getName());
      s<<'.'; typeKey(s,sym->getType());
      for(int i=0;i<sym->numEntries();++i) {
        auto e=sym->getMapEntry(i);
        s<<','<<(e->isDynamic()?nil:e->getAddr().getSpace()->getIndex())<<'.'
         <<(e->isDynamic()?e->getHash():e->getAddr().getOffset())<<'.'<<e->getSize()<<'.'<<e->getOffset();
        for(auto &r:e->getUseLimit()) s<<'/'<<r.getSpace()->getIndex()<<'.'<<r.getFirst()<<'.'<<r.getLast();
      }
    }
  }
  void readSymbols(Funcdata &fd,ostream &s,const vector<Varnode*> &all) {
    auto arch=fd.getArch();
    auto loc=fd.getScopeLocal();
    auto stack=loc->getSpaceId();
    s<<' '<<fd.getAddress().getOffset()<<' '<<(stack?stack->getIndex():nil)<<' '<<loc->stackGrowsNegative
     <<' '<<loc->minParamOffset<<' '<<loc->maxParamOffset<<' '<<arch->alias_block_level
     <<' '<<var(stack?fd.findSpacebaseInput(stack):nullptr);
    ranges(s,loc->getRangeTree());
    ranges(s,fd.getFuncProto().getLocalRange());
    ranges(s,fd.getFuncProto().getParamRange());
    s<<' '<<arch->numSpaces();
    for(int i=0;i<arch->numSpaces();++i) {
      auto sp=arch->getSpace(i);
      string name=sp?sp->getName():"";
      stringIn(s,name);
      if(!name.empty()) name[0]=toupper(name[0]);
      stringIn(s,name);
      s<<' '<<(sp?sp->getAddrSize():0)<<' '<<(sp?sp->getWordSize():1);
    }
    for(auto v:all) {
      auto sp=v->getSpace();
      stringIn(s,sp->getType()==IPTR_PROCESSOR?arch->translate->getRegisterName(sp,v->getOffset(),v->getSize()):"");
    }
    vector<Varnode*> joins;
    for(auto v:all) if(v->getAddr().isJoin()) joins.push_back(v);
    s<<' '<<joins.size();
    for(auto v:joins) {
      auto rec=arch->findJoin(v->getOffset());
      s<<' '<<var(v)<<' '<<rec->numPieces();
      for(int i=0;i<rec->numPieces();++i) {
        const auto &p=rec->getPiece(i);
        s<<' '<<p.space->getIndex()<<' '<<p.offset<<' '<<p.size;
      }
    }
    auto list=symbols(fd);
    s<<' '<<list.size();
    for(auto sym:list) {
      s<<' '<<indexOf(syms,sym)<<' '<<sym->getScope()->isGlobal()<<' '<<type(sym->getType())
       <<' '<<sym->getFlags()<<' '<<unsigned(sym->getCategory())<<' '<<sym->getCategoryIndex()
       <<' '<<sym->isSizeTypeLocked()<<' '<<sym->isNameUndefined();
      stringIn(s,sym->getName());
      s<<' '<<sym->numEntries();
      for(int i=0;i<sym->numEntries();++i) {
        auto e=sym->getMapEntry(i);
        s<<' '<<(e->isDynamic()?nil:e->getAddr().getSpace()->getIndex())<<' '
         <<(e->isDynamic()?e->getHash():e->getAddr().getOffset())<<' '<<e->getSize()<<' '<<e->getOffset();
        ranges(s,e->getUseLimit());
      }
    }
    s<<' '<<loc->nameRecommend.size()+loc->dynRecommend.size();
    for(auto &r:loc->nameRecommend) {
      s<<' '<<r.getAddr().getSpace()->getIndex()<<' '<<r.getAddr().getOffset()<<' '<<r.getSize()
       <<' '<<!r.getUseAddr().isInvalid()<<' '<<(r.getUseAddr().isInvalid()?0:r.getUseAddr().getOffset());
      s<<' '<<r.getSymbolId()<<' '<<nil;
      stringIn(s,r.getName());
    }
    for(auto &r:loc->dynRecommend) {
      DynamicHash hash;
      auto v=hash.findVarnode(&fd,r.getAddress(),r.getHash());
      s<<' '<<nil<<' '<<r.getHash()<<" 0 1 "<<r.getAddress().getOffset()<<' '<<r.getSymbolId()<<' '<<var(v);
      stringIn(s,r.getName());
    }
    for(int i=0;i<fd.numCalls();++i) {
      auto call=fd.getCallSpecs(i);
      auto p=call->getOp();
      int n=call->isInputLocked()?min(call->numParams(),p->numInput()-1):0;
      s<<' '<<call->isBadJumpTable()<<' '<<n;
      for(int j=0;j<n;++j) {
        auto param=call->getParam(j);
        s<<' '<<type(param->getType());
        stringIn(s,param->isNameLocked() && !param->isNameUndefined() ? param->getName() : "");
      }
    }
    vector<const LoadGuard*> guards;
    for(auto &g:fd.getLoadGuards()) if(g.isValid(CPUI_LOAD)) guards.push_back(&g);
    for(auto &g:fd.getStoreGuards()) if(g.isValid(CPUI_STORE)) guards.push_back(&g);
    s<<' '<<guards.size();
    for(auto g:guards) s<<' '<<op(g->getOp())<<' '<<g->getStep()<<' '<<g->getMinimum()<<' '<<g->getMaximum()<<' '<<g->isRangeLocked();
    for(int i=1;i<=8;++i) s<<' '<<type(arch->types->getBase(i,TYPE_UNKNOWN));
    vector<Datatype*> types(ts.size());
    for(auto &it:ts) types[it.second]=it.first;
    for(int i=0;i<types.size();++i) {
      auto t=types[i];
      auto add=[&](Datatype *child) {
        if(child && !ts.count(child)) { type(child); types.push_back(child); }
      };
      if(t->getMetatype()==TYPE_PTR) add(static_cast<TypePointer*>(t)->getPtrTo());
      if(t->getMetatype()==TYPE_ARRAY) add(static_cast<TypeArray*>(t)->getBase());
      if(t->getMetatype()==TYPE_PARTIALSTRUCT) add(static_cast<TypePartialStruct*>(t)->getParent());
      if(t->getMetatype()==TYPE_PARTIALUNION) add(static_cast<TypePartialUnion*>(t)->getParentUnion());
      if(t->getMetatype()==TYPE_STRUCT) for(int j=0;j<t->numDepend();++j) add(t->getDepend(j));
      if(t->hasStripped()) add(t->getStripped());
    }
    s<<' '<<types.size();
    for(auto t:types) {
      auto meta=t->getMetatype();
      Datatype *child=nullptr;
      int offset=0;
      if(meta==TYPE_PTR) child=static_cast<TypePointer*>(t)->getPtrTo();
      if(meta==TYPE_ARRAY) child=static_cast<TypeArray*>(t)->getBase();
      if(meta==TYPE_PARTIALSTRUCT) { auto x=static_cast<TypePartialStruct*>(t);child=x->getParent();offset=x->getOffset(); }
      if(meta==TYPE_PARTIALUNION) { auto x=static_cast<TypePartialUnion*>(t);child=x->getParentUnion();offset=x->getOffset(); }
      int rank=0;
      for(auto u:types) if(u->typeOrder(*t)<0) ++rank;
      s<<' '<<int(meta)<<' '<<t->getSize()<<' '<<t->getAlignSize()<<' '<<rank<<' '<<type(child)<<' '<<offset;
      ostringstream prefix;
      t->printNameBase(prefix);
      stringIn(s,prefix.str());
      if(meta==TYPE_STRUCT) {
        auto str=static_cast<TypeStruct*>(t);
        s<<' '<<str->numDepend();
        for(auto it=str->beginField();it!=str->endField();++it) s<<' '<<it->offset<<' '<<type(it->type);
      } else s<<" 0";
    }
  }
  void read(Funcdata &fd,unsigned stage,ostream &s) {
    auto arch=fd.getArch();
    const auto &cfg=fd.getBasicBlocks();
    auto all=vars(fd);
    vector<PcodeOp*> ops(fd.beginOpAlive(),fd.endOpAlive());
    for(auto p:ops) op(p);
    varBase=all.size();
    opBase=ops.size();
    nextVar=fd.vbank.getCreateIndex();
    nextTime=fd.obank.getUniqId();
    captured=true;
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
      s<<' '<<h->numInstances()<<' '<<h->getNumMergeClasses()<<' '<<h->isUnmerged()<<' '<<indexOf(syms,h->getSymbol())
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
    vector<vector<SymbolEntry*>> multi;
    if(stage==5 || stage==0) {
      auto scope=fd.getScopeLocal();
      for(auto it=scope->beginMultiEntry();it!=scope->endMultiEntry();++it) {
        multi.emplace_back();
        for(int j=0;j<(*it)->numEntries();++j) {
          auto e=(*it)->getMapEntry(j);
          if(e->getSize()==(*it)->getType()->getSize()) multi.back().push_back(e);
        }
      }
    }
    s<<' '<<fd.getAddress().getOffset()<<' '<<multi.size();
    for(auto &list:multi) {
      s<<' '<<list.size();
      for(auto e:list) {
        if(e->isDynamic()) {
          DynamicHash hash;
          s<<' '<<nil<<' '<<var(hash.findVarnode(&fd,e->getFirstUseAddress(),e->getHash()));
        } else {
          s<<' '<<e->getAddr().getSpace()->getIndex()<<' '<<e->getAddr().getOffset()<<' '<<e->getSize();
          ranges(s,e->getUseLimit());
        }
      }
    }
    if(stage>=13) readSymbols(fd,s,all);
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
    for(auto v:all) {
      if(v->isAnnotation()) continue;
      auto h=v->getHigh();
      s<<" V"<<var(v)<<'.'<<(v->getFlags()&(Varnode::explict|Varnode::implied|Varnode::indirectonly|Varnode::proto_partial));
      if(h->getInstance(0)!=v) continue;
      h->updateCover();
      s<<" H"<<var(h->getNameRepresentative())<<'.'<<var(h->getTypeRepresentative())<<'.'<<type(h->getType())
       <<'.'<<h->getNumMergeClasses()<<'.'<<h->isUnmerged()<<'.'<<h->isTypeLock();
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
        s<<" O"<<op(p)<<'.'<<p->getTime()<<'.'<<p->getAddr().getOffset()<<'.'<<int(p->code())<<'.'<<bool(p->flags & PcodeOp::nonprinting)<<'.'<<var(p->getOut());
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
void before(Funcdata &fd,int n,bool alias=false) {
  snap=Snapshot();
  record.str("");
  snap.read(fd,n,record);
  if(n==15) record<<' '<<alias<<' '<<fd.hasTypeRecoveryStarted()<<' '<<fd.isJumptableRecoveryOn();
}
void after(Funcdata &fd,int n=0) {
  record<<"|";
  if(n==15) {
    for(auto v:snap.vars(fd)) if(v->getSpace()==fd.getScopeLocal()->getSpaceId())
      record<<" F"<<snap.var(v)<<'.'<<(v->getFlags()&(Varnode::mapped|Varnode::addrtied|Varnode::addrforce|Varnode::nolocalalias));
    for(auto it=fd.beginOpAlive();it!=fd.endOpAlive();++it)
      if((*it)->noIndirectCollapse()) record<<" P"<<snap.op(*it);
  }
  if(n>=13) snap.dumpSymbols(fd,record); else snap.dump(fd,record);
  cout<<"\nDM "<<record.str()<<"\n";
}
void hook(Funcdata &fd,Action *action,bool begin) {
  if(!tracing) return;
  int n=stage(action->getName());
  if(n<=0) return;
  if(begin) before(fd,n,n==15 && static_cast<ActionRestructureVarnode*>(action)->numpass!=0); else after(fd,n);
}
void generated(Funcdata &fd,unsigned seed,int only) {
  mt19937 rng(seed);
  auto arch=fd.getArch();
  auto ram=arch->getDefaultCodeSpace();
  auto stack=arch->getStackSpace();
  auto &cfg=const_cast<BlockGraph&>(fd.getBasicBlocks());
  const unsigned families=34;
  unsigned mode=seed%families;
  bool diamond=mode==3 || mode==4 || mode==8 || mode==29;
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
    if(mode==29) p={a,a};
    z=make(3,CPUI_MULTIEQUAL,p,size,-1);
    z=make(3,CPUI_INT_ADD,{z,a},size,-1);
  } else if(mode>=25 && mode<=27) {
    auto side=make(0,CPUI_INT_ADD,{y,c()},size,-1);
    auto effect=side->getDef();
    auto ind=fd.newOp(2,effect->getAddr());
    fd.opSetOpcode(ind,CPUI_INDIRECT);
    fd.opSetInput(ind,a,0);
    fd.opSetInput(ind,fd.newVarnodeIop(effect),1);
    auto result=fd.newUniqueOut(size,ind);
    if(mode!=27) result->setFlags(Varnode::addrforce);
    fd.opInsertBefore(ind,effect);
    z=make(0,CPUI_INT_XOR,{result,mode==25?side:a},size,-1);
  } else if(mode==28) {
    a->setFlags(Varnode::explict);
    auto b=make(0,CPUI_COPY,{a},size,-1);
    b->setFlags(Varnode::explict);
    z=make(0,CPUI_INT_ADD,{b,y},size,-1);
  } else if(mode==2 || mode==6 || mode==14) {
    auto pair=make(0,CPUI_PIECE,{a,y},size*2,mode==2?0:-1);
    if(mode==6 || mode==14) {
      a->setProtoPartial();if(mode==6) y->setProtoPartial();
      pair->getDef()->addlflags |= PcodeOp::concat_root;
      fd.getMerge().registerProtoPartialRoot(pair);
    }
    z=make(0,CPUI_SUBPIECE,{pair,fd.newConstant(4,size)},size,mode==2?size:-1);
  } else if(mode>=10 && mode<=13) {
    auto loc=fd.getScopeLocal();
    auto q=mode>=12?make(0,CPUI_COPY,{x},size,-1):make(0,CPUI_INT_ADD,{x,c()},size,-1);
    auto left=mode==10 || mode==13?make(0,CPUI_INT_ADD,{q,a},size,-1):q;
    auto b=mode>=12?make(0,CPUI_COPY,{x},size,-1):make(0,CPUI_INT_ADD,{y,c()},size,-1);
    auto e=loc->addSymbol("linked",q->getType(),q->getAddr(),q->getDef()->getAddr());
    q->setSymbolEntry(e);
    b->setSymbolEntry(loc->addMapPoint(e->getSymbol(),b->getAddr(),b->getDef()->getAddr()));
    if(mode>=12) x->setSymbolEntry(loc->addSymbol("source",x->getType(),x->getAddr(),Address()));
    z=make(0,CPUI_INT_ADD,{left,b},size,-1);
  } else if(mode==15) {
    auto w=make(0,CPUI_PIECE,{a,y},size*2,0);
    auto lo=make(0,CPUI_SUBPIECE,{w,fd.newConstant(4,0)},size,0);
    auto hi=make(0,CPUI_SUBPIECE,{w,fd.newConstant(4,size)},size,size);
    z=make(0,CPUI_INT_XOR,{lo,hi},size,-1);
  } else if(mode==31) {
    auto prev=make(0,CPUI_COPY,{a},size,0);
    auto side=make(0,CPUI_INT_ADD,{prev,c()},size,-1);
    auto effect=side->getDef();
    auto ind=fd.newOp(2,effect->getAddr());
    fd.opSetOpcode(ind,CPUI_INDIRECT);
    fd.opSetInput(ind,a,0);
    fd.opSetInput(ind,fd.newVarnodeIop(effect),1);
    auto result=fd.newVarnodeOut(size,prev->getAddr(),ind);
    result->setFlags(Varnode::addrforce|Varnode::addrtied);
    fd.opInsertBefore(ind,effect);
    z=make(0,CPUI_INT_XOR,{result,a},size,-1);
  } else if(mode==33) {
    auto whole=make(0,CPUI_PIECE,{a,y},size*2,0);
    auto lo=make(0,CPUI_SUBPIECE,{whole,fd.newConstant(4,0)},size,0);
    auto hi=make(0,CPUI_SUBPIECE,{whole,fd.newConstant(4,size)},size,size);
    hi->clearFlags(Varnode::addrtied);
    auto loc=fd.getScopeLocal();
    auto e=loc->addSymbol("split",lo->getType(),lo->getAddr(),lo->getDef()->getAddr());
    lo->setSymbolEntry(e);
    hi->setSymbolEntry(loc->addMapPoint(e->getSymbol(),hi->getAddr(),hi->getDef()->getAddr()));
    z=make(0,CPUI_INT_XOR,{lo,hi},size,-1);
  } else if(mode==16 || mode==30 || mode==32) {
    auto q=make(0,CPUI_COPY,{x},size,0);
    auto r=make(0,CPUI_INT_XOR,{q,a},size,-1);
    auto b=make(0,CPUI_COPY,{x},size,0);
    if(mode==30) r->setFlags(Varnode::explict);
    z=make(0,CPUI_INT_ADD,{r,mode==32?y:b},size,-1);
  } else if(mode==18 || mode==19) {
    const auto &base=stack->getSpacebase(0);
    auto sp=fd.setInputVarnode(fd.newVarnode(base.size,base.getAddr()));
    sp->setFlags(Varnode::spacebase|Varnode::directwrite);
    auto ptr=make(0,CPUI_INT_ADD,{sp,fd.newConstant(base.size,off)},base.size,-1);
    ptr->updateType(arch->types->getTypePointer(base.size,arch->types->getBase(size,TYPE_INT),1));
    auto slot=make(0,CPUI_COPY,{c()},size,0);
    auto other=make(0,CPUI_COPY,{c()},size,size);
    if(mode==19) {
      auto index=make(0,CPUI_INT_ZEXT,{y},base.size,-1);
      ptr=make(0,CPUI_PTRADD,{ptr,index,fd.newConstant(base.size,size)},base.size,-1);
      ptr->updateType(arch->types->getTypePointer(base.size,arch->types->getBase(size,TYPE_INT),1));
    }
    auto read=make(0,CPUI_LOAD,{fd.newVarnodeSpace(ram),ptr},size,-1);
    auto sum=make(0,CPUI_INT_ADD,{slot,other},size,-1);
    z=make(0,CPUI_INT_XOR,{read,sum},size,-1);
  } else if(mode==20 || mode==21 || mode==22) {
    auto b=make(0,CPUI_INT_ADD,{a,c()},size,-1);
    a->setFlags(Varnode::explict);
    b->setFlags(Varnode::explict);
    if(mode==20) {
      a->setFlags(Varnode::namelock);
      b->setFlags(Varnode::namelock);
    } else if(mode==21) {
      a->updateType(arch->types->getBase(size,TYPE_INT),true,true);
      b->updateType(arch->types->getBase(size,TYPE_UINT),true,true);
    } else {
      auto e=fd.getScopeLocal()->addSymbol("isolated",a->getType(),a->getAddr(),a->getDef()->getAddr());
      e->getSymbol()->setIsolated(true);
      a->setSymbolEntry(e);
    }
    z=make(0,CPUI_INT_XOR,{b,y},size,-1);
  } else if(mode==23) {
    auto v=fd.setInputVarnode(fd.newVarnode(size,Address(ram,0x1000+size*16)));
    v->setFlags(Varnode::persist|Varnode::addrtied);
    z=make(0,CPUI_INT_ADD,{v,a},size,-1);
  } else if(mode==24) {
    a->setFlags(Varnode::explict);
    fd.getScopeLocal()->nameRecommend.emplace_back(a->getAddr(),a->getDef()->getAddr(),size,"counter",0);
    z=make(0,CPUI_INT_ADD,{a,y},size,-1);
  } else if(mode==17) {
    a->updateType(arch->types->getBase(size,TYPE_INT),true,true);
    auto b=make(0,CPUI_COPY,{a},size,-1);
    b->updateType(arch->types->getBase(size,TYPE_UINT),true,true);
    z=make(0,CPUI_INT_ADD,{y,b},size,-1);
  } else if(mode==5 || mode==7) {
    auto ptr=fd.newConstant(8,rng()%256);
    auto space=fd.newVarnodeSpace(ram);
    auto read=make(0,CPUI_LOAD,{space,ptr},size,-1);
    if(mode==5) {
      auto call=fd.newOp(1,Address(ram,++time*4));
      fd.opSetOpcode(call,CPUI_CALL);
      fd.opSetInput(call,fd.newCodeRef(Address(ram,1024)),0);
      fd.opInsertEnd(call,blocks[0]);
      auto specs=new FuncCallSpecs(call);
      specs->setInternal(arch->defaultfp,arch->types->getTypeVoid());
      fd.qlst.push_back(specs);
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
  if(only>=13) { acts.emplace_back(new ActionMapGlobals("fixateglobals")); acts.emplace_back(new ActionNameVars("merge")); }
  if(only==15) {
    ActionRestructureVarnode action("localrecovery");
    action.reset(fd);
    action.numpass=(seed/families)%2;
    before(fd,15,action.numpass!=0);
    action.apply(fd);
    after(fd,15);
    return;
  }
  if(!only) before(fd,0);
  for(int i=1;i<=acts.size();++i) {
    if(only==i) before(fd,i);
    acts[i-1]->apply(fd);
    if(only==i) break;
  }
  after(fd,only);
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
    for(seed=start;seed<start+count;++seed) { dm::generated(fd,seed,only);
      fd.getScopeLocal()->nameRecommend.clear();
      fd.clear();
      for(auto sym:dm::Snapshot::symbols(fd))
        if(sym->getCategory()<0) sym->getScope()->removeSymbol(sym); }
    return 0;
  } catch(const LowlevelError &e) { cerr<<seed<<" "<<e.explain<<'\n'; }
    catch(const exception &e) { cerr<<seed<<" "<<e.what()<<'\n'; }
  return 1;
}
