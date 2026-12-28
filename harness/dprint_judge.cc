// Ghidra 12.0.3 printc.cc, block.cc and ifacedecomp.cc (Apache-2.0).
// The snapshot command runs before print C. The console owns the reference stream.
#include "libdecomp.hh"
#include "funcdata.hh"
#include "printc.hh"
#include "stringmanage.hh"
#include "cpool.hh"
#include <sstream>
#include <fstream>
#include <map>
using namespace std;
using namespace ghidra;

namespace {
struct Buffer {
  ostringstream s;
  void n(uint64_t x) { s << x << ' '; }
  void str(const string &x) {
    static const char h[]="0123456789abcdef";
    for (unsigned char c : x) s << h[c>>4] << h[c&15];
    s << "- ";
  }
  void addr(const Address &a) {
    ostringstream x;
    if (!a.isInvalid()) a.printRaw(x);
    str(x.str());
  }
};
template<class T> struct Arena {
  map<const T *,unsigned> ids;
  vector<const T *> a;
  unsigned id(const T *p) {
    if (!p) return 0;
    auto &v=ids[p];
    if (!v) { a.push_back(p); v=a.size(); }
    return v;
  }
};
struct Dump : Buffer {
  Funcdata &fd;
  Architecture *arch;
  Arena<FlowBlock> blocks;
  Arena<PcodeOp> ops;
  Arena<HighVariable> highs;
  Arena<Datatype> types;
  CommentSorter comments;
  explicit Dump(Funcdata &f):fd(f),arch(f.getArch()) {}
  void scope(const Symbol *sym, const Scope *here) {
    int d=sym?sym->getResolutionDepth(here):0;
    n(d);
    const Scope *p=sym?sym->getScope():nullptr;
    while (d--) { str(p->getDisplayName()); p=p->getParent(); }
  }
  void decl(Symbol *sym, Datatype *fallback=nullptr) {
    n(types.id(sym?sym->getType():fallback));
    str(sym?sym->getDisplayName():"");
    scope(sym,fd.getScopeLocal());
  }
  void locals(const Scope *sc) {
    vector<const SymbolEntry*> entries;
    for(auto i=sc->begin();i!=sc->end();++i) entries.push_back(*i);
    for(auto i=sc->beginDynamic();i!=sc->endDynamic();++i) entries.push_back(&*i);
    n(entries.size());
    for(auto e:entries) {
      auto sym=e->getSymbol();
      n(e->isPiece() | ((sym->getCategory()!=Symbol::no_category)<<1) |
        ((dynamic_cast<FunctionSymbol*>(sym)!=nullptr)<<2) | ((dynamic_cast<LabSymbol*>(sym)!=nullptr)<<3) |
        ((sym->isMultiEntry() && sym->getFirstWholeMap()!=e)<<4));
      decl(sym);
    }
  }
  void type(const Datatype *t) {
    n(t->getMetatype()); n(t->getSize()); n(t->getAlignSize()); str(t->getDisplayName());
    n(t->isCharPrint() | (t->needsResolution()<<1) | (t->isOpaqueString()<<2) | (t->isEnumType()<<3));
    n(types.id(t->getTypedef()));
    if(t->isEnumType()) {
      auto part=dynamic_cast<const TypePartialEnum*>(t);
      auto e=static_cast<const TypeEnum*>(part?part->getParent():t);
      n(part?8*part->getOffset():0); n(e->getSize());
      n(distance(e->beginEnum(),e->endEnum()));
      for(auto it=e->beginEnum();it!=e->endEnum();++it) { n(it->first); str(it->second); }
    }
    switch(t->getMetatype()) {
    case TYPE_PTR: {
      auto p=static_cast<const TypePointer*>(t);
      n(types.id(p->getPtrTo())); n(p->getWordSize()); break;
    }
    case TYPE_ARRAY: {
      auto a=static_cast<const TypeArray*>(t);
      n(types.id(a->getBase())); n(a->numElements()); break;
    }
    case TYPE_STRUCT: case TYPE_UNION: {
      n(t->numDepend());
      for(int i=0;i<t->numDepend();++i) {
        const TypeField *f=t->getMetatype()==TYPE_STRUCT ?
          &static_cast<const TypeStruct*>(t)->beginField()[i]:static_cast<const TypeUnion*>(t)->getField(i);
        n(f->offset); n(types.id(f->type)); str(f->name);
      }
      break;
    }
    case TYPE_CODE: {
      auto p=static_cast<const TypeCode*>(t)->getPrototype();
      n(types.id(p?p->getOutputType():arch->types->getTypeVoid()));
      n(p?p->isDotdotdot():true); n(p?p->numParams():0);
      if(p) for(int i=0;i<p->numParams();++i) n(types.id(p->getParam(i)->getType()));
      break;
    }
    default: break;
    }
  }
  void stringData(const Address &a,Datatype *ch) {
    bool trunc=false;
    auto &v=arch->stringManager->getStringData(a,ch,trunc);
    n(trunc); str(string(v.begin(),v.end()));
  }
  void value(const Varnode *v,const PcodeOp *op,int slot) {
    bool ann=v->isAnnotation();
    HighVariable *h=ann?nullptr:v->getHigh();
    Symbol *sym=h?h->getSymbol():nullptr;
    auto t=ann?v->getType():(slot<0?v->getHighTypeDefFacing():v->getHighTypeReadFacing(op));
    auto ht=h?h->getType():t;
    unsigned sz=v->getSize();
    int off=sym?h->getSymbolOffset():-1;
    string reg;
    if (ann && op->code()==CPUI_CALLOTHER && slot>0) {
      auto user=arch->userops.getOp(op->getIn(0)->getOffset());
      int wanted=user->extractAnnotationSize(v,op);
      auto e=fd.getScopeLocal()->queryContainer(v->getAddr(),wanted?wanted:1,op->getAddr());
      if(wanted) sz=wanted;
      else if(e) sz=e->getSize();
      if(e) { sym=e->getSymbol(); if(sz!=e->getSize()) off=v->getOffset()-e->getFirst(); }
      else reg=arch->translate->getRegisterName(v->getSpace(),v->getOffset(),sz);
    }
    n(v->getCreateIndex()); n(ops.id(v->getDef())); n(highs.id(h));
    n(types.id(t)); n(types.id(ht)); n(sz);
    n(ann?0:v->getOffset());
    n(v->isConstant() | (v->isImplied()<<1) | (v->isExplicit()<<2) | (ann<<3) |
      (v->isUnsignedPrint()<<4) | (v->isLongPrint()<<5) | (v->hasImpliedField()<<6) |
      (v->isAddrTied()<<7) | (v->isPersist()<<8));
    n((uint32_t)off); decl(sym);
    auto mapping=v->getSymbolEntry();
    n(types.id(mapping?mapping->getSymbol()->getType():nullptr));
    int pos=-1;
    if(sym && h && sym->hasMergeProblems() && h->isUnmerged()) {
      auto e=h->getSymbolEntry(); pos=e?sym->getMapEntryPosition(e):-2;
    }
    n((uint32_t)pos);
    n(sym && sym->getDisplayFormat()?sym->getDisplayFormat():(ht?ht->getDisplayFormat():0));
    auto eq=dynamic_cast<EquateSymbol*>(sym);
    n(eq && eq->isNameLocked()); if(eq && eq->isNameLocked()) n(eq->getValue());
    auto resolution=ht && ht->needsResolution()?fd.getUnionField(ht,op,slot):nullptr;
    n(resolution?resolution->getFieldNum()+1:0);
    if(!ann && !v->isConstant() && !v->isImplied() && (!sym || off>0)) {
      auto a=sym?v->getAddr():h->getNameRepresentative()->getAddr();
      str(a.getSpace()->getName()); addr(a);
    } else if(ann) {
      str(reg); str(v->getSpace()->getName()); n(v->getSpace()->getAddrSize());
      n(AddrSpace::byteToAddress(v->getOffset(),v->getSpace()->getWordSize()));
    }
    if(!ann && v->isConstant() && t && t->getMetatype()==TYPE_PTR) {
      auto base=static_cast<TypePointer*>(t)->getPtrTo();
      auto g=arch->symboltab->getGlobalScope();
      if(base->isCharPrint() && v->getOffset()!=0) {
        uintb full;
        auto a=arch->resolveConstant(arch->getDefaultDataSpace(),v->getOffset(),t->getSize(),op->getAddr(),full);
        if(!a.isInvalid() && g->isReadOnly(a,1,Address())) { n(1); stringData(a,base); return; }
      } else if(base->getMetatype()==TYPE_CODE) {
        auto sp=arch->getDefaultCodeSpace();
        auto f=g->queryFunction(Address(sp,AddrSpace::addressToByte(v->getOffset(),sp->getWordSize())));
        if(f) { n(2); str(f->getDisplayName()); return; }
      }
    }
    n(0);
  }
  void operation(const PcodeOp *p) {
    n(p->code()); n(blocks.id(p->getParent()));
    n(p->notPrinted() | (p->isBooleanFlip()<<1) | (p->doesSpecialPrinting()<<2) |
      ((p->getEvalType()==PcodeOp::special)<<3) | (p->isCall()<<4) | (p->isMarker()<<5) | (p->isFallthruTrue()<<6));
    n(p->getOut()!=nullptr); if(p->getOut()) value(p->getOut(),p,-1);
    n(p->numInput()); for(int i=0;i<p->numInput();++i) value(p->getIn(i),p,i);
    switch(p->code()) {
    case CPUI_CALL: {
      auto fc=fd.getCallSpecs(p);
      if(!fc) throw LowlevelError("missing callspec");
      str(fc->getName()); addr(fc->getEntryAddress());
      scope(fc->getFuncdata()?fc->getFuncdata()->getSymbol():nullptr,fd.getScopeLocal());
      break;
    }
    case CPUI_CALLOTHER: {
      auto user=arch->userops.getOp(p->getIn(0)->getOffset());
      n(user->getDisplay()); str(p->getOpcode()->getOperatorName(p));
      if(user->getDisplay()==UserPcodeOp::display_string) {
        auto t=p->getOut()->getType();
        if(t->getMetatype()==TYPE_PTR) stringData(p->getIn(1)->getAddr(),static_cast<TypePointer*>(t)->getPtrTo());
        else { n(0); str(""); }
      }
      break;
    }
    case CPUI_RETURN: {
      switch(p->getHaltType()) {
      case PcodeOp::halt: case PcodeOp::noreturn: n(1); break;
      case PcodeOp::badinstruction: n(2); break;
      case PcodeOp::unimplemented: n(3); break;
      case PcodeOp::missing: n(4); break;
      default:n(0);
      }
      break;
    }
    case CPUI_PTRSUB: {
      auto t=p->getIn(0)->getHighTypeReadFacing(p);
      auto ptr=dynamic_cast<TypePointer*>(t);
      auto r=fd.getUnionField(t,p,-1);
      n(r?r->getFieldNum()+1:0);
      auto rel=t->isFormalPointerRel()?static_cast<TypePointerRel*>(t):nullptr;
      if(rel && rel->evaluateThruParent(p->getIn(1)->getOffset())) {
        n(types.id(rel->getParent())); n((uint32_t)rel->getAddressOffset());
      } else n(0);
      auto sb=ptr?dynamic_cast<TypeSpacebase*>(ptr->getPtrTo()):nullptr;
      if(sb && !p->getIn(1)->getHigh()->getSymbol()) {
        auto a=sb->getAddress(p->getIn(1)->getOffset(),p->getIn(0)->getSize(),p->getAddr());
        str(a.getSpace()->getName()); addr(a);
      } else { str(""); str(""); }
      break;
    }
    case CPUI_SUBPIECE: {
      auto t=p->getIn(0)->getHighTypeReadFacing(p);
      auto r=fd.getUnionField(t,p,1); n(r?r->getFieldNum()+1:0);
      break;
    }
    case CPUI_CPOOLREF: {
      vector<uintb> refs;
      for(int i=1;i<p->numInput();++i) refs.push_back(p->getIn(i)->getOffset());
      auto rec=arch->cpool->getRecord(refs);
      n(rec?rec->getTag()+1:0);
      if(rec) {
        str(rec->getToken()); n(types.id(rec->getType()));
        if(rec->getTag()==CPoolRecord::string_literal)
          str(string((const char*)rec->getByteData(),rec->getByteDataLength()));
      }
      break;
    }
    default: break;
    }
  }
  void commentList(unsigned mask) {
    vector<Comment*> list;
    while(comments.hasNext()) {
      auto c=comments.getNext();
      if(c->getType()&mask) list.push_back(c);
    }
    n(list.size()); for(auto c:list) str(c->getText());
  }
  void block(const FlowBlock *b) {
    n(b->getType()); n(b->isLabelBumpUp()); n(b->isUnstructuredTarget());
    n(blocks.id(b->getFrontLeaf())); n(ops.id(b->lastOp()));
    if(auto bb=dynamic_cast<const BlockBasic*>(b)) {
      n(bb->isJumpTarget());
      auto a=bb->getEntryAddr(); auto sym=bb->hasSpecialLabel()?nullptr:fd.getScopeLocal()->queryCodeLabel(a);
      str(sym?sym->getDisplayName():""); str(string(1,a.getShortcut())); addr(a);
      n(bb->isJoined()?1:bb->isDuplicated()?2:0);
      n(bb->sizeIn()); for(int i=0;i<bb->sizeIn();++i) n(blocks.id(bb->getIn(i)));
      n(bb->sizeOut()); for(int i=0;i<bb->sizeOut();++i) n(blocks.id(bb->getOut(i)));
      comments.setupBlockList(bb);
      n(distance(bb->beginOp(),bb->endOp()));
      for(auto i=bb->beginOp();i!=bb->endOp();++i) {
        n(ops.id(*i)); comments.setupOpList(*i); commentList(Comment::user2|Comment::warning);
      }
      comments.setupOpList(nullptr); commentList(Comment::user2|Comment::warning);
      return;
    }
    if(b->getType()==FlowBlock::t_copy) { n(1); n(blocks.id(b->subBlock(0))); return; }
    auto g=static_cast<const BlockGraph*>(b);
    n(g->getSize()); for(auto child:g->getList()) n(blocks.id(child));
    if(auto x=dynamic_cast<const BlockGoto*>(b)) {
      n(x->gotoPrints()); n(x->getGotoType()); n(blocks.id(x->getGotoTarget()));
    } else if(auto x=dynamic_cast<const BlockIf*>(b)) {
      n(x->getGotoType()); n(blocks.id(x->getGotoTarget()));
    } else if(auto x=dynamic_cast<const BlockCondition*>(b)) n(x->getOpcode());
    else if(auto x=dynamic_cast<const BlockWhileDo*>(b)) {
      n(x->hasOverflowSyntax()); n(ops.id(x->getInitializeOp())); n(ops.id(x->getIterateOp()));
    } else if(auto x=dynamic_cast<const BlockSwitch*>(b)) {
      n(types.id(x->getSwitchType())); n(x->getNumCaseBlocks());
      for(int i=0;i<x->getNumCaseBlocks();++i) {
        n(blocks.id(x->getCaseBlock(i))); n(x->isDefaultCase(i)); n(x->isExit(i)); n(x->getGotoType(i));
        n(x->getNumLabels(i)); for(int j=0;j<x->getNumLabels(i);++j) n(x->getLabel(i,j));
      }
    }
  }
  string run(bool flat) {
    n(flat);
    auto &p=fd.getFuncProto();
    n(arch->types->getSizeOfInt()); n(arch->types->getSizeOfLong()); n(arch->translate->isBigEndian());
    n(arch->analyze_for_loops);
    str(fd.getDisplayName()); scope(fd.getSymbol(),nullptr); n(types.id(p.getOutputType()));
    str(p.printModelInDecl()?p.getModelName():""); n(p.isDotdotdot()); n(p.numParams());
    for(int i=0;i<p.numParams();++i) decl(p.getParam(i)->getSymbol(),p.getParam(i)->getType());
    auto sc=fd.getScopeLocal();
    n(1+distance(sc->childrenBegin(),sc->childrenEnd())); locals(sc);
    for(auto i=sc->childrenBegin();i!=sc->childrenEnd();++i) locals(i->second);
    comments.setupFunctionList(Comment::header|Comment::warningheader|Comment::user2|Comment::warning,
                               &fd,*arch->commentdb,false);
    comments.setupHeader(CommentSorter::header_basic); commentList(Comment::header|Comment::warningheader);
    blocks.id(flat?&fd.getBasicBlocks():&fd.getStructure());
    for(size_t i=0;i<blocks.a.size();++i) { n(1); block(blocks.a[i]); }
    n(0);
    for(size_t i=0;i<ops.a.size();++i) { n(1); operation(ops.a[i]); }
    n(0);
    for(size_t i=0;i<types.a.size();++i) { n(1); type(types.a[i]); }
    n(0); return s.str();
  }
};
// Capture the two action boundaries separately. Operation sequence times survive
// insertions between the early motion pass and post-merge terminal checks.
struct LoopState : Buffer {
  Arena<FlowBlock> blocks;
  Arena<PcodeOp> ops;
  Arena<HighVariable> highs;
  vector<const BlockWhileDo*> loops;
  bool merged;
  void visit(const FlowBlock *b) {
    auto g=dynamic_cast<const BlockGraph*>(b);
    if (!g) return;
    for(auto c:g->getList()) visit(c);
    if(auto w=dynamic_cast<const BlockWhileDo*>(b)) loops.push_back(w);
  }
  void value(const Varnode *v) {
    n(v->getCreateIndex()); n(ops.id(v->getDef()));
    n(merged && !v->isAnnotation()?highs.id(v->getHigh()):0);
    n(v->getSize()); n(v->getSpace()->getIndex()); n(v->isAnnotation()?0:v->getOffset());
    n((v->isExplicit()<<2) | (v->isAnnotation()<<3) | (v->isAddrTied()<<7) | (v->isPersist()<<8));
  }
  void run(Funcdata &f, int stage) {
    visit(&f.getStructure());
    n(loops.size());
    if(loops.empty()) return;
    merged=stage!=0;
    if(stage==2) {
      for(auto w:loops) {
        auto i=w->getIterateOp();
        auto init=w->getInitializeOp();
        auto branch=w->getBlock(0)->lastOp();
        n(branch?branch->getTime()+1:0);
        n(i?i->getTime()+1:0);
        n(i && init?init->getTime()+1:0);
      }
      return;
    }
    n(f.getArch()->analyze_for_loops);
    for(auto b:f.getBasicBlocks().getList()) blocks.id(b);
    n(blocks.a.size());
    for(auto b:blocks.a) {
      auto bb=static_cast<const BlockBasic*>(b);
      n(bb->sizeIn()); for(int i=0;i<bb->sizeIn();++i) n(blocks.id(bb->getIn(i)));
      n(bb->sizeOut()); for(int i=0;i<bb->sizeOut();++i) n(blocks.id(bb->getOut(i)));
      n(distance(bb->beginOp(),bb->endOp()));
      for(auto i=bb->beginOp();i!=bb->endOp();++i) n(ops.id(*i));
    }
    for(auto w:loops) {
      n(w->hasOverflowSyntax());
      auto leaf=w->getFrontLeaf();
      n(leaf?blocks.id(leaf->subBlock(0)):0);
      n(ops.id(w->getBlock(0)->lastOp())); n(ops.id(w->getBlock(1)->lastOp()));
    }
    for(size_t i=0;i<ops.a.size();++i) {
      auto p=ops.a[i];
      n(1); n(p->getTime()); n(p->code()); n(blocks.id(p->getParent()));
      n(p->notPrinted() | ((p->getEvalType()==PcodeOp::special)<<3) |
        (p->isCall()<<4) | (p->isMarker()<<5));
      n(p->getOut()!=nullptr); if(p->getOut()) value(p->getOut());
      n(p->numInput()); for(int j=0;j<p->numInput();++j) value(p->getIn(j));
    }
    n(0);
  }
};

class LoopSnapshot : public IfaceDecompCommand {
public:
  void execute(istream &) override {
    auto fd=dcp->fd;
    if(!fd) throw IfaceExecutionError("missing function");
    auto action=dcp->conf->allacts.getCurrent();
    if(fd->isProcStarted()) dcp->conf->clearAnalysis(fd);
    action->reset(*fd);
    string pre,merged;
    while(action->perform(*fd)<0) {
      ostringstream label;
      action->printState(label);
      bool first=label.str().find("structuretransform start")!=string::npos;
      if(!first && label.str().find("finalstructure start")==string::npos)
        throw IfaceExecutionError("unexpected action stop");
      LoopState data;
      data.run(*fd,first?0:1);
      if(first) { pre=data.s.str(); merged.clear(); }
      else merged=data.s.str();
    }
    if(pre.empty() || merged.empty()) throw IfaceExecutionError("missed loop action");
    LoopState result;
    result.run(*fd,2);
    *status->optr << "LOOP " << pre << endl << "LOOP " << merged << endl
                  << "LOOP " << result.s.str() << endl;
  }
};

class Snapshot : public IfaceDecompCommand {
public:
  void execute(istream &in) override {
    if(!dcp->fd || dcp->fd->hasNoStructBlocks()) throw IfaceExecutionError("no structured function");
    string mode; in >> mode;
    auto data=Dump(*dcp->fd).run(mode=="flat");
    *status->optr << "DPRINT " << data << endl;
  }
};
}
int main() {
  startDecompilerLibrary(getenv("SLEIGHHOME"));
  {
    IfaceTerm status("[decomp]> ",cin,cout);
    IfaceCapability::registerAllCommands(&status);
    status.registerCom(new LoopSnapshot(),"zloopstate");
    status.registerCom(new Snapshot(),"snapshot");
    mainloop(&status);
  }
  shutdownDecompilerLibrary();
}
