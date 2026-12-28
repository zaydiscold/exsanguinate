// Input at ActionStartCleanUp, before any cleanup rule or high variable assignment.
// The builder prepends dm::Snapshot's graph and symbol serializers.
#include "stringmanage.hh"
namespace {
struct Handover : dm::Snapshot {
  ostringstream extra;
  void n(uint64_t value) { extra << ' ' << value; }
  void text(const string &name) { stringIn(extra,name); }
  void address(Address a) { ostringstream buf; if (!a.isInvalid()) a.printRaw(buf); text(buf.str()); }
  void scope(Symbol *sym, const Scope *here) {
    int count=sym?sym->getResolutionDepth(here):0;
    n(count);
    auto sc=sym?sym->getScope():nullptr;
    while(count-->0) { text(sc->getDisplayName()); sc=sc->getParent(); }
  }
  void param(ProtoParameter *p) {
    n(type(p->getType())); n(p->isTypeLocked()); n(p->isSizeTypeLocked());
    auto a=p->getAddress();
    n(a.isInvalid()?dm::nil:a.getSpace()->getIndex()); n(a.isInvalid()?0:a.getOffset()); n(p->getSize());
  }
  void datatype(Datatype *t) {
    text(t->getName()); text(t->getDisplayName()); n(t->getId()); n(t->getAlignment()); n(t->getSubMeta()); n(t->getDisplayFormat());
    auto partial=dynamic_cast<TypePartialEnum*>(t);
    n(partial?type(partial->getParent()):dm::nil); if(partial) n(partial->getOffset());
    if(auto base=dynamic_cast<TypeSpacebase*>(t)) n(base->spaceid->getIndex());
    n(t->isCoreType() | (t->isCharPrint()<<1) | (t->isEnumType()<<2) | (t->isOpaqueString()<<6)
      | (t->hasStripped()<<8) | (t->isPointerRel()<<9) | (t->needsResolution()<<11));
    n(type(t->getTypedef()));
    auto ptr=dynamic_cast<TypePointer*>(t);
    n(ptr?ptr->getWordSize():1);
    if(auto rel=dynamic_cast<TypePointerRel*>(t)) { n(type(rel->getParent())); n((uint32_t)rel->getByteOffset()); }
    else n(dm::nil);
    if(auto a=dynamic_cast<TypeArray*>(t)) n(a->numElements());
    else n(0);
    vector<const TypeField*> fields;
    if(auto st=dynamic_cast<TypeStruct*>(t)) for(auto i=st->beginField();i!=st->endField();++i) fields.push_back(&*i);
    if(auto u=dynamic_cast<TypeUnion*>(t)) for(int j=0;j<t->numDepend();++j) fields.push_back(u->getField(j));
    n(fields.size());
    for(auto field:fields) { text(field->name); n(type(field->type)); n(field->offset); n((uint32_t)field->ident); }
    if(auto e=dynamic_cast<TypeEnum*>(t)) {
      n(distance(e->beginEnum(),e->endEnum()));
      for(auto i=e->beginEnum();i!=e->endEnum();++i) { n(i->first); text(i->second); }
    } else n(0);
    auto c=dynamic_cast<TypeCode*>(t);
    auto proto=c?c->getPrototype():nullptr;
    n(proto!=nullptr);
    if(proto) {
      n(type(proto->getOutputType())); n(proto->isDotdotdot()); n(proto->numParams());
      for(int j=0;j<proto->numParams();++j) n(type(proto->getParam(j)->getType()));
    }
  }
  string capture(Funcdata &fd) {
    auto arch=fd.getArch();
    auto &p=fd.getFuncProto();
    auto all=vars(fd);
    for(auto it=fd.beginOpAlive();it!=fd.endOpAlive();++it) op(*it);
    n(arch->types->getSizeOfInt()); n(arch->types->getSizeOfLong()); n(arch->types->getSizeOfChar()); n(arch->types->getSizeOfWChar());
    n(arch->getDefaultDataSpace()->getAddrSize()); n(arch->analyze_for_loops);
    text(fd.getDisplayName()); scope(fd.getSymbol(),nullptr); text(p.getModelName()); n(p.printModelInDecl());
    n(p.isDotdotdot()); n(p.isInputLocked()); param(p.getOutput()); n(p.numParams());
    for(int i=0;i<p.numParams();++i) param(p.getParam(i));
    n(type(arch->types->getTypeVoid()));
    for(int i=1;i<=8;++i) for(auto k:{TYPE_INT,TYPE_UINT,TYPE_UNKNOWN}) type(arch->types->getBase(i,k));
    auto list=symbols(fd);
    n(list.size());
    for(auto sym:list) {
      n(dm::indexOf(syms,sym)); scope(sym,fd.getScopeLocal()); n(sym->getDisplayFormat());
      auto e=dynamic_cast<EquateSymbol*>(sym);
      n(e && e->isNameLocked()); if(e && e->isNameLocked()) n(e->getValue());
      n(dynamic_cast<LabSymbol*>(sym)!=nullptr || dynamic_cast<FunctionSymbol*>(sym)!=nullptr);
      n(sym->numEntries());
      for(int j=0;j<sym->numEntries();++j) {
        auto entry=sym->getMapEntry(j);
        n(dm::indexOf(entries,entry));
        if(entry->isDynamic()) {
          DynamicHash hash;
          n(var(hash.findVarnode(&fd,entry->getFirstUseAddress(),entry->getHash())));
        } else n(dm::nil);
      }
    }
    auto &cfg=fd.getBasicBlocks();
    for(int i=0;i<cfg.getSize();++i) {
      auto b=static_cast<BlockBasic*>(cfg.getBlock(i));
      n(b->flags); n(b->sizeOut());
      for(int j=0;j<b->sizeOut();++j) n(b->getOut(j)->getIndex());
      auto a=b->getEntryAddr(); text(string(1,a.getShortcut())); address(a);
      auto label=fd.getScopeLocal()->queryCodeLabel(a);
      text(label?label->getDisplayName():"");
      auto jt=b->lastOp()?fd.findJumpTable(b->lastOp()):nullptr;
      n(jt!=nullptr);
      if(jt) {
        n((unsigned)jt->getDefaultBlock());
        for(int j=0;j<b->sizeOut();++j) {
          auto dest=b->getOut(j);
          n(jt->numIndicesByBlock(dest));
          for(int k=0;k<jt->numIndicesByBlock(dest);++k) n(jt->getLabelByIndex(jt->getIndexByBlock(dest,k)));
        }
      }
    }
    for(auto v:all) {
      n(v->addlflags); n(v->getNZMask());
      if(v->isAnnotation()) {
        text(arch->translate->getRegisterName(v->getSpace(),v->getOffset(),v->getSize()));
      }
      auto t=v->getType();
      if(v->isConstant() && t->getMetatype()==TYPE_PTR && v->getOffset()!=0) {
        auto base=static_cast<TypePointer*>(t)->getPtrTo();
        if(base->isCharPrint()) {
          uintb full; bool trunc=false;
          auto a=arch->resolveConstant(arch->getDefaultDataSpace(),v->getOffset(),t->getSize(),fd.getAddress(),full);
          if(!a.isInvalid() && arch->symboltab->getGlobalScope()->isReadOnly(a,1,Address())) {
            auto &raw=arch->stringManager->getStringData(a,base,trunc);
            n(1); n(trunc); text(string(raw.begin(),raw.end())); continue;
          }
        }
      }
      n(0);
    }
    for(auto it=fd.beginOpAlive();it!=fd.endOpAlive();++it) {
      auto o=*it;
      if(o->code()==CPUI_LOAD || o->code()==CPUI_STORE) n(o->getIn(0)->getSpaceFromConst()->getIndex());
      if(o->code()==CPUI_CALL || o->code()==CPUI_CALLIND) {
        auto c=fd.getCallSpecs(o);
        text(c->getName()); address(c->getEntryAddress());
        scope(c->getFuncdata()?c->getFuncdata()->getSymbol():nullptr,fd.getScopeLocal());
        n(type(c->getOutputType())); n(c->numParams());
        for(int j=0;j<c->numParams();++j) n(type(c->getParam(j)->getType()));
      }
      if(o->code()==CPUI_CALLOTHER) {
        auto user=arch->userops.getOp(o->getIn(0)->getOffset());
        n(user->getDisplay()); text(o->getOpcode()->getOperatorName(o));
      }
    }
    for(auto it=fd.beginOpAlive();it!=fd.endOpAlive();++it) {
      auto o=*it;
      for(int j=-1;j<o->numInput();++j) {
        auto v=j<0?o->getOut():o->getIn(j);
        if((o->code()==CPUI_SUBPIECE && j==1) || (o->code()==CPUI_PTRSUB && j==-1))
          v=o->getIn(0);
        if(!v || !v->getType()->needsResolution()) continue;
        auto u=fd.getUnionField(v->getType(),o,j);
        if(u) { n(op(o)); n(j+1); n(type(u->getDatatype())); n((unsigned)u->getFieldNum()); }
      }
    }
    n(dm::nil);
    auto db=arch->commentdb;
    for(auto it=db->beginComment(fd.getAddress());it!=db->endComment(fd.getAddress());++it) {
      auto c=*it;
      n(c->getType()); n(c->getAddr().getOffset()); text(c->getText());
    }
    n(0);
    for(auto sym:list) type(sym->getType());
    for(auto v:all) type(v->getType());
    for(auto it=fd.beginOpAlive();it!=fd.endOpAlive();++it) {
      auto o=*it;
      if(o->getOut() && !o->isCall()) {
        type(o->outputTypeLocal()); for(int j=0;j<o->numInput();++j) type(o->inputTypeLocal(j));
      }
    }
    for(unsigned i=0;i<ts.size();++i) {
      auto t=find_if(ts.begin(),ts.end(),[i](const pair<Datatype* const,unsigned>& x){return x.second==i;})->first;
      for(int j=0;j<t->numDepend();++j) type(t->getDepend(j));
      if(t->hasStripped()) type(t->getStripped());
      type(t->getTypedef());
      if(auto rel=dynamic_cast<TypePointerRel*>(t)) type(rel->getParent());
      if(auto part=dynamic_cast<TypePartialEnum*>(t)) type(part->getParent());
      if(auto c=dynamic_cast<TypeCode*>(t)) if(c->getPrototype()) {
        auto cp=c->getPrototype(); type(cp->getOutputType());
        for(int j=0;j<cp->numParams();++j) type(cp->getParam(j)->getType());
      }
    }
    ostringstream graph;
    read(fd,0,graph);
    vector<Datatype*> types(ts.size());
    for(auto &item:ts) types[item.second]=item.first;
    for(auto t:types) datatype(t);
    if(ts.size()!=types.size()) throw LowlevelError("unregistered datatype");
    return graph.str()+extra.str();
  }
};
class FinalInput : public IfaceDecompCommand {
public:
  void execute(istream &) override {
    auto fd=dcp->fd;
    auto action=dcp->conf->allacts.getCurrent();
    action->reset(*fd);
    string input;
    while(action->perform(*fd)<0) {
      ostringstream label;
      action->printState(label);
      if(label.str().find("startcleanup start")==string::npos) throw IfaceExecutionError("unexpected stop");
      input=Handover().capture(*fd);
    }
    if(input.empty()) throw IfaceExecutionError("missed handover");
    *status->optr<<"START "<<input<<endl;
  }
};
}
int main() {
  startDecompilerLibrary(getenv("SLEIGHHOME"));
  {
    IfaceTerm status("[decomp]> ",cin,cout);
    IfaceCapability::registerAllCommands(&status);
    status.registerCom(new FinalInput(),"zfinal");
    mainloop(&status);
  }
  shutdownDecompilerLibrary();
}
