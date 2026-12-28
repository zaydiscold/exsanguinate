// Ghidra typeop.cc, coreaction.cc and ruleaction.cc. Reuse the shared SSA reader.
#define main shared_rule_main
#include "rule_judge.cc"
#undef main

namespace {
// Ghidra no longer builds RuleIndirectConcat or Funcdata::splitVarnode.
// Compile its commented applyOp body in isolation with a contiguous storage split.
void splitStorage(Funcdata &data,Varnode *out,int4 low,Varnode *&lo,Varnode *&hi) {
  auto addr = out->getAddr();
  bool big = addr.getSpace()->isBigEndian();
  int4 high = out->getSize()-low;
  lo = data.newVarnode(low,addr+(big?high:0));
  hi = data.newVarnode(high,addr+(big?0:low));
}
int4 inactiveConcat(PcodeOp *op,Funcdata &data);
Datatype *readType(istream &in, TypeFactory &tf) {
  int meta, size;
  if (!(in >> meta >> size)) throw runtime_error("short type");
  if (meta == TYPE_SPACEBASE) return tf.getTypeSpacebase(tf.getArch()->getDefaultDataSpace(), Address());
  if (meta == 20) return tf.getTypeChar(1);
  if (meta == TYPE_PTR) {
    int word;
    in >> word;
    return tf.getTypePointer(size, readType(in, tf), word);
  }
  if (meta == TYPE_ARRAY) return tf.getTypeArray(size, readType(in, tf));
  if (meta == TYPE_STRUCT || meta == TYPE_UNION) {
    bool un = meta == TYPE_UNION;
    string name = (un ? "Choice" : "Pair") + to_string(size);
    auto prior = tf.findByName(name);
    if (prior) return prior;
    auto field = tf.getBase(un ? size : size/2, TYPE_INT);
    int offset = un ? 0 : size/2;
    vector<TypeField> fields{{0,0,"a",field}, {un ? 1 : offset,offset,"b",tf.getBase(field->getSize(),TYPE_UINT)}};
    if (un) {
      auto dt = tf.getTypeUnion(name);
      tf.setFields(fields,dt,size,size,0);
      return dt;
    }
    auto dt = tf.getTypeStruct(name);
    tf.setFields(fields,dt,size,size/2,0);
    return dt;
  }
  return tf.getBase(size, type_metatype(meta));
}

void printType(ostream &s, Datatype *dt, const map<Datatype *,int> *ids=nullptr) {
  if (!dt) { s << '-'; return; }
  s << int(dt->getMetatype()) << '.' << dt->getSize();
  if (auto part = dynamic_cast<TypePartialEnum *>(dt)) {
    s << '@' << part->getOffset() << '.';
    printType(s,part->getParent(),ids);
  } else if (ids && (dt->getMetatype()==TYPE_STRUCT || dt->getMetatype()==TYPE_UNION ||
              dt->getMetatype()==TYPE_SPACEBASE || dt->isEnumType()))
    s << "#T" << ids->at(dt);
  if (dt->getMetatype()==TYPE_PARTIALUNION) {
    auto part = static_cast<TypePartialUnion *>(dt);
    s << '@' << part->getOffset() << '.';
    printType(s,part->getParentUnion(),ids);
  }
  if (dt->getMetatype()==TYPE_PARTIALSTRUCT) {
    auto part = static_cast<TypePartialStruct *>(dt);
    s << '@' << part->getOffset() << '.';
    printType(s,part->getParent(),ids);
  }
  if (dt->getMetatype() == TYPE_PTR) {
    auto p = static_cast<TypePointer *>(dt);
    s << '.' << p->getWordSize() << '.';
    printType(s,p->getPtrTo(),ids);
    if (p->isPointerRel()) {
      auto rel = static_cast<TypePointerRel *>(p);
      s << '@' << rel->getByteOffset() << '.';
      printType(s,rel->getParent(),ids);
    }
  }
  if (dt->getMetatype() == TYPE_ARRAY) {
    s << '.';
    printType(s,static_cast<TypeArray *>(dt)->getBase(),ids);
  }
}

void state(Graph &graph, Funcdata &fd) {
  graph.fixture = true;
  graph.dump(cout);
  cout << '|';
  for (auto b : graph.blocks) for (auto it=b->beginOp();it!=b->endOp();++it) {
    auto op = *it;
    cout << int(op->stopsTypePropagation()) + 2*op->doesSpecialPrinting() + 4*op->isPtrFlow() + 8*op->isPartialRoot();
    for (int i=-1;i<op->numInput();++i) {
      auto v = i < 0 ? op->getOut() : op->getIn(i);
      if (!v) continue;
      cout << ',' << (int(v->isStackStore()) + 2*v->isPtrFlow() + 4*v->isTypeLock() + 8*v->isProtoPartial() + 16*v->isImplied() + 32*v->isUnsignedPrint() + 64*v->isLongPrint()) << '/';
      printType(cout, v->getType());
    }
    cout << '|';
  }
}

void typedCase(istream &in, Funcdata &fd) {
  string name;
  int index, mode;
  in >> name >> index >> mode;
  Graph graph;
  graph.read(in,fd,mode);
  auto &arch = *fd.getArch();
  fd.setTypeRecovery(true);
  fd.startTypeRecovery();
  for (auto op : graph.ops) {
    if (op->code() == CPUI_LOAD || op->code() == CPUI_STORE || op->code() == CPUI_SEGMENTOP) {
      auto id = find(graph.vars.begin(),graph.vars.end(),op->getIn(0));
      auto v = fd.newVarnodeSpace(arch.getDefaultDataSpace());
      fd.opSetInput(op,v,0);
      if (id != graph.vars.end()) *id = v;
    }
  }
  uintb stringAddress;
  in >> stringAddress;
  int id, lock;
  while (in >> id >> lock) graph.vars.at(id)->updateType(readType(in,*arch.types),lock,true);
  if (name == "ActionInferTypes") {
    ActionInferTypes action("analysis");
    action.reset(fd);
    for (int i=0;i<8;++i) {
      action.apply(fd);
      for (auto v : graph.vars) { printType(cout,v->getType()); cout << ','; }
      cout << fd.isTypeRecoveryExceeded() << '|';
    }
    cout << '\n';
    return;
  }
  if (name == "ActionSetCasts" || name == "TypeOp") {
    fd.setHighLevel();
    if (name == "TypeOp") {
      auto op = graph.ops.at(index);
      auto strategy = arch.print->getCastStrategy();
      if (op->getOut()) {
        printType(cout,op->outputTypeLocal()); cout << ',';
        printType(cout,op->getOpcode()->getOutputToken(op,strategy)); cout << '|';
      }
      for (int i=0;i<op->numInput();++i) {
        printType(cout,op->inputTypeLocal(i)); cout << ',';
        printType(cout,op->getOpcode()->getInputCast(op,i,strategy)); cout << '|';
      }
      int first = op->getOut() ? -1 : 0;
      auto node = [op](int slot) { return slot<0 ? op->getOut() : op->getIn(slot); };
      for (int i=first;i<op->numInput();++i) node(i)->setTempType(node(i)->getType());
      for (int i=first;i<op->numInput();++i) for (int j=first;j<op->numInput();++j) {
        if (i==j) continue;
        printType(cout,op->getOpcode()->propagateType(node(i)->getType(),op,node(i),node(j),i,j));
        cout << '|';
      }
    } else {
      ActionSetCasts action("analysis");
      action.reset(fd);
      auto result = action.perform(fd);
      cout << 'A' << index << ':' << result;
      state(graph,fd);
      cout << 'R' << fd.getFuncProto().getReturnBytesConsumed();
    }
    cout << '\n';
    return;
  }
  auto op = graph.ops.at(index);
  int4 result;
  if (name=="RuleIndirectConcat") result = inactiveConcat(op,fd);
  else {
    unique_ptr<Rule> rule(makeRule(name,arch));
    rule->reset(fd);
    result = rule->applyOp(op,fd);
  }
  cout << 'A' << index << ':' << result;
  state(graph,fd);
  cout << 'R' << fd.getFuncProto().getReturnBytesConsumed();
  cout << '\n';
}
}

namespace {
// Snapshot the same live function on both sides of each infer-types action.
struct Snapshot {
  Funcdata &fd;
  vector<Varnode *> vars;
  map<PcodeOp *,int> ops;
  map<Datatype *,int> types;
  ostringstream row;

  void type(Datatype *dt) {
    if (!dt) { row << " 99"; return; }
    auto found = types.find(dt);
    if (found!=types.end()) { row << " 98 " << found->second; return; }
    int id = types.size();
    types[dt] = id;
    int meta = dt->getMetatype();
    if (auto part = dynamic_cast<TypePartialEnum *>(dt)) {
      row << " 2 " << part->getSize() << ' ' << part->getOffset();
      type(part->getParent());
      return;
    }
    row << ' ' << meta << ' ' << dt->getSize();
    if (meta == TYPE_PTR) {
      auto ptr = static_cast<TypePointer *>(dt);
      row << ' ' << ptr->getWordSize();
      type(ptr->getPtrTo());
      row << ' ' << ptr->isPointerRel();
      if (ptr->isPointerRel()) {
        auto rel = static_cast<TypePointerRel *>(dt);
        row << ' ' << uint4(rel->getByteOffset()) << ' ' << rel->isFormalPointerRel();
        type(rel->getParent());
      }
    } else if (meta == TYPE_ARRAY) {
      auto arr = static_cast<TypeArray *>(dt);
      row << ' ' << arr->numElements();
      type(arr->getBase());
    } else if (meta == TYPE_STRUCT || meta == TYPE_UNION) {
      row << ' ' << dt->getAlignment() << ' ' << dt->numDepend();
      for (int i=0;i<dt->numDepend();++i) {
        auto field = meta==TYPE_STRUCT ? &*(static_cast<TypeStruct *>(dt)->beginField()+i) : static_cast<TypeUnion *>(dt)->getField(i);
        row << ' ' << field->offset;
        type(field->type);
      }
    } else if (meta == TYPE_SPACEBASE) {
      auto sb = static_cast<TypeSpacebase *>(dt);
      auto space = sb->getAddress(0,-1,Address()).getSpace();
      row << ' ' << spaceId(space) << ' ' << space->getWordSize() << ' ' << space->getAddrSize();
      auto scope = sb->getMap();
      vector<const SymbolEntry *> entries;
      for (auto it=scope->begin();it!=scope->end();++it) {
        auto entry = *it;
        if (entry->getAddr().getSpace()==space && entry->getSize()>0)
          entries.push_back(entry);
      }
      row << ' ' << entries.size();
      for (auto e:entries) {
        row << ' ' << e->getAddr().getOffset() << ' ' << e->getSize() << ' ' << e->getOffset();
        type(e->getSymbol()->getType());
      }
    } else if (meta == TYPE_PARTIALSTRUCT) {
      auto part = static_cast<TypePartialStruct *>(dt);
      row << ' ' << part->getOffset();
      type(part->getParent());
    } else if (meta == TYPE_PARTIALUNION) {
      auto part = static_cast<TypePartialUnion *>(dt);
      row << ' ' << part->getOffset();
      type(part->getParentUnion());
    } else if (meta == TYPE_INT || meta == TYPE_UINT) {
      row << ' ' << dt->isCharPrint() << ' ' << dt->isEnumType();
    }
  }

  Snapshot(Funcdata &data): fd(data) {
    auto arch = fd.getArch();
    auto stack = fd.getScopeLocal()->getSpaceId();
    auto sp = fd.findSpacebaseInput(stack);
    row << "F " << arch->translate->isBigEndian() << ' ' << arch->getDefaultDataSpace()->getWordSize()
        << ' ' << arch->getDefaultDataSpace()->getAddrSize() << ' ' << spaceId(arch->getDefaultCodeSpace())
        << ' ' << spaceId(arch->getUniqueSpace()) << ' ' << arch->max_basetype_size;
    for (int size=1;size<=16;++size) row << ' ' << arch->types->getAlignment(size);
    for (int size:{10,16}) row << ' ' << (arch->types->getBase(size,TYPE_FLOAT)->getMetatype()==TYPE_FLOAT);
    row << ' ' << arch->getDefaultDataSpace()->getPointerLowerBound()
        << ' ' << arch->getDefaultDataSpace()->getPointerUpperBound()
        << ' ' << fd.getFuncProto().isOutputLocked();
    type(fd.getFuncProto().getOutputType());
    vector<PcodeOp *> order;
    for (auto it=fd.beginOpAlive();it!=fd.endOpAlive();++it) {
      if ((*it)->code()!=CPUI_RETURN) order.push_back(*it);
    }
    for (auto it=fd.beginOp(CPUI_RETURN);it!=fd.endOp(CPUI_RETURN);++it)
      if (!(*it)->isDead()) order.push_back(*it);
    row << ' ' << order.size();
    for (auto p:order) {
      int idx = ops.size();
      ops[p]=idx;
      row << ' ' << int(p->code()) << ' ' << p->numInput() << ' ' << opFlags(p) << ' ' << p->stopsTypePropagation();
      if (p->code()==CPUI_CALLOTHER) {
        auto user = arch->userops.getOp(p->getIn(0)->getOffset());
        type(user && p->getOut() ? user->getOutputLocal(p) : nullptr);
        for (int j=0;j<p->numInput();++j) type(user ? user->getInputLocal(p,j) : nullptr);
      } else if (p->isCall()) {
        auto call = fd.getCallSpecs(p);
        type(call && call->isOutputLocked() ? call->getOutputType() : nullptr);
        for (int j=1;j<p->numInput();++j) {
          auto param = call ? call->getParam(j-1) : nullptr;
          type(param && (param->isTypeLocked() || param->isThisPointer()) ? param->getType() : nullptr);
        }
      }
    }
    for (auto it=fd.beginLoc();it!=fd.endLoc();++it) vars.push_back(*it);
    row << ' ' << vars.size();
    for (auto v:vars) {
      auto def = v->getDef();
      row << ' ' << v->getSize() << ' ' << spaceId(v->getSpace()) << ' ' << nodeOffset(v)
          << ' ' << v->getFlags() << ' ' << v->stopsUpPropagation() << ' ' << v->getNZMask()
          << ' ' << (def && ops.count(def) ? ops.at(def)+1 : 0) << ' ' << (v==sp);
      type(v->getType());
      auto entry = v->getSymbolEntry();
      if (entry && entry->getSymbol()->isTypeLocked() && !v->isTypeLock()) {
        type(entry->getSymbol()->getType());
        row << ' ' << uint4(v->getOffset()-entry->getAddr().getOffset()+entry->getOffset());
      } else type(nullptr);
      map<PcodeOp *,int> next;
      vector<pair<int,int>> uses;
      for (auto it=v->beginDescend();it!=v->endDescend();++it) {
        auto p=*it;
        if (!ops.count(p)) continue;
        int &slot=next[p];
        while (slot<p->numInput() && p->getIn(slot)!=v) ++slot;
        if (slot==p->numInput()) throw runtime_error("invalid edge");
        uses.emplace_back(ops.at(p),slot++);
      }
      row << ' ' << uses.size();
      for (auto use:uses) row << ' ' << use.first << ' ' << use.second;
    }
  }
  void compare() {
    cout << row.str() << '\t';
    for (auto v:vars) { printType(cout,v->getType(),&types); cout << ','; }
    cout << '\n';
  }
};

void replay(const string &path) {
  vector<string> commands;
  string line;
  while (getline(cin,line)) if (!line.empty()) commands.push_back(line);
  ostringstream log;
  ConsoleCommands console(log,commands);
  FunctionTestCollection test(&console);
  test.loadTest(path);
  while (!console.isStreamFinished())
    if (!console.runCommand()) throw runtime_error(log.str());
  auto data = static_cast<IfaceDecompData *>(console.getData("decompile"));
  auto fd = data->fd;
  if (!fd) throw runtime_error("no function");
  auto root = data->conf->allacts.getCurrent();
  auto infer = root->getSubAction("mainloop:infertypes");
  auto after = root->getSubAction("mainloop:stackstall");
  if (!infer || !after || !root->setBreakPoint(Action::break_start,"mainloop:infertypes") ||
      !root->setBreakPoint(Action::break_start,"mainloop:stackstall")) throw runtime_error("no inference pass");
  root->reset(*fd);
  unique_ptr<Snapshot> snap;
  while (root->perform(*fd)<0) {
    if (infer->getStatus()==Action::status_breakstarthit && fd->hasTypeRecoveryStarted() && !fd->isTypeRecoveryExceeded()) {
      fd->getScopeLocal()->applyTypeRecommendations();
      snap.reset(new Snapshot(*fd));
    } else if (after->getStatus()==Action::status_breakstarthit && snap) {
      if (!fd->isTypeRecoveryExceeded()) snap->compare();
      snap.reset();
    }
  }
}
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  ios::sync_with_stdio(false);
  cin.tie(nullptr);
  int line = 0;
  try {
    startDecompilerLibrary(argv[1]);
    if (argc==4 && string(argv[2])=="--fixture") { replay(argv[3]); return 0; }
    DocumentStorage store;
    string cpu = argc == 3 ? "x86:LE:16:Real Mode:default" : "x86:LE:64:default:gcc";
    string strings;
    for (int i=0;i<256;++i) strings += "48656c6c6f0000000000000000000000";
    istringstream image("<binaryimage arch=\"" + cpu + R"("><bytechunk space="ram" offset="0">c3</bytechunk><bytechunk space="ram" offset="0x1000">)" + strings + R"(</bytechunk></binaryimage>)");
    store.registerTag(store.parseDocument(image)->getRoot());
    unique_ptr<Architecture> arch(ArchitectureCapability::getCapability("xml")->buildArchitecture("infer", "", &cerr));
    arch->init(store);
    arch->funcptr_align = 2;
    arch->symboltab->setPropertyRange(Varnode::readonly,Range(arch->getDefaultDataSpace(),4096,8191));
    Funcdata fd("infer","infer",arch->symboltab->getGlobalScope(),Address(arch->getDefaultCodeSpace(),0),nullptr);
    fd.startProcessing();
    fd.clear();
    string text;
    while (getline(cin,text)) {
      ++line;
      istringstream in(text);
      typedCase(in,fd);
      fd.clear();
    }
    return 0;
  } catch (const LowlevelError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const IfaceError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const DecoderError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const exception &e) { cerr << line << ": " << e.what() << '\n'; }
  return 1;
}
