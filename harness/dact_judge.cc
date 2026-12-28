// coreaction.cc and blockaction.cc, one Action::apply at a time.
#define main dact_console_main
#include "consolemain.cc"
#undef main
#include "coreaction.hh"
#include "blockaction.hh"
#include "transform.hh"
#include "variable.hh"

using namespace ghidra;
using std::cin;
using std::cout;
using std::cerr;

namespace {
constexpr uint4 none = 0xffffffffU;
constexpr uint4 iop = 0xfffffffeU;
constexpr uint4 fspec = 0xfffffffdU;
constexpr uint4 stack = 0xfffffffcU;
constexpr uint4 joinspace = 0xfffffffbU;

uint4 space_id(const AddrSpace *space) {
  if (!space) return none;
  switch (space->getType()) {
    case IPTR_IOP: return iop;
    case IPTR_FSPEC: return fspec;
    case IPTR_JOIN: return joinspace;
    case IPTR_SPACEBASE: if (space->getName() == "stack") return stack; break;
    default: break;
  }
  return space->getIndex();
}

uintb offset(const Varnode *v) {
  switch (v->getSpace()->getType()) {
    case IPTR_IOP: return PcodeOp::getOpFromConst(v->getAddr())->getTime();
    case IPTR_FSPEC: return FuncCallSpecs::getFspecFromConst(v->getAddr())->getOp()->getTime();
    default: return v->getOffset();
  }
}

uint4 node_flags(const Varnode *v) {
  return v->getFlags() & (Varnode::input | Varnode::written | Varnode::constant |
      Varnode::spacebase | Varnode::persist | Varnode::addrtied | Varnode::typelock |
      Varnode::addrforce | Varnode::directwrite | Varnode::unaffected | Varnode::annotation |
      Varnode::incidental_copy | Varnode::return_address | Varnode::indirect_creation);
}

void node(ostream &out, const Varnode *v) {
  if (!v) { out << '-'; return; }
  out << space_id(v->getSpace()) << ':' << offset(v) << ':' << v->getSize() << ':' << node_flags(v);
  if (v->isWritten()) out << '/' << v->getDef()->getTime();
}

uint4 dom(const FlowBlock *b) {
  return b->getImmedDom() ? b->getImmedDom()->getIndex() : none;
}

uint4 properties(const FlowBlock *b) {
  return (b->isSwitchOut() ? 16 : 0) | (b->isEntryPoint() ? 512 : 0) |
         (b->isDonothingLoop() ? 8192 : 0);
}

string dump(const string &action, const Funcdata &fd, int change) {
  ostringstream out;
  out << change << ':' << fd.isProcComplete();
  if (action == "stop") {
    map<uintm, int> dead;
    for (auto it = fd.beginOpDead(); it != fd.endOpDead(); ++it)
      dead[(*it)->getTime()] = int((*it)->code());
    for (auto item : dead) out << " D" << item.first << ':' << item.second;
  }
  auto &cfg = fd.getBasicBlocks();
  for (int4 i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << " B" << i << ':' << b->getStart().getOffset() << ':' << b->getStop().getOffset()
        << ':' << dom(b) << ':' << properties(b);
    for (int4 j = 0; j < b->sizeIn(); ++j) out << '<' << b->getIn(j)->getIndex();
    for (int4 j = 0; j < b->sizeOut(); ++j) out << '>' << b->getOut(j)->getIndex();
    for (auto it = b->beginOp(); it != b->endOp(); ++it) {
      auto *op = *it;
      out << ' ' << op->getAddr().getOffset() << ':' << op->getTime() << ':' << int(op->code());
      if (op->isBooleanFlip()) out << '~';
      out << ':' << op->getHaltType() << ':' << op->isIndirectCreation() << ':' << op->isBlockStart();
      out << ' ';
      node(out, op->getOut());
      for (int4 j = 0; j < op->numInput(); ++j) { out << ','; node(out, op->getIn(j)); }
    }
  }
  for (auto it = fd.beginDef(Varnode::input); it != fd.endDef(Varnode::input); ++it) {
    if (!(*it)->hasNoDescend()) continue;
    out << " I";
    node(out, *it);
  }
  return out.str();
}

void gotoTargets(ostream &out, BlockBasic *b) {
  vector<int4> targets;
  for (auto *p = b->getCopyMap(); p; p = p->getParent()) {
    FlowBlock *t = nullptr;
    if (p->getType() == FlowBlock::t_goto && static_cast<BlockGoto *>(p)->gotoPrints())
      t = static_cast<BlockGoto *>(p)->getGotoTarget();
    if (p->getType() == FlowBlock::t_if) t = static_cast<BlockIf *>(p)->getGotoTarget();
    if (!t) continue;
    while (t->getType() != FlowBlock::t_basic) t = t->subBlock(0);
    targets.push_back(t->getIndex());
  }
  out << ' ' << targets.size();
  for (auto t : targets) out << ' ' << t;
}

string snapshot(const string &action, Funcdata &fd) {
  ostringstream out;
  auto *arch = fd.getArch();
  auto *ss = arch->getStackSpace();
  out << action << ' ' << fd.getAddress().getOffset() << ' ' << space_id(arch->getDefaultCodeSpace())
      << ' ' << space_id(arch->getUniqueSpace()) << ' ' << fd.vbank.uniqid << ' ' << fd.obank.getUniqId()
      << ' ' << fd.isProcComplete() << ' ' << (!ss || fd.numHeritagePasses(ss) > 0)
      << ' ' << arch->translate->isBigEndian() << ' ' << arch->types->getSizeOfPointer();
  out << ' ' << fd.lanedMap.size();
  for (auto &lane : fd.lanedMap)
    out << ' ' << space_id(lane.first.space) << ' ' << lane.first.offset << ' ' << lane.first.size
        << ' ' << lane.second->getSizeBitMask();
  out << ' ' << std::distance(fd.beginOpDead(), fd.endOpDead());
  for (auto it = fd.beginOpDead(); it != fd.endOpDead(); ++it)
    out << ' ' << (*it)->getTime() << ' ' << int((*it)->code());
  const auto &cfg = fd.getBasicBlocks();
  out << ' ' << cfg.getSize();
  for (int4 i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << ' ' << b->getStart().getOffset() << ' ' << b->getStop().getOffset();
    out << ' ' << dom(b) << ' ' << properties(b);
    if (action == "returnsplit" && fd.getStructure().getSize()) gotoTargets(out, b);
    else out << " 0";
    out << ' ' << b->sizeIn();
    for (int4 j = 0; j < b->sizeIn(); ++j) out << ' ' << b->getIn(j)->getIndex();
    out << ' ' << b->sizeOut();
    for (int4 j = 0; j < b->sizeOut(); ++j) out << ' ' << b->getOut(j)->getIndex();
  }

  vector<PcodeOp *> ops(fd.beginOpAlive(), fd.endOpAlive());
  sort(ops.begin(), ops.end(), [](const PcodeOp *a, const PcodeOp *b) { return a->getTime() < b->getTime(); });
  set<Varnode *> attached;
  for (auto *op : ops) {
    if (op->getOut()) attached.insert(op->getOut());
    for (int4 j = 0; j < op->numInput(); ++j) if (op->getIn(j)) attached.insert(op->getIn(j));
  }
  vector<Varnode *> vars;
  for (auto it = fd.beginLoc(); it != fd.endLoc(); ++it) {
    if (attached.erase(*it) || (*it)->isInput()) vars.push_back(*it);
  }
  vars.insert(vars.end(), attached.begin(), attached.end());
  sort(vars.begin(), vars.end(), [](const Varnode *a, const Varnode *b) {
    return a->getCreateIndex() < b->getCreateIndex();
  });
  map<Varnode *, uint4> ids;
  out << ' ' << vars.size();
  for (uint4 j = 0; j < vars.size(); ++j) {
    auto *v = vars[j];
    ids.emplace(v, j);
    out << ' ' << space_id(v->getSpace()) << ' ' << offset(v) << ' ' << v->getSize()
        << ' ' << node_flags(v) << ' ' << v->getNZMask() << ' ' << v->getConsume()
        << ' ' << v->isSpacebasePlaceholder() << ' ' << v->isLockedInput();
    out << ' ' << (v->isTypeLock() && v->getType()->getMetatype() != TYPE_ARRAY);
    out << ' ' << std::distance(v->beginDescend(),v->endDescend());
    for (auto it = v->beginDescend(); it != v->endDescend(); ++it) out << ' ' << (*it)->getTime();
  }
  out << ' ' << ops.size();
  for (auto *op : ops) {
    out << ' ' << op->getTime() << ' ' << op->getAddr().getOffset() << ' ' << int(op->code()) << ' '
        << op->isBooleanFlip() << ' ' << op->getHaltType() << ' ' << op->isIndirectCreation() << ' ' << op->isBlockStart() << ' ' << op->numInput() << ' '
        << (op->getOut() ? ids.at(op->getOut()) : none);
    for (int4 j = 0; j < op->numInput(); ++j) out << ' ' << (op->getIn(j) ? ids.at(op->getIn(j)) : none);
  }
  for (int4 i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << ' ' << std::distance(b->beginOp(), b->endOp());
    for (auto it = b->beginOp(); it != b->endOp(); ++it) out << ' ' << (*it)->getTime();
  }
  return out.str();
}

bool synthetic = false;
string before, input;
const set<string> actions = {"redundbranch", "donothing", "determinedbranch", "condconst",
                             "lanedivide", "returnsplit", "nodejoin", "stop"};

void generated(Funcdata &fd, const string &name, int mode, uintb salt) {
  auto &arch = *fd.getArch();
  fd.heritage.buildInfoList();
  auto *space = arch.getDefaultCodeSpace();
  auto &cfg = const_cast<BlockGraph &>(fd.getBasicBlocks());
  uintb pc = salt % 0x1000000;
  auto block = [&]() {
    auto *b = cfg.newBlockBasic(&fd);
    Address start(space, pc + 32 * cfg.getSize());
    fd.setBasicBlockRange(b, start, start + 31);
    return b;
  };
  auto *a = block();
  cfg.setStartBlock(a);
  auto size = 1 << ((salt >> 4) % 4);
  auto in = [&](int n, uintb off) {
    return fd.setInputVarnode(fd.newVarnode(n, Address(arch.getUniqueSpace(), off)));
  };
  auto *x = in(size, (salt % 16384 + 1) * 32);
  auto *y = in(size, 0);
  auto *flag = in(1, 16);
  auto emit = [&](BlockBasic *b, OpCode code, int n, const vector<Varnode *> &args) {
    auto *op = fd.newOp(args.size(), Address(space, pc++));
    fd.opSetOpcode(op, code);
    if (n) fd.newUniqueOut(n, op);
    for (int i = 0; i < args.size(); ++i) fd.opSetInput(op, args[i], i);
    fd.opInsertEnd(op, b);
    return op;
  };
  auto jump = [&](BlockBasic *b, BlockBasic *to) {
    cfg.addEdge(b, to);
    emit(b, CPUI_BRANCH, 0, {fd.newCodeRef(to->getStart())});
  };
  auto branch = [&](BlockBasic *b, BlockBasic *left, BlockBasic *right, Varnode *test, bool flip) {
    cfg.addEdge(b, left);
    cfg.addEdge(b, right);
    auto *op = emit(b, CPUI_CBRANCH, 0, {fd.newCodeRef(right->getStart()), test});
    if (flip) fd.opFlipCondition(op);
  };
  auto ret = [&](BlockBasic *b, Varnode *v) { emit(b, CPUI_RETURN, 0, {fd.newConstant(4, 0), v}); };
  auto val = [&]() { return fd.newConstant(size, salt & calc_mask(size)); };
  std::unique_ptr<Action> action;
  bool miss = mode == 0;
  if (name == "redundbranch") {
    auto *b = block();
    if (miss) {
      auto *c = block();
      branch(a, b, c, flag, false);
      ret(c, x);
    } else if (mode % 3 == 1) {
      branch(a, b, b, flag, false);
      x = emit(b, CPUI_MULTIEQUAL, size, {x, y})->getOut();
    } else {
      for (int i = 0; i < mode % 5; ++i) {
        auto *tmp = block();
        jump(a, tmp);
        a = tmp;
        x = emit(a, CPUI_INT_ADD, size, {x, val()})->getOut();
      }
      jump(a, b);
    }
    ret(b, x);
    action.reset(new ActionRedundBranch("base"));
  } else if (name == "donothing") {
    auto *b = block(), *c = block();
    if (mode % 3 == 1) {
      auto *d = block(), *e = block();
      branch(a, d, e, flag, false);
      emit(d, CPUI_COPY, size, {x});
      emit(e, CPUI_COPY, size, {y});
      jump(d, b);
      jump(e, b);
      x = emit(b, CPUI_MULTIEQUAL, size, {x, y})->getOut();
    } else if (mode % 3 == 2 || miss) {
      branch(a, b, c, flag, false);
    } else jump(a, b);
    if (mode % 2 || miss) jump(b, c); else cfg.addEdge(b, c);
    if (c->sizeIn() == 2) x = emit(c, CPUI_MULTIEQUAL, size, {x, miss ? y : x})->getOut();
    ret(c, x);
    action.reset(new ActionDoNothing("base"));
  } else if (name == "determinedbranch" || name == "condconst") {
    auto *b = block(), *c = block();
    Varnode *test = flag;
    if (name == "determinedbranch") {
      if (!miss) test = fd.newConstant(1, mode % 3 ? salt % 255 + 1 : 0);
      action.reset(new ActionDeterminedBranch("base"));
    } else {
      if (mode < 9) {
        auto *v = miss ? y : val();
        test = emit(a, mode % 2 ? CPUI_INT_EQUAL : CPUI_INT_NOTEQUAL, 1,
                    mode % 4 < 2 ? vector<Varnode *>{x,v} : vector<Varnode *>{v,x})->getOut();
        if (mode == 6) test = emit(a, CPUI_BOOL_NEGATE, 1, {test})->getOut();
        if (mode == 7) x = emit(a, CPUI_INT_ADD, size, {x,val()})->getOut();
      } else { size = 1; x = flag; }
      action.reset(new ActionConditionalConst("base"));
    }
    branch(a, b, c, test, (salt & 16) != 0);
    if (name == "condconst" && (mode == 8 || mode == 11)) {
      fd.heritage.pass = fd.heritage.getInfo(arch.getStackSpace())->delay + 1;
      auto *join = block();
      jump(b, join);
      jump(c, join);
      auto *alt = in(size, 24);
      auto *left = emit(join, CPUI_MULTIEQUAL, size, {x,alt})->getOut();
      auto *right = emit(join, CPUI_MULTIEQUAL, size, {alt,x})->getOut();
      ret(join, emit(join, CPUI_INT_ADD, size, {left,right})->getOut());
    } else if (name == "determinedbranch" && mode >= 8) {
      jump(b, c);
      ret(c, emit(c, CPUI_MULTIEQUAL, size, {x,y})->getOut());
    } else for (auto *side : {b, c}) {
      auto *v = x;
      if (mode % 3) v = emit(side, CPUI_INT_XOR, size, {x,val()})->getOut();
      ret(side, v);
    }
  } else if (name == "nodejoin" || name == "returnsplit") {
    auto *b = block(), *c = block(), *d = block();
    branch(a,b,c,flag,false);
    auto *u = emit(b, CPUI_INT_ADD, size, {x,val()})->getOut();
    auto *v = emit(c, CPUI_INT_ADD, size, {y,val()})->getOut();
    if (name == "nodejoin") {
      auto *e = block();
      auto *p = flag, *q = flag;
      if (mode % 2) {
        p = emit(b, CPUI_INT_EQUAL, 1, {u,fd.newConstant(size,0)})->getOut();
        q = emit(c, CPUI_INT_EQUAL, 1, {v,fd.newConstant(size,0)})->getOut();
      }
      branch(b,d,e,p,false);
      branch(c,d,e,q,miss);
      ret(e, mode % 3 ? emit(e, CPUI_MULTIEQUAL, size, {u,v})->getOut() : x);
      action.reset(new ActionNodeJoin("base"));
    } else {
      jump(b,d);
      jump(c,d);
      action.reset(new ActionReturnSplit("base"));
    }
    if (mode % 4) x = emit(d, CPUI_MULTIEQUAL, size, {u,v})->getOut();
    if (miss || mode % 2) x = emit(d, miss ? CPUI_INT_NEGATE : CPUI_COPY, size, {x})->getOut();
    ret(d,x);
    fd.structureReset();
    if (name == "returnsplit") {
      (mode % 2 ? b : c)->setGotoBranch(0);
      fd.getStructure().buildCopy(cfg);
      CollapseStructure collapse(fd.getStructure());
      collapse.collapseAll();
    }
  } else if (name == "lanedivide") {
    auto reg = arch.translate->getRegister("XMM0");
    fd.checkForLanedRegister(reg.size, reg.getAddr());
    auto *wide = fd.setInputVarnode(fd.newVarnode(reg.size,reg.getAddr()));
    int width = 1 << (mode % 4);
    if (mode == 5 || mode == 6) {
      wide = emit(a, mode % 2 ? CPUI_INT_NEGATE : CPUI_COPY, reg.size, {wide})->getOut();
    } else if (mode == 7) {
      wide = emit(a, CPUI_INT_RIGHT, reg.size, {wide,fd.newConstant(4,32)})->getOut();
      width = 4;
    } else if (mode == 8) {
      wide = emit(a, CPUI_INT_XOR, reg.size, {wide,fd.newConstant(reg.size,salt)})->getOut();
      width = 4;
    } else if (mode == 9) {
      emit(a, CPUI_STORE, 0, {fd.newVarnodeSpace(space), in(4, 24), wide});
    } else if (mode == 10) {
      auto *load = emit(a, CPUI_LOAD, 0, {fd.newVarnodeSpace(space), in(4, 24)});
      wide = fd.newVarnodeOut(reg.size, reg.getAddr(), load);
    } else if (mode == 11) {
      auto *piece = emit(a, CPUI_PIECE, 0, {in(8,24), in(8,524352)});
      wide = fd.newVarnodeOut(reg.size, reg.getAddr(), piece);
    }
    if (miss) {
      emit(a, CPUI_SUBPIECE, width, {wide, fd.newConstant(4,0)});
      ret(a,wide);
    }
    else {
      int off = (salt % (reg.size / width)) * width;
      ret(a,emit(a,CPUI_SUBPIECE,width,{wide,fd.newConstant(4,off)})->getOut());
    }
    action.reset(new ActionLaneDivide("base"));
  } else if (name == "stop") {
    ret(a,x);
    for (int i = 0; i < mode; ++i) fd.opDestroy(emit(a,CPUI_COPY,size,{val()}));
    if (miss) fd.stopProcessing();
    action.reset(new ActionStop("base"));
  } else throw LowlevelError("Unknown action");
  if (name != "returnsplit") fd.structureReset();
  action->reset(fd);
  action->perform(fd);
}
} // namespace

namespace ghidra {
void dact_before(const string &action, Funcdata &fd) {
  if (!actions.count(action)) return;
  input = snapshot(action, fd);
  before = dump(action, fd, 0);
}
void dact_after(const string &action, Funcdata &fd, int change) {
  if (!actions.count(action)) return;
  auto after = dump(action, fd, change);
  bool traced = fd.opactdbg_active && !fd.modify_list.empty();
  if (synthetic || traced || before != after || action == "nodejoin")
    cout << "DACT " << input << '\t' << before << '\t' << after << '\t' << traced << '\n';
}
}

int main(int argc, char **argv) {
  if (argc != 3 || string(argv[1]) != "generated") return dact_console_main(argc, argv);
  std::ios::sync_with_stdio(false);
  cin.tie(nullptr);
  try {
    startDecompilerLibrary(argv[2]);
    DocumentStorage store;
    istringstream image(R"(<binaryimage arch="x86:LE:32:default:gcc"><bytechunk space="ram" offset="0">c3</bytechunk></binaryimage>)");
    store.registerTag(store.parseDocument(image)->getRoot());
    std::unique_ptr<Architecture> arch(ArchitectureCapability::getCapability("xml")->buildArchitecture("dact", "", &cerr));
    arch->init(store);
    synthetic = true;
    string name;
    int mode;
    uintb salt;
    while (cin >> name >> mode >> salt) {
      Funcdata fd("dact", "dact", arch->symboltab->getGlobalScope(), Address(arch->getDefaultCodeSpace(), 0), nullptr);
      generated(fd, name, mode, salt);
    }
  } catch (const LowlevelError &err) { cerr << err.explain << '\n'; return 1; }
    catch (const std::exception &err) { cerr << err.what() << '\n'; return 1; }
}
