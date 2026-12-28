// Run the original ActionStackPtrFlow on generated and fixture p-code.
#define main dcall_console_main
#include "consolemain.cc"
#undef main
#include "coreaction.hh"
#include "comment.hh"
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
      Varnode::addrforce | Varnode::directwrite | Varnode::unaffected | Varnode::annotation);
}

void node(ostream &out, const Varnode *v) {
  if (!v) { out << '-'; return; }
  out << space_id(v->getSpace()) << ':' << offset(v) << ':' << v->getSize() << ':' << node_flags(v);
  if (v->isWritten()) out << '/' << v->getDef()->getTime();
}

vector<FuncCallSpecs *> calls(const Funcdata &fd) {
  vector<FuncCallSpecs *> result;
  for (int4 i = 0; i < fd.numCalls(); ++i) result.push_back(fd.getCallSpecs(i));
  for (auto it = fd.beginOpAlive(); it != fd.endOpAlive(); ++it) {
    if ((*it)->code() != CPUI_CALL && (*it)->code() != CPUI_CALLIND) continue;
    auto *fc = fd.getCallSpecs(*it);
    if (fc && find(result.begin(), result.end(), fc) == result.end()) result.push_back(fc);
  }
  return result;
}

int warning(const Funcdata &fd) {
  auto &db = *fd.getArch()->commentdb;
  for (auto it = db.beginComment(fd.getAddress()); it != db.endComment(fd.getAddress()); ++it) {
    const auto &msg = (*it)->getText();
    if (msg.find("Stack frame is not setup normally: ") != string::npos) return 1;
    if (msg.find("Unable to track spacebase fully for ") != string::npos) return 2;
  }
  return 0;
}

void datatype(ostream &out, const Datatype *t) {
  if (!t) { out << int(TYPE_UNKNOWN) << " 0"; return; }
  const auto meta = t->getMetatype();
  out << int(meta) << ' ' << (meta == TYPE_VOID || meta == TYPE_UNKNOWN ? 0 : t->getId());
}

void parameter(ostream &out, const ProtoParameter *p) {
  const auto &loc = p->getAddress();
  out << ' ' << space_id(loc.getSpace()) << ' ' << loc.getOffset() << ' ' << p->getSize() << ' ';
  datatype(out, p->getType());
  out << ' ' << p->isTypeLocked() << ' ' << p->isSizeTypeLocked()
      << ' ' << p->isHiddenReturn() << ' ' << p->isThisPointer();
}

void prototype(ostream &out, const FuncProto &proto) {
  out << ' ' << (proto.hasModel() ? proto.getModelName() : "-") << ' ' << uint4(proto.getExtraPop())
      << ' ' << proto.isModelLocked() << ' ' << proto.isInputLocked() << ' ' << proto.hasThisPointer();
  parameter(out, proto.getOutput());
  out << ' ' << proto.numParams();
  for (int4 i = 0; i < proto.numParams(); ++i) parameter(out, proto.getParam(i));
}

bool prototype_action(const string &action) {
  return action == "inputprototype" || action == "outputprototype" || action == "normalizesetup";
}

string dump(const string &action, const Funcdata &fd, int change, bool finished) {
  ostringstream out;
  out << change << ':' << finished << ':' << warning(fd);
  for (auto *fc : calls(fd))
    out << " C" << fc->getOp()->getTime() << ':' << fc->getEffectiveExtraPop();
  auto &cfg = fd.getBasicBlocks();
  for (int4 i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << " B" << i;
    for (int4 j = 0; j < b->sizeOut(); ++j) out << '>' << b->getOut(j)->getIndex();
    for (auto it = b->beginOp(); it != b->endOp(); ++it) {
      auto *op = *it;
      out << ' ' << op->getAddr().getOffset() << ':' << op->getTime() << ':' << int(op->code());
      if (op->isBooleanFlip()) out << '~';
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
  if (prototype_action(action)) { out << " P"; prototype(out, fd.getFuncProto()); }
  return out.str();
}

string snapshot(const string &action, const Funcdata &fd, bool finished) {
  ostringstream out;
  auto *arch = fd.getArch();
  auto *ss = arch->getStackSpace();
  const auto *sp = ss && ss->numSpacebase() ? &ss->getSpacebase(0) : nullptr;
  auto *model = arch->evalfp_called ? arch->evalfp_called : arch->defaultfp;
  out << action << ' ' << fd.getAddress().getOffset() << ' ' << space_id(arch->getDefaultCodeSpace()) << ' '
      << space_id(arch->getUniqueSpace()) << ' ' << space_id(ss) << ' '
      << (sp ? space_id(sp->space) : none) << ' ' << (sp ? sp->offset : 0) << ' '
      << (sp ? sp->size : 0) << ' ' << uint4(model->getExtraPop()) << ' '
      << finished << ' ' << warning(fd);
  auto call_list = calls(fd);
  out << ' ' << call_list.size();
  for (auto *fc : call_list) {
    out << ' ' << fc->getOp()->getTime() << ' ' << uint4(fc->getExtraPop()) << ' '
        << uint4(fc->getEffectiveExtraPop()) << ' ' << uint4(fc->getStackPlaceholderSlot());
  }

  if (prototype_action(action)) {
    out << ' ' << fd.isHighOn();
    prototype(out, fd.getFuncProto());
  }

  const auto &cfg = fd.getBasicBlocks();
  out << ' ' << cfg.getSize();
  for (int4 i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << ' ' << b->getStart().getOffset() << ' ' << b->getStop().getOffset();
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
    if (prototype_action(action)) {
      out << ' ';
      datatype(out, fd.isHighOn() && !v->isFree() ? v->getHigh()->getType() : nullptr);
    }
  }

  out << ' ' << ops.size();
  for (auto *op : ops) {
    out << ' ' << op->getTime() << ' ' << op->getAddr().getOffset() << ' ' << int(op->code()) << ' '
        << op->isBooleanFlip() << ' ' << op->getHaltType() << ' ' << op->numInput() << ' '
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

map<const Funcdata *, bool> flow_finished;
string before, input;

PcodeOp *emit(Funcdata &fd, BlockBasic *block, OpCode code, VarnodeData dst,
              const vector<Varnode *> &ins, uintb pc) {
  auto *op = fd.newOp(ins.size(), Address(fd.getArch()->getDefaultCodeSpace(), pc));
  fd.opSetOpcode(op, code);
  if (dst.space) fd.newVarnodeOut(dst.size, dst.getAddr(), op);
  for (uint4 i = 0; i < ins.size(); ++i) fd.opSetInput(op, ins[i], i);
  fd.opInsertEnd(op, block);
  return op;
}

void generated(Funcdata &fd, int mode, uintb salt) {
  auto &arch = *fd.getArch();
  arch.commentdb->clearType(fd.getAddress(), ~0U);
  auto *stackspace = arch.getStackSpace();
  VarnodeData sp = stackspace->getSpacebase(0);
  VarnodeData temp = {arch.getUniqueSpace(), 0x9000, sp.size};
  VarnodeData noout = {nullptr, 0, 0};
  arch.defaultfp->setExtraPop(mode == 18 ? 4 : ProtoModel::extrapop_unknown);
  arch.evalfp_called = nullptr;
  auto *space = arch.getDefaultCodeSpace();
  auto &cfg = const_cast<BlockGraph &>(fd.getBasicBlocks());
  uintb pc = salt % 0x1000000;
  auto *entry = cfg.newBlockBasic(&fd);
  fd.setBasicBlockRange(entry, Address(space, pc), Address(space, pc + 32));
  cfg.setStartBlock(entry);

  auto add = [&](BlockBasic *b, OpCode code, VarnodeData dst, const vector<Varnode *> &ins) {
    return emit(fd, b, code, dst, ins, pc++);
  };
  auto constant = [&](uintb val) { return fd.newConstant(sp.size, val & calc_mask(sp.size)); };
  auto loc = [&](VarnodeData data) { return fd.newVarnode(data.size, data.getAddr()); };

  Varnode *base = nullptr;
  if (mode == 19) {
    add(entry, CPUI_COPY, sp, {constant(salt)});
  } else if (mode != 20) {
    base = fd.setInputVarnode(loc(sp));
  }
  vector<std::unique_ptr<FuncCallSpecs>> specs;
  if (mode < 7 || mode == 18 || mode == 21) {
    auto *first = add(entry, mode == 1 ? CPUI_INT_AND : CPUI_INT_ADD, sp,
                      mode == 2 ? vector<Varnode *>{constant(salt), base} : vector<Varnode *>{base, constant(salt)});
    if (mode == 3 || mode == 4 || mode == 5 || mode == 21) {
      auto *call = add(entry, CPUI_CALL, noout, {fd.newCodeRef(Address(space, pc + 64))});
      if (mode != 5) {
        specs.emplace_back(new FuncCallSpecs(call));
        specs.back()->setExtraPop(mode == 3 ? 12 : ProtoModel::extrapop_unknown);
        fd.opSetInput(call, fd.newVarnodeCallSpecs(specs.back().get()), 0);
      }
      first = add(entry, CPUI_INDIRECT, sp, {first->getOut(), fd.newVarnodeIop(call)});
    }
    if (mode == 6 || mode == 21) {
      add(entry, CPUI_INT_XOR, sp, {first->getOut(), constant(salt ^ 0x155)});
    }
    add(entry, CPUI_COPY, sp, {first->getOut()});
  } else if (mode >= 7 && mode <= 17) {
    auto *tail = entry;
    auto *ptr = add(entry, CPUI_INT_ADD, temp, {base, constant(salt)})->getOut();
    auto space_constant = [&]() { return fd.newVarnodeSpace(space); };
    Varnode *stored = mode == 12 ? loc(temp) : (mode == 11 ? base : constant(salt + 43));
    add(entry, CPUI_STORE, noout, {space_constant(), ptr, stored});
    temp.offset += sp.size;
    if (mode == 9 || mode == 10) {
      auto *other = add(entry, CPUI_INT_ADD, temp, {base, constant(salt + (mode == 9 ? 1 : 8))})->getOut();
      add(entry, CPUI_STORE, noout, {space_constant(), other, constant(30)});
    }
    if (mode == 13) add(entry, CPUI_STORE, noout, {space_constant(), constant(0), constant(1)});
    if (mode == 14) add(entry, CPUI_CALLIND, noout, {constant(0)});
    if (mode == 15) add(entry, CPUI_COPY, {stackspace, 8, sp.size}, {constant(0)});
    if (mode == 16 || mode == 17) {
      tail = cfg.newBlockBasic(&fd);
      fd.setBasicBlockRange(tail, Address(space, pc), Address(space, pc + 32));
      cfg.addEdge(entry, tail);
      if (mode == 17) {
        auto *path = cfg.newBlockBasic(&fd);
        fd.setBasicBlockRange(path, Address(space, pc + 64), Address(space, pc + 96));
        cfg.addEdge(entry, path);
        cfg.addEdge(path, tail);
      }
    }
    temp.offset += sp.size;
    auto *loaded = add(tail, CPUI_LOAD, temp, {space_constant(), ptr})->getOut();
    if (mode == 8) {
      temp.offset += sp.size;
      loaded = add(tail, CPUI_INT_MULT, temp, {loaded, constant(~uintb(0))})->getOut();
    }
    add(tail, CPUI_INT_ADD, sp, mode == 11 ? vector<Varnode *>{loaded, base} : vector<Varnode *>{base, loaded});
  } else if (mode >= 22) {
    auto *left = add(entry, CPUI_INT_ADD, sp, {base, constant(salt)})->getOut();
    auto *right = add(entry, CPUI_COPY, sp, {left})->getOut();
    auto *middle = cfg.newBlockBasic(&fd);
    auto *tail = cfg.newBlockBasic(&fd);
    fd.setBasicBlockRange(middle, Address(space, pc), Address(space, pc + 9));
    fd.setBasicBlockRange(tail, Address(space, pc + 10), Address(space, pc + 32));
    cfg.addEdge(entry, middle);
    cfg.addEdge(entry, tail);
    cfg.addEdge(middle, tail);
    if (mode == 23) right = add(middle, CPUI_COPY, temp, {right})->getOut();
    add(tail, CPUI_MULTIEQUAL, sp, {left, right});
  }
  ActionStackPtrFlow action("stackptrflow", stackspace);
  action.reset(fd);
  flow_finished[&fd] = false;
  action.perform(fd);
  if (mode == 7 || mode == 18) action.perform(fd);
}
} // namespace

// The lane build inserts these observers around Action::apply.
namespace ghidra {
void dcall_before(const string &action, const Funcdata &fd) {
  if (action == "start") flow_finished[&fd] = false;
  if (action != "stackptrflow" && !prototype_action(action)) return;
  input = snapshot(action, fd, flow_finished[&fd]);
  before = dump(action, fd, 0, flow_finished[&fd]);
}
void dcall_after(const string &action, const Funcdata &fd, int change) {
  if (action != "stackptrflow" && !prototype_action(action)) return;
  if (action == "stackptrflow" && change == 0) flow_finished[&fd] = true;
  cout << "DCALL " << input << '\t' << before << '\t' << dump(action, fd, change, flow_finished[&fd]) << '\n';
}
} // namespace ghidra

int main(int argc, char **argv) {
  if (argc != 3 || string(argv[1]) != "generated") return dcall_console_main(argc, argv);
  std::ios::sync_with_stdio(false);
  cin.tie(nullptr);
  try {
    startDecompilerLibrary(argv[2]);
    DocumentStorage store;
    istringstream image(R"(<binaryimage arch="x86:LE:32:default:gcc"><bytechunk space="ram" offset="0">c3</bytechunk></binaryimage>)");
    store.registerTag(store.parseDocument(image)->getRoot());
    std::unique_ptr<Architecture> arch(ArchitectureCapability::getCapability("xml")->buildArchitecture("dcall", "", &cerr));
    arch->init(store);
    int mode;
    uintb salt;
    while (cin >> mode >> salt) {
      Funcdata fd("dcall", "dcall", arch->symboltab->getGlobalScope(), Address(arch->getDefaultCodeSpace(), 0), nullptr);
      generated(fd, mode, salt);
    }
  } catch (const LowlevelError &err) { cerr << err.explain << '\n'; return 1; }
    catch (const std::exception &err) { cerr << err.what() << '\n'; return 1; }
}
