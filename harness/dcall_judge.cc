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
    default: break;
  }
  if (v->isConstant() && !v->hasNoDescend()) {
    auto *op = *v->beginDescend();
    if ((op->code() == CPUI_LOAD || op->code() == CPUI_STORE || op->code() == CPUI_SEGMENTOP)
        && op->getIn(0) == v) return space_id(v->getSpaceFromConst());
  }
  return v->getOffset();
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
  out << ' ' << space_id(loc.getSpace()) << ' ' << (loc.isInvalid() ? 0 : loc.getOffset())
      << ' ' << (p->getType()->getMetatype() == TYPE_VOID ? 0 : p->getSize()) << ' ';
  datatype(out, p->getType());
  out << ' ' << p->isTypeLocked() << ' ' << p->isSizeTypeLocked()
      << ' ' << p->isHiddenReturn() << ' ' << p->isThisPointer();
}

void prototype(ostream &out, const FuncProto &proto) {
  out << ' ' << (proto.hasModel() ? proto.getModelName() : "-") << ' ' << uint4(proto.getExtraPop())
      << ' ' << proto.isModelLocked() << ' ' << proto.isInputLocked() << ' ' << proto.hasThisPointer()
      << ' ' << proto.isDotdotdot();
  parameter(out, proto.getOutput());
  out << ' ' << proto.numParams();
  for (int4 i = 0; i < proto.numParams(); ++i) parameter(out, proto.getParam(i));
}

bool prototype_action(const string &action) {
  return action == "inputprototype" || action == "outputprototype" || action == "normalizesetup" || action == "activeparam" || action == "likelytrash" ||
      action == "unjustparams" || action == "activereturn" || action == "prototypetypes";
}

bool selected(const string &action) {
  return prototype_action(action) || action == "stackptrflow" || action == "shadowvar" ||
      action == "multicse" || action == "extrapopsetup" || action == "constbase";
}

void trials(ostream &out, FuncCallSpecs *fc, bool result) {
  auto *active = result ? fc->getActiveOutput() : fc->getActiveInput();
  out << ' ' << (result ? fc->isOutputActive() : fc->isInputActive()) << ' ' << active->getNumPasses() << ' ' << active->getMaxPass()
      << ' ' << active->isFullyChecked() << ' ' << active->needsFinalCheck()
      << ' ' << active->getNumTrials();
  for (int4 i = 0; i < active->getNumTrials(); ++i) {
    const auto &t = active->getTrial(i);
    const uint4 flags = uint4(t.isChecked()) | (uint4(t.isUsed()) << 1) |
        (uint4(t.isDefinitelyNotUsed()) << 2) | (uint4(t.isActive()) << 3) |
        (uint4(t.isUnref()) << 4) | (uint4(t.isKilledByCall()) << 5) |
        (uint4(t.isRemFormed()) << 6) | (uint4(t.isIndCreateFormed()) << 7) |
        (uint4(t.hasCondExeEffect()) << 8) | (uint4(t.hasAncestorRealistic()) << 9) |
        (uint4(t.hasAncestorSolid()) << 10);
    out << ' ' << space_id(t.getAddress().getSpace()) << ' ' << t.getAddress().getOffset()
        << ' ' << t.getSize() << ' ' << uint4(t.getSlot()) << ' ' << flags;
  }
}

string dump(const string &action, const Funcdata &fd, int change, bool finished) {
  ostringstream out;
  out << change << ':' << finished << ':' << warning(fd);
  for (auto *fc : calls(fd)) {
    out << " C" << fc->getOp()->getTime() << ':' << fc->getEffectiveExtraPop();
    if (action == "activeparam" || action == "activereturn") {
      out << " T";
      trials(out, fc, action == "activereturn");
      prototype(out, *fc);
    }
  }
  auto &cfg = fd.getBasicBlocks();
  for (int4 i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << " B" << i << ':' << b->getStart().getOffset() << ':' << b->getStop().getOffset();
    for (int4 j = 0; j < b->sizeIn(); ++j) out << '<' << b->getIn(j)->getIndex();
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
  if (action == "prototypetypes") {
    auto *active = fd.getActiveOutput();
    out << " R" << (active != nullptr) << ':' << (active ? active->getMaxPass() : 0);
  }
  return out.str();
}

string snapshot(const string &action, const Funcdata &fd, bool finished) {
  ostringstream out;
  auto *arch = fd.getArch();
  auto *ss = arch->getStackSpace();
  const auto *sp = ss && ss->numSpacebase() ? &ss->getSpacebase(0) : nullptr;
  auto *model = arch->evalfp_called ? arch->evalfp_called : arch->defaultfp;
  out << action << ' ' << fd.getAddress().getOffset() << ' ' << space_id(arch->getDefaultCodeSpace()) << ' '
      << space_id(arch->getUniqueSpace()) << ' ' << fd.vbank.uniqid << ' ' << fd.obank.getUniqId()
      << ' ' << space_id(ss) << ' '
      << (sp ? space_id(sp->space) : none) << ' ' << (sp ? sp->offset : 0) << ' '
      << (sp ? sp->size : 0) << ' ' << uint4(model->getExtraPop()) << ' '
      << finished << ' ' << warning(fd);
  auto call_list = calls(fd);
  out << ' ' << call_list.size();
  for (auto *fc : call_list) {
    out << ' ' << fc->getOp()->getTime() << ' ' << uint4(fc->getExtraPop()) << ' '
        << uint4(fc->getEffectiveExtraPop()) << ' ' << uint4(fc->getStackPlaceholderSlot());
    if (action == "activeparam" || action == "activereturn") {
      const auto &entry = fc->getEntryAddress();
      out << ' ' << !entry.isInvalid() << ' ' << (entry.isInvalid() ? 0 : entry.getOffset())
          << ' ' << fc->getSpacebaseOffset();
      trials(out, fc, action == "activereturn");
      prototype(out, *fc);
    }
  }
  if (action == "activeparam" || action == "activereturn") {
    out << ' ' << arch->translate->isBigEndian() << ' ' << arch->trim_recurse_max
        << ' ' << (fd.getActiveOutput() != nullptr) << ' ' << fd.isDoublePrecisOn();
  }

  if (prototype_action(action)) {
    out << ' ' << fd.isHighOn();
    prototype(out, fd.getFuncProto());
  }
  if (action == "constbase") {
    const auto &tracked = arch->context->getTrackedSet(fd.getAddress());
    out << ' ' << (fd.getFuncProto().getInjectUponEntry() >= 0) << ' ' << tracked.size();
    for (auto &item : tracked)
      out << ' ' << space_id(item.loc.space) << ' ' << item.loc.offset << ' ' << item.loc.size << ' ' << item.val;
  }
  if (action == "prototypetypes") {
    auto *active = fd.getActiveOutput();
    out << ' ' << (active != nullptr) << ' ' << (active ? active->getMaxPass() : 0) << ' '
        << (arch->getDefaultCodeSpace()->isTruncated() && ss ? ss->numSpacebase() : 0);
    for (int4 i = 0; ss && arch->getDefaultCodeSpace()->isTruncated() && i < ss->numSpacebase(); ++i) {
      const auto &trunc = ss->getSpacebase(i);
      const auto &full = ss->getSpacebaseFull(i);
      out << ' ' << space_id(trunc.space) << ' ' << trunc.offset << ' ' << trunc.size
          << ' ' << space_id(full.space) << ' ' << full.offset << ' ' << full.size;
    }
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
        << op->isBooleanFlip() << ' ' << (op->getHaltType() |
            (op->isIndirectCreation() ? 0x8000000 : 0) | (op->isIndirectStore() ? 0x80000000 : 0))
        << ' ' << op->isIncidentalCopy() << ' ' << op->isStoreUnmapped() << ' ' << op->numInput() << ' '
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
  if (mode >= 800 && mode < 900) {
    fd.startProcessing();
    auto *fc = fd.getCallSpecs(0);
    fc->setInternal(arch.defaultfp, arch.types->getTypeVoid());
    fc->initActiveOutput();
    auto eax = arch.translate->getRegister("EAX");
    auto edx = arch.translate->getRegister("EDX");
    auto *call = fc->getOp();
    const auto add_trial = [&](const VarnodeData &reg) {
      fc->getActiveOutput()->registerTrial(reg.getAddr(), reg.size);
      return fd.newIndirectCreation(call, reg.getAddr(), reg.size, true)->getOut();
    };
    auto *lo = mode % 4 != 0 ? add_trial(eax) : nullptr;
    auto *hi = mode % 4 >= 2 ? add_trial(edx) : nullptr;
    if (mode % 4 == 3) {
      auto *concat = fd.newOp(2, call->getAddr());
      fd.opSetOpcode(concat, CPUI_PIECE);
      fd.opSetInput(concat, hi, 0);
      fd.opSetInput(concat, lo, 1);
      fd.newUniqueOut(lo->getSize() + hi->getSize(), concat);
      fd.opInsertAfter(concat, call);
    }
    fd.opInsertInput(call, fd.newConstant(4, salt), call->numInput());
    flow_finished[&fd] = false;
    ActionActiveReturn action("protorecovery");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 600 && mode < 700) {
    fd.startProcessing();
    auto *fc = fd.getCallSpecs(0);
    fc->setInternal(arch.defaultfp, arch.types->getTypeVoid());
    const int variation = int(salt & 0x7fff) * 4 + 4;
    const int pop[] = {0, variation, variation + 12, ProtoModel::extrapop_unknown,
                       -variation, variation + 8, variation + 16, variation + 24};
    fc->setExtraPop(pop[mode % 8]);
    fd.opInsertInput(fc->getOp(), fd.newConstant(4, salt), fc->getOp()->numInput());
    flow_finished[&fd] = false;
    ActionExtraPopSetup action("base", arch.getStackSpace());
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 400 && mode < 500) {
    fd.startProcessing();
    auto *fc = fd.getCallSpecs(0);
    auto *model = arch.getModel("__regparm3");
    fc->setInternal(model, arch.types->getTypeVoid());
    fc->initActiveInput();
    const auto edx = arch.translate->getRegister("EDX");
    const auto eax = arch.translate->getRegister("EAX");
    auto *call = fc->getOp();
    auto arg = [&](const VarnodeData &reg, uintb val) {
      auto *copy = fd.newOp(1, call->getAddr());
      fd.opSetOpcode(copy, CPUI_COPY);
      fd.opSetInput(copy, fd.newConstant(reg.size, val), 0);
      auto *out = fd.newVarnodeOut(reg.size, reg.getAddr(), copy);
      fd.opInsertBefore(copy, call);
      fd.opInsertInput(call, out, call->numInput());
      fc->getActiveInput()->registerTrial(reg.getAddr(), reg.size);
    };
    if (mode % 4 != 3) arg(eax, salt);
    if (mode % 4 != 0) arg(edx, salt ^ 0x31);
    fc->getActiveInput()->setMaxPass(mode % 2 == 0 ? 0 : 2);
    ActionActiveParam action("protorecovery");
    action.reset(fd);
    flow_finished[&fd] = false;
    action.perform(fd);
    if (mode % 2 != 0) { action.perform(fd); action.perform(fd); }
    return;
  }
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

  if (mode >= 500 && mode < 600) {
    auto *a = cfg.newBlockBasic(&fd);
    auto *b = cfg.newBlockBasic(&fd);
    auto *join = cfg.newBlockBasic(&fd);
    fd.setBasicBlockRange(a, Address(space, pc + 8), Address(space, pc + 15));
    fd.setBasicBlockRange(b, Address(space, pc + 16), Address(space, pc + 23));
    fd.setBasicBlockRange(join, Address(space, pc + 24), Address(space, pc + 31));
    cfg.addEdge(entry, a);
    cfg.addEdge(entry, b);
    cfg.addEdge(a, join);
    cfg.addEdge(b, join);
    auto *left = fd.setInputVarnode(loc({sp.space, sp.offset + 12, sp.size}));
    auto *right = fd.setInputVarnode(loc({sp.space, sp.offset + 20, sp.size}));
    auto *other = fd.setInputVarnode(loc({sp.space, sp.offset + 28, sp.size}));
    auto *first = emit(fd, join, CPUI_MULTIEQUAL, temp, {left, right}, pc + 24)->getOut();
    temp.offset += sp.size;
    auto *second = emit(fd, join, CPUI_MULTIEQUAL, temp, {left, mode % 4 == 3 ? other : right}, pc + 24)->getOut();
    if (mode % 4 == 2) {
      emit(fd, join, CPUI_RETURN, noout, {constant(0), second}, pc + 26);
    } else {
      temp.offset += sp.size;
      emit(fd, join, CPUI_INT_XOR, temp, {first, second}, pc + 26);
    }
    flow_finished[&fd] = false;
    if (mode < 550) {
      ActionShadowVar action("base");
      action.reset(fd);
      action.perform(fd);
    } else {
      ActionMultiCse action("base");
      action.reset(fd);
      action.perform(fd);
    }
    return;
  }
  if (mode >= 900) {
    flow_finished[&fd] = false;
    if (mode < 950) {
      auto &set = arch.context->getTrackedDefault();
      set.clear();
      if (mode % 4 != 3) {
        TrackedContext context;
        context.loc = arch.translate->getRegister("EAX");
        context.val = salt & calc_mask(context.loc.size);
        set.push_back(context);
        if (mode % 4 == 2) {
          context.loc = arch.translate->getRegister("EDX");
          context.val ^= 0x68;
          set.push_back(context);
        }
      }
      add(entry, CPUI_RETURN, noout, {constant(0)});
      ActionConstbase action("base");
      action.reset(fd);
      action.perform(fd);
    } else {
      auto *reg = fd.newVarnode(sp.size, sp.getAddr());
      add(entry, CPUI_RETURN, noout, {mode % 4 == 3 ? constant(0) : reg});
      if (mode % 2 == 0) {
        PrototypePieces pieces;
        pieces.model = arch.getModel("__regparm3");
        pieces.firstVarArgSlot = -1;
        pieces.outtype = mode % 4 == 0 ? arch.types->getBase(4, TYPE_INT) : arch.types->getTypeVoid();
        pieces.intypes.push_back(arch.types->getBase(1 + (mode % 4), TYPE_UINT));
        pieces.innames.push_back("arg");
        fd.getFuncProto().setPieces(pieces);
      }
      ActionPrototypeTypes action("protorecovery");
      action.reset(fd);
      action.perform(fd);
    }
    return;
  }
  if (mode >= 700 && mode < 800) {
    flow_finished[&fd] = false;
    auto reg = arch.translate->getRegister("EAX");
    if (mode < 750) {
      auto *vn = fd.setInputVarnode(loc(reg));
      if (mode % 4 == 3) vn->setFlags(Varnode::typelock);
      if (mode % 4 == 2) {
        auto *trunc = add(entry, CPUI_SUBPIECE, {temp.space, temp.offset, 2}, {vn, constant(0)});
        vn = trunc->getOut();
      }
      const uint4 width = vn->getSize();
      const uintb mask = calc_mask(width);
      add(entry, CPUI_INT_AND, {temp.space, temp.offset + 16, width},
          {vn, fd.newConstant(width, (mask << ((mode % 2 + 1) * 8)) & mask)});
      ActionLikelyTrash action("base");
      action.reset(fd);
      action.perform(fd);
    } else {
      fd.getFuncProto().setModel(arch.getModel("__regparm3"));
      if (mode % 4 != 3) reg.offset += 1;
      reg.size = 1;
      auto *input = fd.setInputVarnode(loc(reg));
      add(entry, CPUI_COPY, {temp.space, temp.offset, 1}, {input});
      ActionUnjustifiedParams action("protorecovery");
      action.reset(fd);
      action.perform(fd);
    }
    return;
  }
  if (mode >= 100) {
    auto &proto = fd.getFuncProto();
    proto.setModel(arch.defaultfp);
    VarnodeData parameter = {stackspace, 4 + ((mode - 100) % 4) * 4U, sp.size};
    auto *param = fd.setInputVarnode(loc(parameter));
    if (mode % 8 != 7) add(entry, CPUI_COPY, temp, {param});
    auto *ret = add(entry, CPUI_RETURN, noout, {constant(0)});
    ParameterPieces result;
    result.addr = temp.getAddr();
    result.type = arch.types->getBase(sp.size, TYPE_UINT);
    result.flags = 0;
    if (mode >= 200 && mode < 300) {
      if (mode % 3 != 0) fd.opInsertInput(ret, param, 1);
      proto.setOutput(result);
      if (mode % 7 == 0) proto.setOutputLock(true);
      ActionOutputPrototype action("localrecovery");
      action.reset(fd);
      action.perform(fd);
    } else if (mode >= 300) {
      proto.setInputLock(true);
      proto.setOutput(result);
      proto.setOutputLock(true);
      ActionNormalizeSetup action("normalanalysis");
      action.reset(fd);
      action.perform(fd);
    } else {
      if (mode % 8 == 6) proto.setInputLock(true);
      ActionInputPrototype action("fixateproto");
      action.reset(fd);
      action.perform(fd);
    }
    return;
  }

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
  if (!selected(action)) return;
  input = snapshot(action, fd, flow_finished[&fd]);
  before = dump(action, fd, 0, flow_finished[&fd]);
}
void dcall_after(const string &action, const Funcdata &fd, int change) {
  if (!selected(action)) return;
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
    istringstream image(R"(<binaryimage arch="x86:LE:32:default:gcc"><bytechunk space="ram" offset="0">e801000000c3c3</bytechunk></binaryimage>)");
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
