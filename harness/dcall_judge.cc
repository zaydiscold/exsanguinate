// Run the original core actions on generated and fixture p-code.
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
      Varnode::incidental_copy | Varnode::return_address | Varnode::indirect_creation |
      Varnode::precislo | Varnode::precishi);
}

void node(ostream &out, const Varnode *v) {
  if (!v) { out << '-'; return; }
  out << space_id(v->getSpace()) << ':' << offset(v) << ':' << v->getSize() << ':' << node_flags(v);
  if (v->isWritten()) out << '/' << v->getDef()->getTime();
  if (v->isSpacebasePlaceholder()) out << '?';
  if (v->isLockedInput()) out << '~';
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
  if (!proto.hasModel() && !proto.store) {
    out << " - 32768 0 0 0 0 4294967295 0 0 17 0 0 0 0 0 0";
    return;
  }
  out << ' ' << (proto.hasModel() ? proto.getModelName() : "-") << ' ' << uint4(proto.getExtraPop())
      << ' ' << proto.isModelLocked() << ' ' << proto.isInputLocked() << ' ' << proto.hasThisPointer()
      << ' ' << proto.isDotdotdot();
  parameter(out, proto.getOutput());
  out << ' ' << proto.numParams();
  for (int4 i = 0; i < proto.numParams(); ++i) parameter(out, proto.getParam(i));
}

bool link_action(const string &action) {
  return action == "funclink" || action == "funclink_outonly";
}

bool call_action(const string &action) {
  return link_action(action) || action == "activeparam" || action == "activereturn" ||
      action == "paramdouble" || action == "defaultparams" || action == "deindirect";
}

bool prototype_action(const string &action) {
  return action == "inputprototype" || action == "outputprototype" || action == "normalizesetup" || action == "activeparam" || action == "likelytrash" ||
      action == "unjustparams" || action == "activereturn" || action == "prototypetypes" || link_action(action) ||
      action == "paramdouble" || action == "defaultparams" || action == "internalstorage" || action == "prototypewarnings" || action == "deindirect";
}

bool selected(const string &action) {
  return prototype_action(action) || action == "stackptrflow" || action == "shadowvar" ||
      action == "multicse" || action == "extrapopsetup" || action == "constbase" ||
      action == "spacebase" || action == "varnodeprops" || action == "forcegoto" || action == "switchnorm" ||
      action == "segmentize" || action == "starttypes" || action == "startcleanup";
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

void switch_state(ostream &out, const JumpTable *table) {
  out << ' ' << table->getIndirectOp()->getTime() << ' ' << table->getSwitchVarConsume()
      << ' ' << uint4(table->getDefaultBlock()) << ' ' << table->hasFoldedDefault()
      << ' ' << table->addresstable.size();
  for (const auto &target : table->addresstable) out << ' ' << target.getOffset();
  out << ' ' << table->label.size();
  for (auto value : table->label) out << ' ' << value;
  out << ' ' << table->block2addr.size();
  for (const auto &pair : table->block2addr) out << ' ' << pair.blockPosition << ' ' << pair.addressIndex;
}

map<const Funcdata *, bool> segment_finished;

set<string> diagnostics(const Funcdata &fd) {
  set<string> rows;
  auto &db = *fd.getArch()->commentdb;
  for (auto it = db.beginComment(fd.getAddress()); it != db.endComment(fd.getAddress()); ++it) {
    const auto *c = *it;
    if (c->getType() != Comment::warning && c->getType() != Comment::warningheader) continue;
    const auto &addr = c->getAddr();
    rows.insert(std::to_string(c->getType()) + ':' + std::to_string(addr.isInvalid() ? 0 : addr.getOffset()) + ':' + c->getText());
  }
  return rows;
}

void text_record(ostream &out, const string &value) {
  out << ' ' << value.size();
  for (unsigned char ch : value) out << ' ' << unsigned(ch);
}

void warning_flags(ostream &out, const FuncProto &proto) {
  out << ' ' << proto.hasInputErrors() << ' ' << proto.hasOutputErrors() << ' ' << proto.hasCustomStorage();
}

void deindirect_proto(ostream &out, const FuncProto &proto) {
  out << ' ' << proto.isOverride() << ' ' << proto.isInline() << ' ' << proto.isNoReturn();
  warning_flags(out, proto);
}

void deindirect_inputs(ostream &out, const Funcdata &fd, const vector<FuncCallSpecs *> &call_list) {
  const auto *arch = fd.getArch();
  auto *space = fd.getAddress().getSpace();
  const auto *scope = fd.getScopeLocal()->getParent();
  const auto align = arch->funcptr_align;
  out << ' ' << fd.hasTypeRecoveryStarted() << ' ' << fd.hasRestartPending() << ' ' << align;
  for (const auto *fc : call_list) {
    deindirect_proto(out, *fc);
    const auto *op = fc->getOp();
    const auto indirect = op->code() == CPUI_CALLIND;
    const auto *vn = op->getIn(0);
    const auto *ct = vn->getTypeReadFacing(op);
    const FuncProto *pointer = nullptr;
    if (indirect && ct->getMetatype() == TYPE_PTR) {
      const auto *ptr = static_cast<const TypePointer *>(ct)->getPtrTo();
      if (ptr->getMetatype() == TYPE_CODE) pointer = static_cast<const TypeCode *>(ptr)->getPrototype();
    }
    out << ' ' << (pointer != nullptr);
    if (pointer) { prototype(out, *pointer); deindirect_proto(out, *pointer); }
    while (indirect && vn->isWritten() && vn->getDef()->code() == CPUI_COPY) vn = vn->getDef()->getIn(0);
    const auto external = vn->isPersist() && vn->isExternalRef();
    const Funcdata *callee = nullptr;
    if (indirect && external) callee = scope->queryExternalRefFunction(vn->getAddr());
    else if (indirect && vn->isConstant()) {
      const auto address = AddrSpace::addressToByte(vn->getOffset(), space->getWordSize());
      callee = scope->queryFunction(Address(space, (address >> align) << align));
    }
    out << ' ' << (callee != nullptr);
    if (callee) {
      out << ' ' << callee->getAddress().getOffset() << ' ' << external << ' ' << (external ? vn->getOffset() : 0);
      text_record(out, callee->getDisplayName());
      prototype(out, callee->getFuncProto());
      deindirect_proto(out, callee->getFuncProto());
    }
  }
}

string dump(const string &action, const Funcdata &fd, int change, bool finished) {
  ostringstream out;
  out << change << ':' << finished << ':' << warning(fd);
  for (auto *fc : calls(fd)) {
    out << " C" << fc->getOp()->getTime() << ':' << fc->getEffectiveExtraPop();
    if (call_action(action)) {
      out << " T";
      trials(out, fc, action == "activereturn");
      prototype(out, *fc);
      if (link_action(action)) out << " K" << fc->getStackPlaceholderSlot() << ':'
          << fc->isOutputActive() << ':' << fc->isStackOutputLock();
    }
  }
  auto &cfg = fd.getBasicBlocks();
  for (int4 i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << " B" << i << ':' << b->getStart().getOffset() << ':' << b->getStop().getOffset();
    for (int4 j = 0; j < b->sizeIn(); ++j) out << '<' << b->getIn(j)->getIndex();
    for (int4 j = 0; j < b->sizeOut(); ++j) {
      out << '>' << b->getOut(j)->getIndex();
      if (action == "forcegoto" && (b->outofthis[j].label & FlowBlock::f_goto_edge)) out << '!';
    }
    for (auto it = b->beginOp(); it != b->endOp(); ++it) {
      auto *op = *it;
      out << ' ' << op->getAddr().getOffset() << ':' << op->getTime() << ':' << int(op->code());
      if (op->isBooleanFlip()) out << '~';
      if (action == "internalstorage" && op->isStoreUnmapped()) out << '!';
      if (action == "varnodeprops")
        out << '+' << (op->addlflags & (PcodeOp::warning | PcodeOp::hold_output | PcodeOp::special_prop));
      out << ' ';
      node(out, op->getOut());
      if (action == "varnodeprops" && op->getOut())
        out << '^' << (op->getOut()->getFlags() & (Varnode::readonly | Varnode::volatil | Varnode::autolive_hold));
      for (int4 j = 0; j < op->numInput(); ++j) {
        out << ',';
        node(out, op->getIn(j));
        if (action == "varnodeprops" && op->getIn(j))
          out << '^' << (op->getIn(j)->getFlags() & (Varnode::readonly | Varnode::volatil | Varnode::autolive_hold));
      }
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
  if (action == "switchnorm") {
    out << " J" << fd.numJumpTables();
    for (const auto *table : fd.jumpvec) {
      switch_state(out, table);
      out << ' ' << fd.localoverride.queryMultistageJumptable(table->getOpAddress());
    }
    out << " R" << fd.hasRestartPending();
  }
  if (action == "segmentize") out << " S" << segment_finished[&fd];
  if (action == "starttypes") out << " S" << fd.isTypeRecoveryOn() << ':' << fd.hasTypeRecoveryStarted();
  if (action == "startcleanup") out << " U" << fd.clean_up_index;
  if (action == "prototypewarnings")
    for (const auto &row : diagnostics(fd)) out << " W" << row;
  if (action == "deindirect") {
    out << " R" << fd.hasRestartPending();
    for (const auto *fc : calls(fd)) {
      const auto &address = fc->getEntryAddress();
      out << " E" << !address.isInvalid() << ':' << (address.isInvalid() ? 0 : address.getOffset());
    }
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
    out << ' ' << fc->getOp()->getTime() << ' '
        << uint4(fc->hasModel() ? fc->getExtraPop() : ProtoModel::extrapop_unknown) << ' '
        << uint4(fc->getEffectiveExtraPop()) << ' ' << uint4(fc->getStackPlaceholderSlot());
    if (call_action(action)) {
      const auto &entry = fc->getEntryAddress();
      out << ' ' << !entry.isInvalid() << ' ' << (entry.isInvalid() ? 0 : entry.getOffset())
          << ' ' << fc->getSpacebaseOffset();
      trials(out, fc, action == "activereturn");
      prototype(out, *fc);
      if (link_action(action)) out << ' ' << fc->isOutputActive() << ' ' << fc->isStackOutputLock();
      if (action == "defaultparams") {
        const auto *callee = fc->getFuncdata();
        out << ' ' << (callee != nullptr);
        if (callee) prototype(out, callee->getFuncProto());
      }
    }
  }
  if (call_action(action)) {
    out << ' ' << arch->translate->isBigEndian() << ' ' << arch->trim_recurse_max
        << ' ' << (fd.getActiveOutput() != nullptr) << ' ' << fd.isDoublePrecisOn() << ' ' << fd.isTypeRecoveryOn();
  }

  if (prototype_action(action)) {
    out << ' ' << fd.isHighOn();
    prototype(out, fd.getFuncProto());
  }
  if (action == "internalstorage") {
    const auto &proto = fd.getFuncProto();
    out << ' ' << std::distance(proto.internalBegin(), proto.internalEnd());
    for (auto it = proto.internalBegin(); it != proto.internalEnd(); ++it)
      out << ' ' << space_id(it->space) << ' ' << it->offset << ' ' << it->size;
  }
  if (action == "segmentize") {
    const auto &segments = arch->userops.segmentop;
    out << ' ' << segments.size() << ' ' << segment_finished[&fd];
    const auto n = std::count_if(segments.begin(), segments.end(), [](const SegmentOp *p) { return p != nullptr; });
    out << ' ' << n;
    for (const auto *s : segments)
      if (s) out << ' ' << s->getIndex() << ' ' << space_id(s->getSpace()) << ' ' << s->getBaseSize() << ' ' << s->getInnerSize();
  }
  if (action == "starttypes") out << ' ' << fd.isTypeRecoveryOn() << ' ' << fd.hasTypeRecoveryStarted();
  if (action == "startcleanup") out << ' ' << fd.clean_up_index << ' ' << fd.vbank.getCreateIndex();
  if (action == "deindirect") deindirect_inputs(out, fd, call_list);
  if (action == "prototypewarnings") {
    warning_flags(out, fd.getFuncProto());
    out << ' ' << ((fd.flags & Funcdata::jumptablerecovery_on) != 0);
    out << ' ' << call_list.size();
    for (const auto *fc : call_list) {
      warning_flags(out, *fc);
      const auto &entry = fc->getEntryAddress();
      out << ' ' << (entry.isInvalid() ? 0 : entry.getOffset());
      text_record(out, fc->getFuncdata() ? fc->getFuncdata()->getName() : "");
    }
    vector<string> overrides;
    fd.localoverride.generateOverrideMessages(overrides, arch);
    out << ' ' << overrides.size();
    for (const auto &message : overrides) text_record(out, message);
    const auto current = diagnostics(fd);
    out << ' ' << current.size();
    for (const auto &message : current) text_record(out, message);
  }
  if (action == "switchnorm") {
    out << ' ' << arch->max_jumptable_size << ' ' << fd.hasRestartPending() << ' ' << fd.numJumpTables();
    for (const auto *table : fd.jumpvec) {
      switch_state(out, table);
      vector<const GuardRecord *> guards;
      const auto *basic = dynamic_cast<const JumpBasic *>(table->jmodel);
      const bool unsupported = !table->label.empty() && table->jmodel
          && (!basic || dynamic_cast<const JumpBasic2 *>(basic));
      if (!table->label.empty() && basic) {
        for (const auto &guard : basic->selectguards)
          if (guard.getBranch() && !guard.getBranch()->isDead()) guards.push_back(&guard);
      }
      out << ' ' << unsupported << ' ' << guards.size();
      for (const auto *guard : guards) out << ' ' << guard->getBranch()->getTime() << ' ' << guard->getPath();
      const auto *range = table->label.empty() && basic ? basic->getValueRange() : nullptr;
      const auto limit = range ? std::min<uintb>(range->getSize(), table->addresstable.size()) : 0;
      vector<std::pair<uintb, bool>> previous;
      if (limit && range->initializeForReading()) {
        do { previous.emplace_back(range->getValue(), range->isReversible()); }
        while (previous.size() < limit && range->next());
      }
      out << ' ' << previous.size();
      for (const auto &value : previous) out << ' ' << value.first << ' ' << value.second;
      out << ' ' << fd.localoverride.queryMultistageJumptable(table->getOpAddress());
    }
  }
  if (action == "defaultparams") out << ' ' << model->getName();
  if (action == "paramdouble") {
    const auto &proto = fd.getFuncProto();
    out << ' ' << arch->getDefaultSize() << ' ' << proto.numParams();
    for (int4 i = 0; i < proto.numParams(); ++i)
      out << ' ' << proto.getParam(i)->getType()->isPrimitiveWhole();
  }
  if (action == "forcegoto") {
    const auto &overrides = fd.localoverride.forcegoto;
    out << ' ' << overrides.size();
    for (const auto &item : overrides)
      out << ' ' << item.first.getOffset() << ' ' << item.second.getOffset();
  }
  if (action == "varnodeprops") {
    const auto builtins = arch->userops.builtinmap.find(UserPcodeOp::BUILTIN_VOLATILE_READ);
    const bool preserve = builtins == arch->userops.builtinmap.end() || builtins->second->getDisplay() != 0;
    out << ' ' << fd.getHeritagePass() << ' ' << arch->readonlypropagate << ' ' << preserve;
    vector<std::pair<Varnode *, uintb>> memory;
    for (auto it = fd.beginLoc(); it != fd.endLoc(); ++it) {
      auto *v = *it;
      if (!v->isReadOnly() || v->isWritten() || v->isAnnotation() || v->getSize() > 8) continue;
      uint1 bytes[8];
      try {
        arch->loader->loadFill(bytes, v->getSize(), v->getAddr());
      } catch (const DataUnavailError &) { continue; }
      uintb value = 0;
      for (int4 i = 0; i < v->getSize(); ++i)
        value = (value << 8) | bytes[v->getSpace()->isBigEndian() ? i : v->getSize() - 1 - i];
      memory.emplace_back(v, value);
    }
    out << ' ' << memory.size();
    for (const auto &cell : memory)
      out << ' ' << space_id(cell.first->getSpace()) << ' ' << cell.first->getOffset() << ' '
          << cell.first->getSize() << ' ' << cell.second;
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
    if (action == "forcegoto") {
      vector<uint4> flagged;
      for (int4 j = 0; j < b->sizeOut(); ++j)
        if (b->outofthis[j].label & FlowBlock::f_goto_edge) flagged.push_back(b->getOut(j)->getIndex());
      out << ' ' << flagged.size();
      for (auto index : flagged) out << ' ' << index;
    }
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
        << ' ' << v->isSpacebasePlaceholder() << ' ' << v->isLockedInput()
        << ' ' << (v->getFlags() & (Varnode::readonly | Varnode::volatil | Varnode::autolive_hold | Varnode::externref));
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
        << ' ' << op->isIncidentalCopy() << ' ' << op->isStoreUnmapped() << ' '
        << (op->addlflags & (PcodeOp::warning | PcodeOp::hold_output | PcodeOp::special_prop)) << ' ' << op->numInput() << ' '
        << (op->getOut() ? ids.at(op->getOut()) : none);
    for (int4 j = 0; j < op->numInput(); ++j) out << ' ' << (op->getIn(j) ? ids.at(op->getIn(j)) : none);
  }
  const set<PcodeOp *> live(ops.begin(), ops.end());
  for (auto *v : vars) {
    vector<uint4> uses;
    for (auto it = v->beginDescend(); it != v->endDescend(); ++it)
      if (live.count(*it)) uses.push_back((*it)->getTime());
    out << ' ' << uses.size();
    for (uint4 op : uses) out << ' ' << op;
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

#include "../source/pkg/dcall/judge_cases.hh"
} // namespace

// The lane build inserts these observers around Action::apply.
namespace ghidra {
void dcall_before(const string &action, const Funcdata &fd) {
  if (action == "start") {
    flow_finished[&fd] = false;
    segment_finished[&fd] = false;
  }
  if (!selected(action)) return;
  input = snapshot(action, fd, flow_finished[&fd]);
  before = dump(action, fd, 0, flow_finished[&fd]);
}
void dcall_after(const string &action, const Funcdata &fd, int change) {
  if (!selected(action)) return;
  if (action == "stackptrflow" && change == 0) flow_finished[&fd] = true;
  if (action == "segmentize" && fd.getArch()->userops.numSegmentOps() != 0) segment_finished[&fd] = true;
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
