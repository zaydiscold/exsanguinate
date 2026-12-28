// Capture ActionHeritage and ActionDeadCode on either side of Action::apply.
#define main dcore_console
#include "consolemain.cc"
#undef main
#include "coreaction.hh"
#include "jumptable.hh"
#include "variable.hh"
#include "prefersplit.hh"
#include "rangeutil.hh"
#include "flow.hh"

using namespace ghidra;
using std::cin;
using std::cout;
using std::cerr;

namespace {
const uint4 nil = 0xffffffffU;

uint4 space(const AddrSpace *s) {
  if (!s) return nil;
  switch (s->getType()) {
    case IPTR_IOP: return nil - 1;
    case IPTR_FSPEC: return nil - 2;
    case IPTR_SPACEBASE: return nil - 3;
    case IPTR_JOIN: return nil - 4;
    default: return s->getIndex();
  }
}

uintb address(const Varnode *v) {
  auto type = v->getSpace()->getType();
  if ((type == IPTR_IOP || type == IPTR_FSPEC) && v->hasNoDescend()) return nil;
  if (type == IPTR_IOP) return PcodeOp::getOpFromConst(v->getAddr())->getTime();
  if (type == IPTR_FSPEC) return FuncCallSpecs::getFspecFromConst(v->getAddr())->getOp()->getTime();
  if (v->isConstant() && v->hasNoDescend() && v->getSize() == sizeof(AddrSpace *)) {
    auto *manager = v->getSpace()->getManager();
    for (int i=0; i<manager->numSpaces(); ++i) {
      auto *s = manager->getSpace(i);
      if (s && uintb(uintp(s)) == v->getOffset()) return space(s);
    }
  }
  if (v->isConstant() && !v->hasNoDescend()) {
    auto *op = *v->beginDescend();
    if ((op->code() == CPUI_LOAD || op->code() == CPUI_STORE) && op->getIn(0) == v)
      return space(v->getSpaceFromConst());
  }
  return v->getOffset();
}

void node(ostream &out, const Varnode *v) {
  if (!v) { out << " -"; return; }
  uintb off = address(v);
  uintb nz = v->isConstant() && v->getNZMask() == v->getOffset() ? off : v->getNZMask();
  out << ' ' << space(v->getSpace()) << ' ' << off << ' ' << v->getSize()
      << ' ' << v->getFlags() << ' ' << v->addlflags << ' ' << nz << ' ' << v->getConsume();
}

void live_node(ostream &out, const Varnode *v) {
  node(out,v);
  if (!v || v->hasNoDescend() || std::next(v->beginDescend()) == v->endDescend()) return;
  out << " U";
  for (auto i=v->beginDescend(); i!=v->endDescend(); ++i) out << ' ' << (*i)->getTime();
}

// Never dereference a stale guard when a previous action retired its op.
void ranges(ostream &out, const Funcdata &fd) {
  auto &h = fd.heritage;
  out << ' ' << h.pass << ' ' << fd.hasRestartPending() << ' ' << fd.obank.getUniqId() << ' ' << fd.vbank.uniqid;
  int n = 0;
  for (auto &info : h.infolist) if (info.space) ++n;
  out << ' ' << n;
  auto &overrides = fd.localoverride.deadcodedelay;
  for (auto &info : h.infolist) if (info.space) {
    auto index = info.space->getIndex();
    out << ' ' << space(info.space) << ' ' << info.deadcodedelay << ' ' << (info.deadremoved > 0)
        << ' ' << (index < overrides.size() ? uint4(overrides[index]) : nil);
  }
  auto &hist = h.globaldisjoint.themap;
  out << ' ' << hist.size();
  for (auto &r : hist)
    out << ' ' << space(r.first.getSpace()) << ' ' << r.first.getOffset() << ' ' << r.second.size << ' ' << r.second.pass;
  map<PcodeOp *,uint4> live;
  if (!h.loadGuard.empty() || !h.storeGuard.empty())
    for (auto i = fd.beginOpAlive(); i != fd.endOpAlive(); ++i) live[*i] = (*i)->getTime();
  for (auto *guards : {&h.loadGuard, &h.storeGuard}) {
    out << ' ' << guards->size();
    for (auto &g : *guards) {
      auto it = live.find(g.op);
      out << ' ' << (it == live.end() ? nil : it->second) << ' ' << g.pointerBase << ' ' << g.minimumOffset
          << ' ' << g.maximumOffset << ' ' << g.step << ' ' << g.analysisState;
    }
  }
}

void block(ostream &out, BlockBasic *b) {
  out << ' ' << b->getStart().getOffset() << ' ' << b->getStop().getOffset()
      << ' ' << (b->getImmedDom() ? uint4(b->getImmedDom()->getIndex()) : nil);
  out << ' ' << b->sizeIn();
  for (int i = 0; i < b->sizeIn(); ++i) out << ' ' << b->getIn(i)->getIndex();
  out << ' ' << b->sizeOut();
  for (int i = 0; i < b->sizeOut(); ++i) out << ' ' << b->getOut(i)->getIndex();
}

void effects(ostream &out, const FuncProto &proto) {
  if (!proto.hasModel()) { out << " 0"; return; }
  out << ' ' << std::distance(proto.effectBegin(), proto.effectEnd());
  for (auto it = proto.effectBegin(); it != proto.effectEnd(); ++it)
    out << ' ' << space(it->getAddress().getSpace()) << ' ' << it->getAddress().getOffset()
        << ' ' << it->getSize() << ' ' << it->getType();
}

void properties(ostream &out, const Funcdata &fd) {
  set<std::pair<Address,int>> locs;
  for (auto it = fd.beginLoc(); it != fd.endLoc(); ++it) {
    auto *v = *it;
    if (v->getSpace()->getType() == IPTR_PROCESSOR || v->getSpace()->getType() == IPTR_SPACEBASE)
      locs.emplace(v->getAddr(),v->getSize());
  }
  // Symbol type locks depend on the size and byte offset of each subfield.
  // Supply the external scope for possible pieces before running the action.
  map<AddrSpace *,set<uintb>> cuts;
  for (auto &loc : locs) {
    auto &s = cuts[loc.first.getSpace()];
    s.insert(loc.first.getOffset());
    s.insert(loc.first.getOffset() + loc.second);
  }
  auto originals = locs;
  for (auto &loc : originals) {
    auto &s = cuts[loc.first.getSpace()];
    auto lo = loc.first.getOffset(), hi = lo + loc.second;
    for (auto it = s.upper_bound(lo); it != s.end() && *it < hi; ++it) {
      auto next = std::next(it);
      locs.emplace(loc.first, *it - lo);
      locs.emplace(Address(loc.first.getSpace(), *it), hi - *it);
      if (next != s.end()) locs.emplace(Address(loc.first.getSpace(), *it), *next - *it);
    }
  }
  out << ' ' << locs.size();
  for (auto &loc : locs) {
    uint4 flags = 0;
    auto *entry = fd.getScopeLocal()->queryProperties(loc.first, loc.second, Address(), flags);
    if (flags & Varnode::typelock) {
      auto *dt = entry ? entry->getSizedType(loc.first, loc.second) : nullptr;
      if (!dt || dt->getMetatype() == TYPE_UNKNOWN) flags &= ~Varnode::typelock;
    }
    out << ' ' << space(loc.first.getSpace()) << ' ' << loc.first.getOffset() << ' ' << loc.second << ' ' << flags;
  }
}

string snapshot(const string &action, const Funcdata &fd) {
  ostringstream out;
  auto *arch = fd.getArch();
  auto *ss = arch->getStackSpace();
  auto *sp = ss && ss->numSpacebase() ? &ss->getSpacebase(0) : nullptr;
  out << action << ' ' << fd.getAddress().getOffset() << ' ' << space(arch->getDefaultCodeSpace())
      << ' ' << space(arch->getUniqueSpace()) << ' ' << (sp ? space(sp->space) : nil)
      << ' ' << (sp ? sp->offset : 0) << ' ' << (sp ? sp->size : 0);
  ranges(out, fd);
  effects(out, fd.getFuncProto());
  properties(out, fd);
  out << ' ' << fd.getFuncProto().isOutputLocked() << ' ' << (fd.getActiveOutput() != nullptr)
      << ' ' << fd.getFuncProto().getReturnBytesConsumed() << ' ' << fd.numCalls();
  for (int i = 0; i < fd.numCalls(); ++i) {
    auto *fc = fd.getCallSpecs(i);
    effects(out, *fc);
    auto *params = fc->hasModel() ? dynamic_cast<const ParamListStandard *>(fc->model->input) : nullptr;
    auto *entry = params ? params->getStackEntry() : nullptr;
    out << ' ' << (entry != nullptr);
    if (entry) out << ' ' << entry->getBase() << ' ' << entry->getSize() << ' ' << entry->getAlign();
    auto *result = fc->isStackOutputLock() ? fc->getOutput() : nullptr;
    out << ' ' << (result != nullptr);
    if (result) out << ' ' << result->getAddress().getOffset() << ' ' << result->getSize();
    out << ' ' << fc->getOp()->getTime() << ' ' << uint4(fc->getStackPlaceholderSlot())
        << ' ' << (fc->getSpacebaseOffset() != FuncCallSpecs::offset_unknown) << ' ' << fc->getSpacebaseOffset()
        << ' ' << fc->isInputLocked() << ' ' << fc->isInputActive() << ' ' << fc->isOutputLocked()
        << ' ' << fc->isOutputActive() << ' ' << fc->getOp()->numInput();
    for (int j = 1; j < fc->getOp()->numInput(); ++j) out << ' ' << fc->getInputBytesConsumed(j);
  }
  out << ' ' << fd.jumpvec.size();
  for (auto *jt : fd.jumpvec) out << ' ' << jt->getIndirectOp()->getTime() << ' ' << jt->getSwitchVarConsume();
  auto &cfg = fd.getBasicBlocks();
  out << ' ' << cfg.getSize();
  for (int i = 0; i < cfg.getSize(); ++i) block(out, static_cast<BlockBasic *>(cfg.getBlock(i)));
  vector<Varnode *> vars(fd.beginLoc(), fd.endLoc());
  sort(vars.begin(), vars.end(), [](Varnode *a, Varnode *b) { return a->getCreateIndex() < b->getCreateIndex(); });
  map<Varnode *,uint4> ids;
  out << ' ' << vars.size();
  for (auto *v : vars) {
    ids.emplace(v, ids.size());
    node(out, v);
    out << ' ' << std::distance(v->beginDescend(), v->endDescend());
    for (auto u = v->beginDescend(); u != v->endDescend(); ++u) out << ' ' << (*u)->getTime();
  }
  vector<PcodeOp *> ops(fd.beginOpAlive(), fd.endOpAlive());
  sort(ops.begin(), ops.end(), [](PcodeOp *a, PcodeOp *b) { return a->getTime() < b->getTime(); });
  out << ' ' << ops.size();
  for (auto *p : ops) {
    out << ' ' << p->getTime() << ' ' << p->getAddr().getOffset() << ' ' << int(p->code())
        << ' ' << p->flags << ' ' << p->addlflags << ' ' << (p->getOut() ? ids.at(p->getOut()) : nil)
        << ' ' << p->numInput();
    for (int j = 0; j < p->numInput(); ++j) out << ' ' << ids.at(p->getIn(j));
  }
  for (int i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << ' ' << std::distance(b->beginOp(), b->endOp());
    for (auto it = b->beginOp(); it != b->endOp(); ++it)
      out << ' ' << (*it)->getTime() << ' ' << (*it)->getSeqNum().getOrder();
  }
  for (auto it = fd.beginOpAlive(); it != fd.endOpAlive(); ++it) out << ' ' << (*it)->getTime();
  return out.str();
}

string state(const Funcdata &fd) {
  ostringstream out;
  out << 'H';
  ranges(out, fd);
  for (int i = 0; i < fd.numCalls(); ++i) {
    auto *fc = fd.getCallSpecs(i);
    out << " C " << fc->getOp()->getTime() << ' ' << uint4(fc->getStackPlaceholderSlot());
  }
  auto &cfg = fd.getBasicBlocks();
  for (int i = 0; i < cfg.getSize(); ++i) {
    auto *b = static_cast<BlockBasic *>(cfg.getBlock(i));
    out << " B";
    block(out, b);
    for (auto it = b->beginOp(); it != b->endOp(); ++it) {
      auto *p = *it;
      out << " O " << p->getTime() << ' ' << p->getAddr().getOffset() << ' ' << int(p->code())
          << ' ' << p->getSeqNum().getOrder() << ' ' << p->flags << ' ' << p->addlflags;
      live_node(out, p->getOut());
      for (int j = 0; j < p->numInput(); ++j) {
        auto *v = p->getIn(j);
        if (v->isWritten()) out << " @" << v->getDef()->getTime();
        else live_node(out, v);
      }
    }
  }
  vector<Varnode *> inputs;
  for (auto it = fd.beginLoc(); it != fd.endLoc(); ++it)
    if ((*it)->isInput() && (*it)->hasNoDescend()) inputs.push_back(*it);
  sort(inputs.begin(), inputs.end(), [](Varnode *a, Varnode *b) {
    return std::make_tuple(space(a->getSpace()), a->getOffset(), a->getSize()) <
           std::make_tuple(space(b->getSpace()), b->getOffset(), b->getSize());
  });
  for (auto *v : inputs) { out << " I"; node(out, v); }
  vector<string> free;
  for (auto it=fd.beginLoc(); it!=fd.endLoc(); ++it) {
    auto *v = *it;
    if (!v->isFree() || !v->hasNoDescend()) continue;
    ostringstream item;
    node(item,v);
    free.push_back(item.str());
  }
  sort(free.begin(),free.end());
  for (auto &s : free) out << " F" << s;
  out << " A";
  for (auto it = fd.beginOpAlive(); it != fd.endOpAlive(); ++it) out << ' ' << (*it)->getTime();
  return out.str();
}

map<const Funcdata *,int> deadcalls;
string input, before;

void generated(Funcdata &fd, int mode, uintb salt) {
  auto &arch = *fd.getArch();
  fd.getFuncProto().setModel(arch.defaultfp);
  auto *ss = arch.getStackSpace();
  auto *ram = arch.getDefaultCodeSpace();
  auto &cfg = const_cast<BlockGraph &>(fd.getBasicBlocks());
  uintb pc = salt % 0x1000000;
  auto make = [&]() {
    auto *b = cfg.newBlockBasic(&fd);
    fd.setBasicBlockRange(b, Address(ram, pc), Address(ram, pc + 31));
    pc += 32;
    return b;
  };
  auto *entry = make();
  cfg.setStartBlock(entry);
  auto *left = entry, *right = entry, *tail = entry;
  if (mode < 10 && (mode & 1)) {
    left = make(); right = make(); tail = make();
    cfg.addEdge(entry, left); cfg.addEdge(entry, right);
    cfg.addEdge(left, tail); cfg.addEdge(right, tail);
  }
  auto emit = [&](BlockBasic *b, OpCode code, Varnode *dst, vector<Varnode *> args) {
    auto *op = fd.newOp(args.size(), Address(ram, pc++));
    fd.opSetOpcode(op, code);
    if (dst) fd.opSetOutput(op, dst);
    for (int j = 0; j < args.size(); ++j) fd.opSetInput(op, args[j], j);
    fd.opInsertEnd(op, b);
    return op;
  };
  int size = 1 << ((salt >> 5) % 3);
  uintb base = (0U - uint4(16 + (salt % 400) * 8));
  auto loc = [&](int n, uintb offset) { return fd.newVarnode(n, Address(ss, offset)); };
  auto temp = [&](int n) { return fd.newUnique(n); };
  if (mode >= 20) {
    bool big = ram->isBigEndian();
    auto reg = arch.translate->getRegister(big ? "r3" : "EAX");
    auto other = arch.translate->getRegister(big ? "r4" : "EDX");
    auto pointer = arch.translate->getRegister(big ? "r5" : "ECX");
    auto raw = [&](VarnodeData v) { return fd.newVarnode(v.size, v.getAddr()); };
    arch.splitrecords.clear();
    arch.splitrecords.push_back({reg, 2});
    arch.splitrecords.push_back({other, 2});
    PreferSplitManager::initialize(arch.splitrecords);
    auto constant = [&](int n) { return fd.newConstant(n, salt & calc_mask(n)); };
    auto tmp = [&]() { return fd.newVarnode(4, Address(arch.getUniqueSpace(), salt & 65535)); };
    switch(mode - 20) {
      case 0: emit(entry, CPUI_COPY, raw(reg), {constant(4)}); break;
      case 1: emit(entry, CPUI_COPY, raw(reg), {raw(other)}); break;
      case 2: emit(entry, CPUI_COPY, tmp(), {raw(reg)}); break;
      case 3: emit(entry, CPUI_INT_ZEXT, raw(reg), {constant(1)}); break;
      case 4: emit(entry, CPUI_INT_ZEXT, raw(reg), {fd.newVarnode(2, pointer.getAddr())}); break;
      case 5: emit(entry, CPUI_PIECE, raw(reg), {constant(2), constant(2)}); break;
      case 6: case 7: emit(entry, CPUI_SUBPIECE, fd.newUnique(2), {raw(reg), fd.newConstant(4, mode == 26 ? 0 : 2)}); break;
      case 8: emit(entry, CPUI_LOAD, raw(reg), {fd.newVarnodeSpace(ram), raw(pointer)}); break;
      case 9: emit(entry, CPUI_STORE, nullptr, {fd.newVarnodeSpace(ram), raw(pointer), raw(reg)}); break;
      case 10: case 11: case 12:
        if (mode == 30) emit(entry, CPUI_PIECE, tmp(), {constant(2), constant(2)});
        if (mode == 31) emit(entry, CPUI_LOAD, tmp(), {fd.newVarnodeSpace(ram),raw(pointer)});
        if (mode == 32) emit(entry, CPUI_INT_ZEXT, tmp(), {constant(2)});
        emit(entry, CPUI_COPY, raw(reg), {tmp()});
        break;
      case 13:
        emit(entry, CPUI_COPY, tmp(), {raw(reg)});
        emit(entry, CPUI_STORE, nullptr, {fd.newVarnodeSpace(ram), raw(pointer), tmp()});
        break;
      default: throw LowlevelError("invalid split mode");
    }
    fd.structureReset();
    fd.heritage.buildInfoList();
    fd.opHeritage();
    return;
  }
  if (mode >= 10) {
    auto sp = ss->getSpacebase(0);
    auto *stack = fd.setInputVarnode(fd.newVarnode(sp.size,sp.getAddr()));
    auto reg = arch.translate->getRegister("EAX");
    auto *index = fd.setInputVarnode(fd.newVarnode(4,reg.getAddr()));
    auto c = [&](uintb x) { return fd.newConstant(4, x & 0xffffffffU); };
    auto *use = entry;
    Varnode *vary = index;
    uintb stride = 1U << ((salt >> 7) % 5);
    uintb bound = 5 + salt % 55;
    if (mode == 10 || mode == 11) {
      vary = emit(entry, CPUI_INT_RIGHT, temp(4), {index,c(26 + salt % 4)})->getOut();
    } else if (mode == 12 || mode == 13) {
      auto *done = make();
      use = make();
      cfg.addEdge(entry,done); cfg.addEdge(entry,use);
      auto *cmp = emit(entry, CPUI_INT_LESS, temp(1), {index,c(bound)});
      emit(entry, CPUI_CBRANCH, nullptr, {c(0),cmp->getOut()});
    } else if (mode == 14 || mode == 15) {
      auto *done = make();
      auto *head = make();
      use = make();
      cfg.addEdge(entry,head); cfg.addEdge(head,done); cfg.addEdge(head,use); cfg.addEdge(use,head);
      auto *initial = emit(entry, CPUI_COPY, temp(4), {c(0)});
      auto *phi = emit(head, CPUI_MULTIEQUAL, temp(4), {initial->getOut(),c(0)});
      vary = phi->getOut();
      auto *cmp = emit(head, CPUI_INT_LESS, temp(1), {vary,c(bound)});
      emit(head, CPUI_CBRANCH, nullptr, {c(0),cmp->getOut()});
      auto *next = emit(use, CPUI_INT_ADD, temp(4), {vary,c(1)});
      fd.opSetInput(phi, next->getOut(), 1);
    } else if (mode == 16 || mode == 17) {
      vary = emit(entry, CPUI_INT_AND, temp(4), {index,c(255)})->getOut();
    } else {
      auto *a = make(), *b = make();
      use = make();
      cfg.addEdge(entry,a); cfg.addEdge(entry,b); cfg.addEdge(a,use); cfg.addEdge(b,use);
      auto *x = emit(a, CPUI_COPY, temp(4), {c(salt % 10)});
      auto *y = emit(b, CPUI_COPY, temp(4), {c(salt % 10 + 1)});
      vary = emit(use, CPUI_MULTIEQUAL, temp(4), {x->getOut(), y->getOut()})->getOut();
    }
    auto *delta = emit(use, CPUI_INT_MULT, temp(4), {vary,c(stride)});
    auto *start = emit(use, CPUI_INT_ADD, temp(4), {stack,c(base)});
    auto *ptr = emit(use, CPUI_INT_ADD, temp(4), {start->getOut(),delta->getOut()});
    emit(entry, CPUI_COPY, loc(4,base), {c(salt)});
    if (mode % 2) emit(use, CPUI_STORE, nullptr, {fd.newVarnodeSpace(ram), ptr->getOut(), c(salt)});
    else emit(use, CPUI_LOAD, temp(4), {fd.newVarnodeSpace(ram),ptr->getOut()});
    fd.structureReset();
    fd.heritage.buildInfoList();
    fd.opHeritage();
    ActionHeritage h("base");
    h.reset(fd);
    h.perform(fd);
    return;
  }
  emit(left, CPUI_COPY, loc(size, base), {fd.newConstant(size, salt & calc_mask(size))});
  if (mode & 1) emit(right, CPUI_COPY, loc(size, base), {fd.newConstant(size, (salt ^ 31) & calc_mask(size))});
  emit(entry, CPUI_COPY, loc(size, base + 6), {fd.newConstant(size, salt & calc_mask(size))});
  auto *read = loc(size, base);
  if (mode & 2) {
    auto *dst = temp(size);
    emit(tail, CPUI_INT_XOR, dst, {read, fd.newConstant(size, 5)});
    read = dst;
  }
  auto *ret = emit(tail, CPUI_RETURN, nullptr, {fd.newConstant(4, 0), read});
  fd.structureReset();
  fd.heritage.buildInfoList();
  fd.opHeritage();
  deadcalls[&fd] = 1;
  ActionHeritage h("base");
  ActionDeadCode d("deadcode");
  if (mode >= 4) {
    fd.opHeritage();
    deadcalls[&fd] = 0;
    d.reset(fd);
    d.perform(fd);
    // A transformation introduces a read of a stack location after cleanup.
    int bytes = (mode & 2) ? 1 : size;
    auto *copy = fd.newOp(1,ret->getAddr());
    fd.opSetOpcode(copy,CPUI_COPY);
    fd.opSetInput(copy,loc(bytes,base + ((mode & 2) ? size - 1 : 0)),0);
    fd.opSetOutput(copy,temp(bytes));
    fd.opInsertBefore(copy,ret);
  }
  h.reset(fd); d.reset(fd);
  h.perform(fd);
  d.perform(fd);
}
} // namespace

#include "dcore_inject.hh"

namespace ghidra {
void dcore_values(const Funcdata &fd, ValueSetSolver &solver, const vector<PcodeOp *> &reads, bool full, int updates, int second) {
  ostringstream row, result;
  row << snapshot(full ? "full" : "partial", fd) << ' ' << reads.size();
  result << "V " << solver.getNumIterations() << ' ' << updates << ' ' << second;
  vector<Varnode *> vars(fd.beginLoc(), fd.endLoc());
  sort(vars.begin(), vars.end(), [](Varnode *a, Varnode *b) { return a->getCreateIndex() < b->getCreateIndex(); });
  map<Varnode *,uint4> ids;
  for (auto *v : vars) ids.emplace(v,ids.size());
  for (auto it=solver.beginValueSets(); it!=solver.endValueSets(); ++it) {
    auto &r = it->getRange();
    result << " N " << ids.at(it->getVarnode()) << ' ' << it->getTypeCode() << ' ' << it->isLeftStable()
           << ' ' << it->isRightStable() << ' ' << r.isEmpty();
    if (!r.isEmpty())
      result << ' ' << r.getMin() << ' ' << r.getEnd() << ' ' << r.getStep() << ' ' << r.getMask();
  }
  int loads = 0, stores = 0;
  for (auto *op : reads) {
    row << ' ' << op->getTime();
    auto &v = solver.getValueSetRead(op->getSeqNum());
    auto &r = v.getRange();
    result << " R " << op->getTime() << ' ' << int(op->code()) << ' ' << v.getTypeCode()
           << ' ' << v.isLeftStable() << ' ' << v.isRightStable() << ' ' << r.isEmpty();
    if (!r.isEmpty())
      result << ' ' << r.getMin() << ' ' << r.getEnd() << ' ' << r.getStep() << ' ' << r.getMask();
    if (op->code() == CPUI_LOAD) ++loads;
    if (op->code() == CPUI_STORE) ++stores;
  }
  cout << "DCORE " << row.str() << '\t' << (loads + stores != 0) << '\t' << result.str() << '\n';
}

void dcore_split(PreferSplitManager &manager, bool additional) {
  auto &fd = *manager.data;
  if (manager.records->empty()) {
    if (additional) manager.splitAdditional(); else manager.split();
    return;
  }
  ostringstream row;
  row << snapshot(additional ? "additional" : "split", fd) << ' ' << manager.records->size();
  for (auto &r : *manager.records)
    row << ' ' << space(r.storage.space) << ' ' << r.storage.offset << ' ' << r.storage.size << ' ' << r.splitoffset;
  row << ' ' << manager.tempsplits.size();
  for (auto *p : manager.tempsplits) row << ' ' << p->getTime();
  auto prior = state(fd);
  if (additional) manager.splitAdditional(); else manager.split();
  auto after = state(fd);
  cout << "DCORE " << row.str() << '\t' << (prior != after) << '\t' << after << '\n';
}

void dcore_before(const string &name, const Funcdata &fd) {
  if (name == "start") deadcalls[&fd] = 0;
  if (name != "heritage" && name != "deadcode") return;
  input.clear();
  if ((name == "heritage" && fd.getHeritagePass() == 0) || (name == "deadcode" && deadcalls[&fd]++ == 0)) return;
  input = snapshot(name, fd);
  before = state(fd);
}
void dcore_after(const string &name, const Funcdata &fd) {
  if ((name != "heritage" && name != "deadcode") || input.empty()) return;
  auto after = state(fd);
  cout << "DCORE " << input << '\t' << (before.substr(before.find(" B")) != after.substr(after.find(" B")))
       << '\t' << after << '\n';
  input.clear();
}
} // namespace ghidra

int main(int argc, char **argv) {
  if (argc != 4 || string(argv[1]) != "generated") return dcore_console(argc, argv);
  try {
    startDecompilerLibrary(argv[2]);
    DocumentStorage store;
    istringstream image(string("<binaryimage arch='") + argv[3] +
                        "'><bytechunk space='ram' offset='0'>00000000</bytechunk></binaryimage>");
    store.registerTag(store.parseDocument(image)->getRoot());
    std::unique_ptr<Architecture> arch(ArchitectureCapability::getCapability("xml")->buildArchitecture("dcore", "", &cerr));
    arch->init(store);
    int mode;
    uintb salt;
    while (cin >> mode >> salt) {
      Funcdata fd("case", "case", arch->symboltab->getGlobalScope(), Address(arch->getDefaultCodeSpace(), 0), nullptr);
      if (mode >= 40) generate_injection(fd, mode, salt);
      else generated(fd, mode, salt);
    }
  } catch (const LowlevelError &e) { cerr << e.explain << '\n'; return 1; }
    catch (const std::exception &e) { cerr << e.what() << '\n'; return 1; }
}
