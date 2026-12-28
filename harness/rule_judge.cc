// Single-rule oracle from Ghidra action.cc, ruleaction.cc and coreaction.cc.
#include "libdecomp.hh"
#include "testfunction.hh"
#include "ifacedecomp.hh"
#include "architecture.hh"
#include "funcdata.hh"
#include "coreaction.hh"
#include "ruleaction.hh"
#include "constseq.hh"
#include "condexe.hh"
#include "double.hh"
#include "subflow.hh"
#include "transform.hh"
#include <memory>
#include <sstream>
#include <stdexcept>

using namespace ghidra;
using namespace std;

namespace {
Rule *makeRule(const string &name, Architecture &arch) {
#define ADD(R) if (name == #R) return new R("analysis");
  ADD(RuleEarlyRemoval) ADD(RuleCollectTerms) ADD(RuleSelectCse) ADD(RulePiece2Zext)
  ADD(RulePiece2Sext) ADD(RuleBxor2NotEqual) ADD(RuleOrMask) ADD(RuleAndMask)
  ADD(RuleOrConsume) ADD(RuleOrCollapse) ADD(RuleAndOrLump) ADD(RuleNegateIdentity)
  ADD(RuleShiftBitops) ADD(RuleRightShiftAnd) ADD(RuleIntLessEqual) ADD(RuleEquality)
  ADD(RuleTermOrder) ADD(RulePullsubMulti) ADD(RulePullsubIndirect) ADD(RulePushMulti)
  ADD(RuleNotDistribute) ADD(RuleHighOrderAnd) ADD(RuleAndDistribute) ADD(RuleLessOne)
  ADD(RuleRangeMeld) ADD(RuleFloatRange) ADD(RuleAndCommute) ADD(RuleAndPiece)
  ADD(RuleAndZext) ADD(RuleAndCompare) ADD(RuleDoubleSub) ADD(RuleDoubleShift)
  ADD(RuleDoubleArithShift) ADD(RuleConcatShift) ADD(RuleLeftRight) ADD(RuleShiftCompare)
  ADD(RuleLessEqual) ADD(RuleLessNotEqual) ADD(RuleTrivialArith) ADD(RuleTrivialBool)
  ADD(RuleZextEliminate) ADD(RuleSlessToLess) ADD(RuleZextSless) ADD(RuleBitUndistribute)
  ADD(RuleBooleanUndistribute) ADD(RuleBooleanDedup) ADD(RuleBooleanNegate) ADD(RuleBoolZext)
  ADD(RuleLogic2Bool) ADD(RuleIndirectCollapse) ADD(RuleMultiCollapse) ADD(RuleSborrow)
  ADD(RuleScarry) ADD(RuleTrivialShift) ADD(RuleSignShift) ADD(RuleTestSign)
  ADD(RuleIdentityEl) ADD(RuleShift2Mult) ADD(RuleShiftPiece) ADD(RuleCollapseConstants)
  ADD(RuleTransformCpool) ADD(RulePropagateCopy) ADD(Rule2Comp2Mult) ADD(RuleCarryElim)
  ADD(RuleSub2Add) ADD(RuleXorCollapse) ADD(RuleAddMultCollapse) ADD(RuleLoadVarnode)
  ADD(RuleStoreVarnode) ADD(RuleSubExtComm) ADD(RuleSubCommute) ADD(RuleConcatCommute)
  ADD(RuleConcatZext) ADD(RuleZextCommute) ADD(RuleZextShiftZext) ADD(RuleShiftAnd)
  ADD(RuleConcatZero) ADD(RuleConcatLeftShift) ADD(RuleSubZext) ADD(RuleSubCancel)
  ADD(RuleShiftSub) ADD(RuleHumptyDumpty) ADD(RuleDumptyHump) ADD(RuleHumptyOr)
  ADD(RuleSwitchSingle) ADD(RuleCondNegate) ADD(RuleBoolNegate) ADD(RuleLess2Zero)
  ADD(RuleLessEqual2Zero) ADD(RuleSLess2Zero) ADD(RuleEqual2Zero) ADD(RuleEqual2Constant)
  ADD(RulePtrArith) ADD(RuleStructOffset0) ADD(RulePushPtr) ADD(RulePtraddUndo)
  ADD(RulePtrsubUndo) ADD(RuleMultNegOne) ADD(RuleAddUnsigned) ADD(Rule2Comp2Sub)
  ADD(RuleSubRight) ADD(RulePtrsubCharConstant) ADD(RuleExtensionPush) ADD(RulePieceStructure)
  ADD(RuleSubNormal) ADD(RulePositiveDiv) ADD(RuleDivTermAdd) ADD(RuleDivTermAdd2)
  ADD(RuleDivOpt) ADD(RuleSignDiv2) ADD(RuleDivChain) ADD(RuleSignForm)
  ADD(RuleSignForm2) ADD(RuleSignNearMult) ADD(RuleModOpt) ADD(RuleSignMod2nOpt)
  ADD(RuleSignMod2Opt) ADD(RuleSignMod2nOpt2) ADD(RuleSegment) ADD(RuleNegateNegate)
  ADD(RuleConditionalMove) ADD(RuleFloatCast) ADD(RuleIgnoreNan) ADD(RuleUnsigned2Float)
  ADD(RuleInt2FloatCollapse) ADD(RuleFuncPtrEncoding) ADD(RuleThreeWayCompare) ADD(RulePopcountBoolXor)
  ADD(RulePiecePathology) ADD(RuleXorSwap) ADD(RuleLzcountShiftBool) ADD(RuleFloatSign)
  ADD(RuleFloatSignCleanup) ADD(RuleOrCompare) ADD(RuleExpandLoad)
  ADD(RuleSubvarAnd) ADD(RuleSubvarSubpiece) ADD(RuleSubvarCompZero) ADD(RuleSubvarShift)
  ADD(RuleSubvarZext) ADD(RuleSubvarSext) ADD(RuleSplitFlow) ADD(RuleSplitCopy)
  ADD(RuleSplitLoad) ADD(RuleSplitStore) ADD(RuleDumptyHumpLate) ADD(RuleSubfloatConvert)
  ADD(RuleDoubleIn) ADD(RuleDoubleOut) ADD(RuleDoubleLoad) ADD(RuleDoubleStore)
  ADD(RuleOrPredicate)
  ADD(RuleStringCopy) ADD(RuleStringStore)
#undef ADD
  if (name == "RulePtrFlow") return new RulePtrFlow("analysis", &arch);
  throw runtime_error("unknown rule " + name);
}

uint4 spaceId(AddrSpace *sp) {
  if (!sp) return 0xffffffff;
  switch (sp->getType()) {
    case IPTR_IOP: return 0xfffffffe;
    case IPTR_FSPEC: return 0xfffffffd;
    case IPTR_SPACEBASE: return 0xfffffffc;
    case IPTR_JOIN: return 0xfffffffb;
    default: return sp->getIndex();
  }
}

uintb nodeOffset(Varnode *v) {
  if (v->getSpace()->getType() == IPTR_IOP) return PcodeOp::getOpFromConst(v->getAddr())->getTime();
  if (v->getSpace()->getType() == IPTR_FSPEC) {
    auto spec = FuncCallSpecs::getFspecFromConst(v->getAddr());
    auto fd = spec->getOp()->getParent()->getFuncdata();
    for (int4 i = 0; i < fd->numCalls(); ++i)
      if (fd->getCallSpecs(i) == spec) return i;
    throw runtime_error("orphaned call spec");
  }
  if (v->isConstant() && !v->hasNoDescend()) {
    auto p = *v->beginDescend();
    if ((p->code() == CPUI_LOAD || p->code() == CPUI_STORE || p->code() == CPUI_SEGMENTOP) && p->getIn(0) == v)
      return spaceId(v->getSpaceFromConst());
  }
  return v->getOffset();
}

void node(ostream &s, Varnode *v, bool detailed) {
  if (!v) { s << '-'; return; }
  if (v->getSpace()->getType() == IPTR_IOP) {
    s << 'j' << PcodeOp::getOpFromConst(v->getAddr())->getTime();
    return;
  }
  if (detailed) s << spaceId(v->getSpace()) << '.';
  s << (v->isConstant() ? 'c' : v->isInput() ? 'i' : v->isWritten() ? 'u' : 'f')
    << v->getSize() << ':' << nodeOffset(v);
  if (v->isWritten()) s << '/' << v->getDef()->getTime();
  if (v->isAutoLive()) s << '!';
}

struct Graph {
  bool fixture = false;
  vector<BlockBasic *> blocks;
  vector<Varnode *> vars;
  vector<PcodeOp *> ops;
  void refresh(Funcdata &fd) {
    blocks.clear();
    auto &cfg = fd.getBasicBlocks();
    for (int i = 0; i < cfg.getSize(); ++i) blocks.push_back(static_cast<BlockBasic *>(cfg.getBlock(i)));
  }
  void dump(ostream &s) const {
    for (size_t i = 0; i < blocks.size(); ++i) {
      auto b = blocks[i];
      s << " B" << i;
      for (int j = 0; j < b->sizeOut(); ++j)
        s << '>' << (find(blocks.begin(), blocks.end(), b->getOut(j)) - blocks.begin());
      for (auto it = b->beginOp(); it != b->endOp(); ++it) {
        auto p = *it;
        s << ' ' << p->getAddr().getOffset() << ':' << p->getTime() << ':' << int(p->code());
        if (p->isCpoolTransformed()) s << '^';
        if (p->isBooleanFlip()) s << '~';
        if (p->isCollapsible()) s << '*';
        s << ' ';
        node(s, p->getOut(), fixture);
        for (int j = 0; j < p->numInput(); ++j) { s << ','; node(s, p->getIn(j), fixture); }
      }
    }
  }

  static void type(ostream &s, Datatype *t) {
    if (!t->getName().empty()) { s << t->getName(); return; }
    if (auto p = dynamic_cast<TypePointerRel *>(t)) {
      s << '@' << p->getByteOffset(); type(s, p->getParent());
    } else if (auto p = dynamic_cast<TypePointer *>(t)) {
      s << '*'; type(s, p->getPtrTo());
    } else if (auto p = dynamic_cast<TypeArray *>(t)) {
      s << '[' << p->numElements() << ']'; type(s, p->getBase());
    } else if (auto p = dynamic_cast<TypePartialStruct *>(t)) {
      s << '%' << p->getSize() << '@' << p->getOffset(); type(s, p->getParent());
    } else if (auto p = dynamic_cast<TypePartialUnion *>(t)) {
      s << '%' << p->getSize() << '@' << p->getOffset(); type(s, p->getParentUnion());
    } else s << '?' << t->getSize();
  }
  /// The type of every operand, which the dump above leaves out.
  void types(ostream &s) const {
    for (auto b : blocks) for (auto it = b->beginOp(); it != b->endOp(); ++it) {
      auto p = *it;
      s << ' ' << p->getTime() << ':';
      for (int j = -1; j < p->numInput(); ++j) {
        auto v = j < 0 ? p->getOut() : p->getIn(j);
        if (j >= 0) s << ',';
        if (v && !v->isAnnotation()) type(s, v->getType());
      }
    }
  }

  void read(istream &in, Funcdata &fd, int mode) {
    int n, edges;
    in >> n >> edges;
    if (n < 1 || n > 1024) throw runtime_error("block count");
    auto &cfg = const_cast<BlockGraph &>(fd.getBasicBlocks());
    auto space = fd.getArch()->getDefaultCodeSpace();
    for (int i = 0; i < n; ++i) {
      auto b = cfg.newBlockBasic(&fd);
      fd.setBasicBlockRange(b, Address(space, i*256), Address(space, i*256+255));
      blocks.push_back(b);
    }
    cfg.setStartBlock(blocks.front());
    for (int i = 0; i < edges; ++i) {
      int a, b;
      in >> a >> b;
      cfg.addEdge(blocks.at(a), blocks.at(b));
    }
    vector<FlowBlock *> roots;
    cfg.structureLoops(roots);
    cfg.calcForwardDominator(roots);
    // Advance the heritage clock before inserting the already linked SSA graph.
    if (!(mode & 12)) fd.opHeritage();
    char kind;
    while (in >> kind && kind != 'M') {
      int size;
      uintb offset;
      if (kind == 'O') {
        int b, code, hold, count, arg;
        in >> b >> offset >> code >> size >> hold >> count;
        if (!in || code <= 0 || code >= CPUI_MAX || code == 45 || count < 0 || count > 1024)
          throw runtime_error("bad operation");
        auto p = fd.newOp(count, Address(space, offset));
        ops.push_back(p);
        fd.opSetOpcode(p, OpCode(code));
        if (hold & 2) fd.opFlipCondition(p);
        if (hold & 4) fd.opMarkCpoolTransformed(p);
        for (int i = 0; i < count; ++i) {
          in >> arg;
          fd.opSetInput(p, vars.at(arg), i);
        }
        if (size) {
          auto v = fd.newUniqueOut(size, p);
          if (hold & 1) v->setAutoLiveHold();
          vars.push_back(v);
        }
        fd.opInsertEnd(p, blocks.at(b));
      } else if (kind == 'T') {
        unsigned index, count;
        in >> index >> count;
        auto op = ops.at(index);
        if (op->code() != CPUI_BRANCHIND || !count || count > 4096) throw runtime_error("invalid jump table");
        ostringstream xml;
        xml << R"(<jumptable><addr space="ram" offset=")" << op->getAddr().getOffset() << R"("/>)";
        for (unsigned i = 0; i < count; ++i) {
          in >> offset;
          xml << R"(<dest label=")" << i << R"(" space="ram" offset=")" << offset << R"("/>)";
        }
        xml << "</jumptable>";
        istringstream text(xml.str());
        DocumentStorage docs;
        XmlDecode decoder(fd.getArch(), docs.parseDocument(text)->getRoot());
        auto table = fd.installJumpTable(op->getAddr());
        table->decode(decoder);
        table->setIndirectOp(op);
        if (table->getAddressByIndex(0).isInvalid()) throw runtime_error("bad table address");
      } else if (kind == 'J') {
        in >> offset;
        vars.push_back(fd.newVarnodeIop(ops.at(offset)));
      } else {
        in >> size >> offset;
        if (kind == 'C') vars.push_back(fd.newConstant(size, offset));
        else if (kind == 'I' || kind == 'F') {
          auto v = fd.newVarnode(size, Address(fd.getArch()->getUniqueSpace(), offset));
          vars.push_back(kind == 'I' ? fd.setInputVarnode(v) : v);
        } else throw runtime_error("bad varnode");
      }
      if (!in) throw runtime_error("short record");
    }
    if (mode & 8) {
      ostringstream before, after;
      dump(before);
      fd.opHeritage();
      dump(after);
      if (before.str() != after.str()) throw runtime_error("heritage changed graph");
    }
    if (mode & 3) {
      fd.calcNZMask();
      vector<bool> unused;
      for (auto v : vars) unused.push_back(!v->isWritten() && v->hasNoDescend());
      if (mode & 2) {
        ostringstream before, after;
        dump(before);
        ActionDeadCode dead("deadcode");
        dead.reset(fd);
        dead.perform(fd);
        dump(after);
        if (before.str() != after.str()) throw runtime_error("dead code changed graph, supply live sinks");
      }
      cout << "M";
      for (size_t i = 0; i < vars.size(); ++i) {
        if (unused[i]) cout << " 0 0";
        else cout << ' ' << vars[i]->getNZMask() << ' ' << vars[i]->getConsume();
      }
      cout << '|';
    }
  }
};

// Trace inside applyOp. A permanent breakpoint would skip the opcode reset
// in ActionPool::processOp, changing the rule schedule under observation.
class Observed : public Rule {
  unique_ptr<Rule> target;
  const Graph &graph;
  string label;
public:
  Observed(Rule *r, const Graph &g, const string &name = "") : Rule("analysis", 0, r->getName()), target(r), graph(g), label(name) {}
  Rule *clone(const ActionGroupList &) const override { throw runtime_error("unexpected clone"); }
  void reset(Funcdata &fd) override { Rule::reset(fd); target->reset(fd); }
  void getOpList(vector<uint4> &codes) const override { target->getOpList(codes); }
  int4 applyOp(PcodeOp *op, Funcdata &fd) override {
    auto id = op->getTime();
    int res = target->applyOp(op, fd);
    if (res > 0) {
      if (getNumApply() >= 4096) throw runtime_error("rule did not converge");
      cout << "A";
      if (!label.empty()) cout << label << '@';
      cout << id << ':' << res;
      graph.dump(cout);
      cout << '|';
    }
    return res;
  }
};

struct Fixture {
  ostringstream log;
  ConsoleCommands console;
  FunctionTestCollection test;
  Funcdata *fd;
  Action *pool;

  Fixture(const string &path, vector<string> &commands)
      : console(log, commands), test(&console) {
    test.loadTest(path);
    while (!console.isStreamFinished())
      if (!console.runCommand()) throw runtime_error("fixture setup: " + log.str());
    auto data = static_cast<IfaceDecompData *>(console.getData("decompile"));
    fd = data->fd;
    if (!fd) throw runtime_error("no function: " + log.str());
    auto root = data->conf->allacts.getCurrent();
    pool = root->getSubAction("oppool1");
    if (!pool || !root->setBreakPoint(Action::tmpbreak_start, "oppool1"))
      throw runtime_error("missing oppool1");
    root->reset(*fd);
    if (root->perform(*fd) != -1 || pool->getStatus() != Action::status_breakstarthit)
      throw runtime_error("did not reach oppool1");
  }
};

uint4 opFlags(PcodeOp *p) {
  uint4 bits = p->getHaltType();
  if (p->isBooleanFlip()) bits |= PcodeOp::boolean_flip;
  if (p->isFallthruTrue()) bits |= PcodeOp::fallthru_true;
  if (p->isIndirectSource()) bits |= PcodeOp::indirect_source;
  if (p->isIndirectCreation()) bits |= PcodeOp::indirect_creation;
  if (p->isIndirectStore()) bits |= PcodeOp::indirect_store;
  if (p->isPtrFlow()) bits |= PcodeOp::ptrflow;
  if (p->usesSpacebasePtr()) bits |= PcodeOp::spacebase_ptr;
  if (p->isCalculatedBool() && !p->isBoolOutput()) bits |= PcodeOp::calculated_bool;
  if (p->getOut() && p->getOut()->getSize() <= 8 && !p->isCollapsible()) {
    int slot = 0;
    while (slot < p->numInput() && p->getIn(slot)->isConstant()) ++slot;
    if (slot == p->numInput()) bits |= PcodeOp::nocollapse;
  }
  return bits;
}

void storage(const Address &addr, int4 size) {
  cout << ' ' << (addr.isInvalid() ? ~uint4(0) : uint4(addr.getSpace()->getIndex()))
       << ' ' << (addr.isInvalid() ? 0 : addr.getOffset()) << ' ' << size;
}

void parameter(const ProtoParameter *p) {
  auto type = p->getType();
  storage(p->getAddress(), type->getMetatype() == TYPE_VOID ? 0 : p->getSize());
  cout << ' ' << int(type->getMetatype()) << ' ' << type->getId()
       << ' ' << p->isTypeLocked() << ' ' << p->isSizeTypeLocked()
       << ' ' << p->isHiddenReturn() << ' ' << p->isThisPointer();
}

void prototype(const FuncProto &proto) {
  cout << ' ' << (proto.hasModel() ? proto.getModelName() : "-") << ' ' << uint4(proto.getExtraPop())
       << ' ' << proto.isModelLocked() << ' ' << proto.isInputLocked() << ' ' << proto.isDotdotdot()
       << ' ' << proto.isInline() << ' ' << proto.isNoReturn() << ' ' << proto.isOverride()
       << ' ' << uint4(proto.getInjectId());
  parameter(proto.getOutput());
  cout << ' ' << proto.numParams();
  for (int i = 0; i < proto.numParams(); ++i) parameter(proto.getParam(i));
}

void callContext(Funcdata &fd) {
  auto arch = fd.getArch();
  auto stack = arch->getStackSpace();
  cout << ' ' << arch->getDefaultDataSpace()->getIndex() << ' '
       << (stack ? uint4(stack->getIndex()) : ~uint4(0)) << ' ' << arch->numSpaces();
  for (int4 i = 0; i < arch->numSpaces(); ++i) {
    auto sp = arch->getSpace(i);
    if (!sp) { cout << " - 0 1 0 0"; continue; }
    cout << ' ' << sp->getName() << ' ' << sp->getAddrSize() << ' ' << sp->getWordSize()
         << ' ' << sp->getHighest() << ' ' << uint4(sp->getDelay());
  }
  bool indirect = false;
  for (int i = 0; i < fd.numCalls(); ++i) {
    auto fc = fd.getCallSpecs(i);
    if (fc->getOp()->code() == CPUI_CALLIND) indirect = true;
    auto input = fc->getActiveInput();
    cout << ' ' << !fc->getEntryAddress().isInvalid() << ' ' << uint4(fc->getStackPlaceholderSlot())
         << ' ' << uint4(input->getNumPasses()) << ' ' << input->getNumTrials();
    for (int j = 0; j < input->getNumTrials(); ++j) {
      const auto &trial = input->getTrial(j);
      storage(trial.getAddress(), trial.getSize());
      uint4 flags = uint4(trial.isChecked()) | (uint4(trial.isUsed()) << 1)
                  | (uint4(trial.isDefinitelyNotUsed()) << 2) | (uint4(trial.isActive()) << 3)
                  | (uint4(trial.isUnref()) << 4) | (uint4(trial.isKilledByCall()) << 5)
                  | (uint4(trial.isRemFormed()) << 6) | (uint4(trial.isIndCreateFormed()) << 7)
                  | (uint4(trial.hasCondExeEffect()) << 8) | (uint4(trial.hasAncestorRealistic()) << 9)
                  | (uint4(trial.hasAncestorSolid()) << 10);
      cout << ' ' << uint4(trial.getSlot()) << ' ' << flags;
    }
    prototype(*fc);
  }
  vector<pair<Funcdata *, Address>> targets;
  if (indirect) {
    auto scope = arch->symboltab->getGlobalScope();
    for (auto it = scope->begin(); it != scope->end(); ++it) {
      auto symbol = (*it)->getSymbol();
      if (auto fn = dynamic_cast<FunctionSymbol *>(symbol))
        targets.emplace_back(fn->getFunction(), Address());
      else if (dynamic_cast<ExternRefSymbol *>(symbol)) {
        auto addr = (*it)->getAddr();
        if (auto fn = scope->queryExternalRefFunction(addr)) targets.emplace_back(fn, addr);
      }
    }
  }
  cout << ' ' << targets.size();
  for (auto &item : targets) {
    auto target = item.first;
    auto name = target->getName();
    if (name.empty() || name.find_first_of(" \t\r\n") != string::npos) throw runtime_error("invalid symbol name");
    cout << ' ' << target->getAddress().getOffset() << ' ' << name << ' ' << !item.second.isInvalid();
    if (!item.second.isInvalid()) cout << ' ' << item.second.getOffset();
    prototype(target->getFuncProto());
  }
}

void exportGraph(Funcdata &fd, Graph &graph, uintm nextTime, uintb nextUnique) {
  auto arch = fd.getArch();
  graph.refresh(fd);
  map<uintm, PcodeOp *> live;
  set<Varnode *> nodes;
  for (auto it = fd.beginOpAll(); it != fd.endOpAll(); ++it) {
    auto p = it->second;
    if (p->isDead()) continue;
    if (!live.emplace(p->getTime(), p).second) throw runtime_error("duplicate sequence time");
    if (p->getOut()) nodes.insert(p->getOut());
    for (int slot = 0; slot < p->numInput(); ++slot) nodes.insert(p->getIn(slot));
  }
  for (auto it = fd.beginDef(Varnode::input); it != fd.endDef(Varnode::input); ++it) nodes.insert(*it);
  graph.vars.assign(nodes.begin(), nodes.end());
  sort(graph.vars.begin(), graph.vars.end(), [](Varnode *a, Varnode *b) {
    return a->getCreateIndex() < b->getCreateIndex();
  });
  cout << "G " << fd.getAddress().getOffset() << ' ' << spaceId(arch->getDefaultCodeSpace())
       << ' ' << spaceId(arch->getUniqueSpace()) << ' ' << nextUnique << ' ' << nextTime
       << ' ' << arch->translate->isBigEndian() << ' ' << fd.getHeritagePass()
       << ' ' << arch->funcptr_align << ' ' << graph.blocks.size();
  for (auto b : graph.blocks) {
    cout << ' ' << b->getStart().getOffset() << ' ' << b->getStop().getOffset()
         << ' ' << (b->getImmedDom() ? uint4(b->getImmedDom()->getIndex()) : ~uint4(0));
    cout << ' ' << b->sizeIn();
    for (int i = 0; i < b->sizeIn(); ++i) cout << ' ' << b->getIn(i)->getIndex();
    cout << ' ' << b->sizeOut();
    for (int i = 0; i < b->sizeOut(); ++i) cout << ' ' << b->getOut(i)->getIndex();
  }
  cout << ' ' << live.size();
  for (auto item : live) {
    auto p = item.second;
    uint4 extra = (p->isIncidentalCopy() ? PcodeOp::incidental_copy : 0)
                | (p->isCpoolTransformed() ? PcodeOp::is_cpool_transformed : 0)
                | (p->holdOutput() ? PcodeOp::hold_output : 0)
                | (p->noIndirectCollapse() ? PcodeOp::no_indirect_collapse : 0);
    cout << ' ' << item.first << ' ' << p->getAddr().getOffset() << ' ' << int(p->code())
         << ' ' << p->numInput() << ' ' << opFlags(p) << ' ' << extra;
  }
  cout << ' ' << graph.vars.size();
  map<pair<uint4, uintb>, uint4> heritage;
  map<uint4, bool> allowed;
  for (auto v : graph.vars) {
    auto space = spaceId(v->getSpace());
    auto off = nodeOffset(v);
    uint4 extra = (v->isPtrFlow() ? Varnode::ptrflow : 0)
                | (v->isSpacebasePlaceholder() ? Varnode::spacebase_placeholder : 0)
                | (v->isStackStore() ? Varnode::stack_store : 0)
                | (v->isWriteMask() ? Varnode::writemask : 0);
    if (space && !v->isAnnotation()) {
      if (fd.isHeritaged(v)) heritage[{space, off}] = v->getSize();
      allowed[space] = !v->getSpace()->doesDeadcode() || fd.deadRemovalAllowed(v->getSpace());
    }
    cout << ' ' << v->getSize() << ' ' << space << ' ' << off << ' ' << v->getFlags()
         << ' ' << extra << ' ' << v->getType()->isPrimitiveWhole()
         << ' ' << (v->getType()->getMetatype() == TYPE_PARTIALSTRUCT)
         << ' ' << (v->isTypeLock() && v->getType()->getMetatype() != TYPE_ARRAY) << ' ' << v->getNZMask() << ' ' << v->getConsume()
         << ' ' << (v->getDef() ? uint4(v->getDef()->getTime()) : ~uint4(0));
    vector<pair<uintm, int>> uses;
    map<PcodeOp *, int> next;
    for (auto it = v->beginDescend(); it != v->endDescend(); ++it) {
      auto p = *it;
      if (p->isDead()) continue;
      auto &slot = next[p];
      while (slot < p->numInput() && p->getIn(slot) != v) ++slot;
      if (slot == p->numInput()) throw runtime_error("invalid use");
      uses.emplace_back(p->getTime(), slot++);
    }
    cout << ' ' << uses.size();
    for (auto use : uses) cout << ' ' << use.first << ' ' << use.second;
  }
  for (auto b : graph.blocks) {
    cout << ' ' << distance(b->beginOp(), b->endOp());
    for (auto it = b->beginOp(); it != b->endOp(); ++it) cout << ' ' << (*it)->getTime();
  }
  cout << ' ' << heritage.size();
  for (auto rec : heritage) cout << ' ' << rec.first.first << ' ' << rec.first.second << ' ' << rec.second;
  cout << ' ' << allowed.size();
  for (auto rec : allowed) cout << ' ' << rec.first << ' ' << rec.second;
  cout << ' ' << fd.numJumpTables();
  for (int i = 0; i < fd.numJumpTables(); ++i) {
    auto table = fd.getJumpTable(i);
    cout << ' ' << table->getIndirectOp()->getTime() << ' ' << table->isLabelled() << ' ' << table->numEntries();
    for (int j = 0; j < table->numEntries(); ++j) cout << ' ' << table->getAddressByIndex(j).getOffset();
  }
  cout << ' ' << fd.getFuncProto().getReturnBytesConsumed()
       << ' ' << fd.getFuncProto().isOutputLocked() << ' ' << (fd.getActiveOutput() == nullptr)
       << ' ' << fd.numCalls();
  for (int i = 0; i < fd.numCalls(); ++i) {
    auto call = fd.getCallSpecs(i);
    auto p = call->getOp();
    cout << ' ' << p->getTime() << ' ' << call->isInputLocked() << ' ' << !call->isInputActive()
         << ' ' << call->isDotdotdot() << ' ' << call->isOutputLocked() << ' ' << call->isOutputActive()
         << ' ' << call->getSpacebaseOffset() << ' ' << uint4(call->getExtraPop())
         << ' ' << uint4(call->getEffectiveExtraPop())
         << ' ' << (call->getEntryAddress().isInvalid() ? 0 : call->getEntryAddress().getOffset())
         << ' ' << p->numInput();
    for (int j = 0; j < p->numInput(); ++j) cout << ' ' << call->getInputBytesConsumed(j);
  }
  cout << ' ' << arch->types->getSizeOfPointer() << ' ' << distance(fd.beginLaneAccess(), fd.endLaneAccess());
  for (auto it = fd.beginLaneAccess(); it != fd.endLaneAccess(); ++it)
    cout << ' ' << spaceId(it->first.space) << ' ' << it->first.offset << ' ' << it->first.size
         << ' ' << it->second->getSizeBitMask();
  auto stack = arch->getStackSpace();
  auto sp = stack && stack->numSpacebase() ? &stack->getSpacebase(0) : nullptr;
  auto model = arch->evalfp_called ? arch->evalfp_called : arch->defaultfp;
  cout << ' ' << spaceId(stack) << ' ' << (sp ? spaceId(sp->space) : ~uint4(0)) << ' '
       << (sp ? sp->offset : 0) << ' ' << (sp ? sp->size : 0) << ' ' << uint4(model->getExtraPop());
  callContext(fd);
  cout << '\n';
}

void fixture(const string &path, int through, bool snapshot) {
  string line;
  getline(cin, line);
  istringstream names(line);
  vector<string> commands;
  while (getline(cin, line)) if (!line.empty()) commands.push_back(line);
  // Allocation counters are private. Probe an independent copy so the
  // observed function keeps its original sequence times and unique offsets.
  uintm nextTime = 0;
  uintb nextUnique = 0;
  if (snapshot) {
    Fixture probe(path, commands);
    nextTime = probe.fd->newOp(0, probe.fd->getAddress())->getTime();
    nextUnique = probe.fd->newUnique(1)->getOffset();
  }
  Fixture original(path, commands);
  auto &fd = *original.fd;
  auto arch = fd.getArch();
  Graph graph;
  graph.fixture = true;
  ActionPool pool(Action::rule_repeatapply, "oppool1");
  vector<Rule *> rules;
  cout << "R";
  string name;
  while (names >> name) {
    unique_ptr<Rule> target(makeRule(name, *arch));
    auto active = original.pool->getSubRule(target->getName());
    if (!active || active->isDisabled()) continue;
    auto r = new Observed(target.release(), graph, name);
    rules.push_back(r);
    pool.addRule(r);
    cout << ' ' << name;
  }
  ostringstream listed;
  if (original.pool->print(listed, 0, 0) != int(rules.size()+1))
    throw runtime_error("unaccounted rule in oppool1: " + listed.str());
  cout << '\n';
  if (snapshot) exportGraph(fd, graph, nextTime, nextUnique);
  else graph.refresh(fd);
  if (snapshot && through >= 6) {
    cout << "S " << arch->max_implied_ref << ' ' << fd.hasTypeRecoveryStarted() << ' ' << fd.numJumpTables();
    for (int i = 0; i < fd.numJumpTables(); ++i) {
      auto table = fd.getJumpTable(i);
      cout << ' ' << table->getIndirectOp()->getTime() << ' ' << uint4(table->getDefaultBlock());
    }
    cout << '\n';
  }
  cout << "I";
  graph.dump(cout);
  pool.reset(fd);
  auto leaf = [&](const char *name) {
    // Two different mainloop children have the name "unreachable".
    ActionUnreachable unreachable("unreachable");
    auto action = string(name) == "unreachable" ? &unreachable : arch->allacts.getCurrent()->getSubAction(name);
    if (!action) throw runtime_error(string("absent action ") + name);
    int change = action->perform(fd);
    cout << "|L" << name << ':' << change;
    graph.refresh(fd);
    graph.dump(cout);
    if (string(name) == "deindirect" || string(name) == "stackptrflow") {
      cout << " R" << fd.hasRestartPending();
      for (int j = 0; j < fd.numCalls(); ++j) {
        auto spec = fd.getCallSpecs(j);
        cout << ' ' << spec->getOp()->getTime() << ':'
             << (spec->getEntryAddress().isInvalid() ? 0 : spec->getEntryAddress().getOffset()) << ':'
             << uint4(spec->getEffectiveExtraPop());
      }
    }
    return change;
  };
  const char *stack[] = {"lanedivide", "multicse", "shadowvar", "deindirect", "stackptrflow"};
  int total = 0;
  for (int round = 0; ; ++round) {
    if (round > 128) throw runtime_error("stackstall did not converge");
    cout << '|';
    int result = pool.perform(fd);
    cout << "Z" << result << ':' << pool.getNumTests() << ':' << pool.getNumApply();
    graph.dump(cout);
    cout << "|N";
    for (auto r : rules) cout << ' ' << r->getNumTests() << ':' << r->getNumApply();
    for (int i = 0; i < min(through, 5); ++i) result += leaf(stack[i]);
    total += result;
    if (!result || through < 6) break;
  }
  if (through >= 6) cout << "|Gstackstall:" << total;
  if (through >= 7) leaf("redundbranch");
  if (through >= 8) leaf("blockstructure");
  if (through >= 9) leaf("constantptr");
  vector<string> pointerNames;
  if (through >= 10) {
    auto active = arch->allacts.getCurrent()->getSubAction("oppool2");
    ActionPool pointers(Action::rule_repeatapply, "oppool2");
    vector<Rule *> second;
    for (string name : {"RulePushPtr", "RuleStructOffset0", "RulePtrArith", "RuleLoadVarnode", "RuleStoreVarnode"}) {
      unique_ptr<Rule> target(makeRule(name, *arch));
      pointerNames.push_back(target->getName());
      auto member = active ? active->getSubRule(target->getName()) : nullptr;
      if (!member || member->isDisabled()) throw runtime_error("inactive oppool2 rule " + name);
      auto r = new Observed(target.release(), graph, name);
      pointers.addRule(r);
      second.push_back(r);
    }
    pointers.reset(fd);
    cout << "|Poppool2|";
    int changes = pointers.perform(fd);
    cout << "Z" << changes << ':' << pointers.getNumTests() << ':' << pointers.getNumApply();
    graph.dump(cout);
    cout << "|N";
    for (auto r : second) cout << ' ' << r->getNumTests() << ':' << r->getNumApply();
  }
  const char *remaining[] = {"determinedbranch", "unreachable", "nodejoin", "conditionalexe", "condconst"};
  for (int i = 10; i < through && i < 15; ++i) leaf(remaining[i-10]);
  if (through > 15) {
    // Resume a fresh unmodified decompile action, including its own repeat and restart decisions.
    Fixture next(path, commands);
    auto root = next.fd->getArch()->allacts.getCurrent();
    const char *stops[] = {"mainloop:heritage", "mainloop:paramdouble", "mainloop:activeparam",
                           "mainloop:returnrecovery", "mainloop:dynamicmapping", "oppool1"};
    auto snapshotAt = [&](const string &label) {
      graph.refresh(*next.fd);
      cout << '|' << label;
      graph.dump(cout);
      if (next.fd->hasTypeRecoveryStarted()) { cout << "|Y"; graph.types(cout); }
    };
    auto stat = [&](Rule *rule) {
      if (!rule) throw runtime_error("missing rule statistics");
      cout << ' ' << rule->getNumTests() << ':' << rule->getNumApply();
    };
    for (int lap = 2, start = 2; ; ++lap) {
      if (lap > start + 128) throw runtime_error("mainloop did not converge");
      for (int i = 0; i < min(through - 15, 6); ++i) {
        auto target = root->getSubAction(stops[i]);
        if (!target || !root->setBreakPoint(Action::tmpbreak_start, stops[i]) ||
            root->perform(*next.fd) != -1 || target->getStatus() != Action::status_breakstarthit)
          throw runtime_error(string("missed ") + stops[i]);
        snapshotAt("B" + to_string(i));
      }
      if (through < 22) break;
      auto finish = root->getSubAction("likelytrash");
      if (!finish || !root->setBreakPoint(Action::tmpbreak_start, "likelytrash") ||
          !root->setBreakPoint(Action::tmpbreak_start, "mainloop:varnodeprops") ||
          root->perform(*next.fd) != -1) throw runtime_error("missed mainloop exit");
      snapshotAt("T" + to_string(lap));
      cout << "|Q1";
      for (auto r : rules) stat(next.pool->getSubRule(r->getName()));
      cout << "|Q2";
      auto pointers = root->getSubAction("oppool2");
      for (auto &n : pointerNames) stat(pointers->getSubRule(n));
      if (through == 22) break;
      if (finish->getStatus() == Action::status_breakstarthit) {
        root->clearBreakPoints();
        cout << "|F" << lap;
        if (through == 23) break;
        // The remaining children of fullloop. Its last child is observed at the next
        // group start or, when nothing changed, at the action following the loop.
        const char *tail[] = {"donothing", "switchnorm", "returnsplit", "unjustparams", "starttypes", "activereturn"};
        for (int i = 0; i < 6; ++i) {
          auto target = root->getSubAction(tail[i]);
          if (!target || !root->setBreakPoint(Action::tmpbreak_start, tail[i]) ||
              root->perform(*next.fd) != -1 || target->getStatus() != Action::status_breakstarthit)
            throw runtime_error(string("missed ") + tail[i]);
          snapshotAt("D" + to_string(i));
        }
        if (through == 24) break;
        auto after = root->getSubAction("mapped_local_sync");
        if (!after || !root->setBreakPoint(Action::tmpbreak_start, "mapped_local_sync") ||
            !root->setBreakPoint(Action::tmpbreak_start, "mainloop:varnodeprops") ||
            root->perform(*next.fd) != -1) throw runtime_error("missed fullloop exit");
        if (after->getStatus() == Action::status_breakstarthit) {
          root->clearBreakPoints();
          snapshotAt("E");
          break;
        }
        start = lap + 1;
      }
    }
  }
  cout << '\n';
}

void run(istream &in, Funcdata &fd) {
  string name;
  int mode, brk;
  in >> name >> mode >> brk;
  Graph graph;
  graph.read(in, fd, mode);
  ActionPool pool(Action::rule_repeatapply, "oppool1");
  auto r = new Observed(makeRule(name, *fd.getArch()), graph);
  pool.addRule(r);
  pool.reset(fd);
  r->setBreak(brk & 12);
  pool.setBreakPoint(brk >> 4, "oppool1");
  int result;
  while ((result = pool.perform(fd)) < 0) cout << "P|";
  cout << "Z" << result << ':' << r->getNumTests() << ':' << r->getNumApply()
       << ':' << pool.getNumTests() << ':' << pool.getNumApply();
  graph.dump(cout);
  cout << '\n';
}
} // namespace

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  ios::sync_with_stdio(false);
  cin.tie(nullptr);
  int line = 0;
  try {
    startDecompilerLibrary(argv[1]);
    if (argc >= 4 && (string(argv[2]) == "--fixture" || string(argv[2]) == "--raw")) {
      fixture(argv[3], argc > 4 ? stoi(argv[4]) : 0, string(argv[2]) == "--fixture");
      return 0;
    }
    DocumentStorage store;
    istringstream image(R"(<binaryimage arch="x86:LE:64:default:gcc"><bytechunk space="ram" offset="0">c3</bytechunk></binaryimage>)");
    store.registerTag(store.parseDocument(image)->getRoot());
    unique_ptr<Architecture> owner(ArchitectureCapability::getCapability("xml")->buildArchitecture("rule", "", &cerr));
    auto &arch = *owner;
    arch.init(store);
    if (argc > 2) {
      for (int i = 2; i < argc; ++i) {
        unique_ptr<Rule> rule(makeRule(argv[i], arch));
        vector<uint4> codes;
        rule->getOpList(codes);
        cout << argv[i];
        for (auto c : codes) cout << ' ' << c;
        cout << '\n';
      }
      return 0;
    }
    Funcdata fd("rule", "rule", arch.symboltab->getGlobalScope(), Address(arch.getDefaultCodeSpace(), 0), nullptr);
    // startProcessing initializes HeritageInfo for each address space. Retain
    // the space metadata only, never the bootstrap function's p-code.
    fd.startProcessing();
    fd.clear();
    string text;
    while (getline(cin, text)) {
      ++line;
      istringstream in(text);
      run(in, fd);
      fd.clear();
    }
    return 0;
  } catch (const LowlevelError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const IfaceError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const DecoderError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const exception &e) { cerr << line << ": " << e.what() << '\n'; }
  return 1;
}
