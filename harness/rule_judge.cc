// Single-rule oracle from Ghidra action.cc, ruleaction.cc and coreaction.cc.
#include "libdecomp.hh"
#include "architecture.hh"
#include "funcdata.hh"
#include "coreaction.hh"
#include "ruleaction.hh"
#include "constseq.hh"
#include "condexe.hh"
#include "double.hh"
#include "subflow.hh"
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

void node(ostream &s, Varnode *v) {
  if (!v) { s << '-'; return; }
  if (v->getSpace()->getType() == IPTR_IOP) {
    s << 'j' << PcodeOp::getOpFromConst(v->getAddr())->getTime();
    return;
  }
  s << (v->isConstant() ? 'c' : v->isInput() ? 'i' : v->isWritten() ? 'u' : 'f')
    << v->getSize() << ':' << v->getOffset();
  if (v->isWritten()) s << '/' << v->getDef()->getTime();
  if (v->isAutoLive()) s << '!';
}

struct Graph {
  vector<BlockBasic *> blocks;
  vector<Varnode *> vars;
  vector<PcodeOp *> ops;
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
        node(s, p->getOut());
        for (int j = 0; j < p->numInput(); ++j) { s << ','; node(s, p->getIn(j)); }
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
public:
  Observed(Rule *r, const Graph &g) : Rule("analysis", 0, r->getName()), target(r), graph(g) {}
  Rule *clone(const ActionGroupList &) const override { throw runtime_error("unexpected clone"); }
  void reset(Funcdata &fd) override { Rule::reset(fd); target->reset(fd); }
  void getOpList(vector<uint4> &codes) const override { target->getOpList(codes); }
  int4 applyOp(PcodeOp *op, Funcdata &fd) override {
    auto id = op->getTime();
    int res = target->applyOp(op, fd);
    if (res > 0) {
      if (getNumApply() >= 4096) throw runtime_error("rule did not converge");
      cout << "A" << id << ':' << res;
      graph.dump(cout);
      cout << '|';
    }
    return res;
  }
};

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
    catch (const DecoderError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const exception &e) { cerr << line << ": " << e.what() << '\n'; }
  return 1;
}
