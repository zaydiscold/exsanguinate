// Read the initialized Architecture from architecture.cc, sleigh_arch.cc and fspec.cc.
#include "libdecomp.hh"
#include "raw_arch.hh"
#include "inject_sleigh.hh"
#include <iostream>
#include <sstream>

using namespace ghidra;
using namespace std;

class Payloads : public PcodeInjectLibrarySleigh {
public:
  explicit Payloads(Architecture *a) : PcodeInjectLibrarySleigh(a) {}
  void dump() const {
    for (auto p : injection) {
      cout << "inject " << p->getType() << ' ' << p->getName() << ' ' << p->getParamShift()
           << ' ' << p->isDynamic() << ' ' << p->isIncidentalCopy();
      for (int i=0; i<p->sizeInput(); ++i)
        cout << " i:" << p->getInput(i).getName() << ':' << p->getInput(i).getSize();
      for (int i=0; i<p->sizeOutput(); ++i)
        cout << " o:" << p->getOutput(i).getName() << ':' << p->getOutput(i).getSize();
      cout << '\n';
    }
  }
};

class SpecArchitecture : public RawBinaryArchitecture {
public:
  SpecArchitecture(const string &file, const string &target) : RawBinaryArchitecture(file, target, &cerr) {}
  PcodeInjectLibrary *buildPcodeInjectLibrary() override { return new Payloads(this); }
};

static string model(const ProtoModel *m) { return m ? m->getName() : "-"; }

static string location(const VarnodeData &r) {
  if (!r.space) return "-";
  return r.space->getName()+":"+to_string(r.offset)+":"+to_string(r.size);
}

static void ranges(const string &prefix, const RangeList &list) {
  for (const auto &r : list)
    cout << prefix << ' ' << r.getSpace()->getName() << ' ' << r.getFirst() << ' ' << r.getLast() << '\n';
}

// The library discards source text when compiling a template. Check it against
// the document retained by the same load, independently of payload metadata.
static void sourceText(const Element *node) {
  if (node->getName() == "body" && !node->getContent().empty()) {
    const char *digits = "0123456789abcdef";
    cout << "body ";
    for (unsigned char c : node->getContent()) cout << digits[c >> 4] << digits[c & 15];
    cout << '\n';
  }
  if (node->getName() == "target")
    cout << "target " << node->getParent()->getAttributeValue("name") << ' ' << node->getAttributeValue("name") << '\n';
  for (auto child : node->getChildren()) sourceText(child);
}

static void contexts(Architecture &a, const Element *doc) {
  sourceText(doc);
  for (auto group : doc->getChildren()) {
    if (group->getName() == "callotherfixup" || group->getName() == "jumpassist") {
      auto op = a.userops.getOp(group->getAttributeValue(group->getName() == "callotherfixup" ? "targetop" : "name"));
      if (!op) throw LowlevelError("Missing userop");
      cout << "userop " << op->getName() << ' ' << op->getIndex() << '\n';
    }
    if (group->getName() == "jumpassist") {
      auto op = dynamic_cast<JumpAssistOp *>(a.userops.getOp(group->getAttributeValue("name")));
      if (!op) throw LowlevelError("Missing jumpassist");
      cout << "jump " << op->getName();
      for (auto id : {op->getIndex2Case(),op->getIndex2Addr(),op->getDefaultAddr(),op->getCalcSize()})
        cout << ' ' << (id < 0 ? "-" : a.pcodeinjectlib->getPayload(id)->getName());
      cout << '\n';
    }
    if (group->getName() == "volatile") {
      for (auto id : {UserPcodeOp::BUILTIN_VOLATILE_READ,UserPcodeOp::BUILTIN_VOLATILE_WRITE})
        cout << "volatileop " << a.userops.registerBuiltin(id)->getName() << ' ' << (a.userops.registerBuiltin(id)->getDisplay()==0) << '\n';
    }
    if (group->getName() != "context_data") continue;
    for (auto set : group->getChildren()) {
      XmlDecode decoder(&a,set);
      decoder.openElement();
      Range range;
      range.decodeFromAttributes(decoder);
      for (const Address &point : {range.getFirstAddr(),range.getLastAddr()}) {
        string at = point.getSpace()->getName()+":"+to_string(point.getOffset());
        if (set->getName() == "context_set") {
          for (auto item : set->getChildren()) {
            string key = item->getAttributeValue("name");
            cout << "context " << at << ' ' << key << ' ' << a.context->getVariable(key,point) << '\n';
          }
        } else {
          for (const auto &item : a.context->getTrackedSet(point))
            cout << "track " << at << ' ' << location(item.loc) << ' ' << item.val << '\n';
        }
      }
    }
  }
}

struct ScopeRanges : Scope {
  static const RangeList &read(const Scope &s) {
    auto ranges = &ScopeRanges::getRangeTree;
    return (s.*ranges)();
  }
};

static void dump(SpecArchitecture &a, DocumentStorage &store) {
  auto t = a.types;
  cout << "arch " << a.getDefaultCodeSpace()->getName() << ' ' << a.getDefaultDataSpace()->getName()
       << ' ' << a.funcptr_align << ' ' << a.aggressive_ext_trim << ' ' << location(a.defaultReturnAddr)
       << ' ' << model(a.defaultfp) << ' ' << model(a.evalfp_current) << ' ' << model(a.evalfp_called) << '\n';
  auto probe = t->getTypeEnum("__dspec_enum");
  auto data = a.getDefaultDataSpace();
  cout << "types " << probe->getSize() << ' ' << (probe->getMetatype()==TYPE_INT) << ' ' << a.max_basetype_size
       << ' ' << data->getWordSize() << ' ' << data->getAddrSize() << ' ' << data->isBigEndian() << '\n';
  cout << "layout " << t->getSizeOfInt() << ' ' << t->getSizeOfLong() << ' ' << t->getSizeOfChar()
       << ' ' << t->getSizeOfWChar() << ' ' << t->getSizeOfPointer() << ' ' << t->getSizeOfAltPointer();
  for (int size=1;size<=64;++size) cout << ' ' << t->getAlignment(size);
  cout << '\n';
  for (int i=0;i<a.numSpaces();++i) {
    auto sp = a.getSpace(i);
    if (!sp || sp->isOtherSpace() || (sp->getType()!=IPTR_PROCESSOR && sp->getType()!=IPTR_SPACEBASE)) continue;
    cout << "space " << sp->getName() << ' ' << sp->getAddrSize() << ' ' << sp->getWordSize()
         << ' ' << sp->getHighest() << ' ' << sp->getDeadcodeDelay() << ' ' << sp->getPointerLowerBound()
         << ' ' << sp->getPointerUpperBound() << '\n';
    if (sp->numSpacebase())
      cout << "base " << sp->getName() << ' ' << sp->getContain()->getName() << ' '
           << location(sp->getSpacebase(0)) << ' ' << sp->stackGrowsNegative() << ' ' << sp->isReverseJustified() << '\n';
  }
  for (const auto &pair : a.protoModels) {
    auto &m = *pair.second;
    const auto &name = pair.first;
    cout << "proto " << name << ' ' << m.getExtraPop() << ' ' << m.isAutoKilledByCall() << ' '
         << m.hasThisPointer() << ' ' << m.isConstructor() << ' ' << m.isMerged() << ' ' << model(m.getAliasParent()) << '\n';
    cout << "flags " << name << ' ' << m.printInDecl() << ' ' << m.isStackGrowsNegative() << ' '
         << m.getMaxInputDelay() << ' ' << m.getMaxOutputDelay() << '\n';
    if (m.isMerged()) {
      auto &merged = static_cast<ProtoModelMerged &>(m);
      for (int i=0;i<merged.numModels();++i) cout << "member " << name << ' ' << i << ' ' << merged.getModel(i)->getName() << '\n';
    }
    ranges("local "+name,m.getLocalRange());
    ranges("param "+name,m.getParamRange());
    for (auto e=m.effectBegin();e!=m.effectEnd();++e) {
      auto addr=e->getAddress();
      cout << "effect " << name << ' ' << e->getType() << ' ' << addr.getSpace()->getName() << ':'
           << addr.getOffset() << ':' << e->getSize() << '\n';
    }
    for (auto r=m.trashBegin();r!=m.trashEnd();++r) cout << "trash " << name << ' ' << location(*r) << '\n';
    for (auto r=m.internalBegin();r!=m.internalEnd();++r) cout << "internal " << name << ' ' << location(*r) << '\n';
  }
  for (const auto &r : a.splitrecords) cout << "split " << location(r.storage) << ' ' << r.splitoffset << '\n';
  for (const auto &r : a.lanerecords) cout << "lane " << r.getWholeSize() << ' ' << r.getSizeBitMask() << '\n';
  ranges("nohigh",a.nohighptr);
  auto global = a.symboltab->getGlobalScope();
  ranges("global",ScopeRanges::read(*global));
  for (auto it=global->begin();it!=global->end();++it) {
    auto &entry = **it;
    const auto &addr = entry.getAddr();
    cout << "symbol " << addr.getSpace()->getName() << ':' << addr.getOffset() << ':' << entry.getSize()
         << ' ' << entry.getSymbol()->getName() << '\n';
  }
  for (const auto &pair : a.symboltab->getProperties()) {
    const auto &addr = pair.first;
    auto flags=pair.second;
    cout << "property " << addr.getSpace()->getName() << ' ' << addr.getOffset() << ' '
         << bool(flags & Varnode::volatil) << bool(flags & Varnode::readonly) << bool(flags & Varnode::incidental_copy) << '\n';
  }
  for (int i=0;i<a.userops.numSegmentOps();++i) {
    auto seg = a.userops.getSegmentOp(i);
    if (seg) cout << "userop " << seg->getName() << ' ' << seg->getIndex() << '\n';
    if (seg) cout << "segment " << seg->getSpace()->getName() << ' ' << seg->getName() << ' '
                  << seg->hasFarPointerSupport() << ' ' << seg->getInnerSize() << ' ' << seg->getBaseSize()
                  << ' ' << location(seg->getResolve()) << '\n';
  }
  static_cast<Payloads *>(a.pcodeinjectlib)->dump();
  contexts(a,store.getTag("processor_spec"));
  contexts(a,store.getTag("compiler_spec"));
}

int main(int argc, char **argv) {
  if (argc != 4) return 2;
  startDecompilerLibrary(argv[1]);
  try {
    SpecArchitecture a(argv[3],argv[2]);
    DocumentStorage store;
    a.init(store);
    dump(a,store);
  } catch (const LowlevelError &e) {
    cout << "ERR " << e.explain << '\n';
  } catch (const DecoderError &e) {
    cout << "ERR " << e.explain << '\n';
  }
}
