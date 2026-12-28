// Storage queries against Ghidra fspec.cc, modelrules.cc and architecture.cc.
#include "libdecomp.hh"
#include "raw_arch.hh"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>

using namespace ghidra;

class JudgeArchitecture : public RawBinaryArchitecture {
public:
  JudgeArchitecture(const std::string &filename, const std::string &target)
      : RawBinaryArchitecture(filename, target, &std::cerr) {}
  const std::map<std::string, ProtoModel *> &models() const { return protoModels; }
  using AddrSpaceManager::findJoinInternal;
};

static std::string storage(const Address &addr, int size) {
  if (addr.isInvalid()) return "-:0:" + std::to_string(size);
  return addr.getSpace()->getName() + ":" + std::to_string(addr.getOffset()) +
         ":" + std::to_string(size);
}

static std::string parameter(JudgeArchitecture &arch, const ParameterPieces &param) {
  const int size = param.type->getSize();
  std::string out = " " + std::to_string(param.flags) + "@";
  if (param.addr.isInvalid() || !param.addr.isJoin()) return out + storage(param.addr, size);
  JoinRecord *join = arch.findJoinInternal(param.addr.getOffset());
  if (!join) throw LowlevelError("Unlinked join address");
  out += "join";
  const auto delta = param.addr.getOffset() - join->getUnified().offset;
  if (delta != 0) out += "+" + std::to_string(delta);
  out += ":" + std::to_string(size);
  for (int i = 0; i < join->numPieces(); ++i) {
    const auto &reg = join->getPiece(i);
    out += "," + storage(reg.getAddr(), reg.size);
  }
  return out;
}

struct Sample {
  Address addr;
  int size;
  void write(std::ostream &out) const {
    out << ' ' << addr.getSpace()->getName() << ' ' << addr.getOffset() << ' ' << size;
  }
};

static Datatype *type(JudgeArchitecture &arch, char kind, int width) {
  TypeFactory &types = *arch.types;
  if (kind == 'v') return types.getTypeVoid();
  if (kind == 'p')
    return types.getTypePointer(width, types.getBase(1, TYPE_UINT), arch.getDefaultDataSpace()->getWordSize());
  if (kind == 'a') return types.getTypeArray(width, types.getBase(4, TYPE_FLOAT));
  if (kind == 'b') return types.getTypeArray(width, types.getBase(8, TYPE_FLOAT));
  if (kind == 's' || kind == 'n') {
    const auto name = std::string(kind == 's' ? "judge_pair_" : "judge_union_") + std::to_string(width);
    if (auto *existing = types.findByName(name)) return existing;
    auto *first = types.getBase(width, TYPE_FLOAT);
    auto *second = types.getBase(width, TYPE_UINT);
    if (kind == 'n') {
      TypeUnion *choice = types.getTypeUnion(name);
      types.setFields({TypeField(0, 0, "first", first), TypeField(1, 0, "second", second)},
                      choice, width, first->getAlignment(), 0);
      return choice;
    }
    TypeStruct *pair = types.getTypeStruct(name);
    types.setFields({TypeField(0, 0, "first", first), TypeField(1, width, "second", second)},
                    pair, width * 2, first->getAlignment(), 0);
    return pair;
  }
  return types.getBase(width, kind == 'f' ? TYPE_FLOAT : kind == 'u' ? TYPE_UINT : TYPE_INT);
}

class Driver {
  JudgeArchitecture &arch;
  std::ostream &queries;
  std::mt19937 random;
  std::vector<Sample> registers;

  uint32_t pick(uint32_t n) { return random() % n; }

  Sample range(unsigned mode) {
    if (mode == 0 && arch.getStackSpace()) {
      AddrSpace *stack = arch.getStackSpace();
      const int offset = static_cast<int>(pick(128)) - 48;
      return {Address(stack, stack->wrapOffset(offset)), static_cast<int>(pick(16) + 1)};
    }
    auto sample = registers[pick(registers.size())];
    if (mode == 1) return sample;
    if (mode == 2) sample.addr = sample.addr + static_cast<int>(pick(13)) - 6;
    else sample.addr = sample.addr + static_cast<int>(pick(sample.size));
    sample.size = pick(24) + 1;
    return sample;
  }

  Datatype *writeType(bool output, bool small, bool choice) {
    static const char kinds[] = {'i', 'u', 'i', 'u', 'f', 'f', 'p', 'a', 'b', 's'};
    static const int sizes[] = {1, 2, 3, 4, 5, 6, 7, 8};
    static const int floats[] = {4, 8};
    char kind = small ? (output && pick(4) == 0 ? 'v' : 'i') : kinds[pick(sizeof(kinds))];
    if (output && !small && pick(5) == 0) kind = 'v';
    int width = 0;
    switch (kind) {
    case 'i': case 'u': width = small ? 1 : sizes[pick(sizeof(sizes) / sizeof(*sizes))]; break;
    case 'f': case 's': width = floats[pick(sizeof(floats) / sizeof(*floats))]; break;
    case 'p': width = arch.getDefaultDataSpace()->getAddrSize(); break;
    case 'a': case 'b': width = pick(6) + 1; break;
    }
    if (choice && (kind == 's' || kind == 'f')) kind = 'n';
    queries << ' ' << kind << ' ' << width;
    return type(arch, kind, width);
  }

  void prototype(ProtoModel &model, unsigned index) {
    queries << "P " << model.getName();
    PrototypePieces proto;
    proto.model = &model;
    const unsigned count = index % 4 == 0 ? pick(3) : pick(13);
    proto.firstVarArgSlot = pick(3) == 0 ? static_cast<int>(pick(count + 1)) : -1;
    queries << ' ' << proto.firstVarArgSlot;
    proto.outtype = writeType(true, index % 4 == 0, index % 8 == 2);
    for (unsigned i = 0; i < count; ++i) proto.intypes.push_back(writeType(false, index % 4 == 0, index % 8 == 2));
    queries << '\n';
    std::vector<ParameterPieces> params;
    std::string row = "P";
    try {
      model.assignParameterStorage(proto, params, false);
      for (const auto &param : params) row += parameter(arch, param);
    } catch (const ParamUnassignedError &) {
      std::cout << "P error\n";
      return;
    } catch (const LowlevelError &) {
      std::cout << "P invalid\n";
      return;
    }
    std::cout << row << '\n';
  }

  void containment(ProtoModel &model) {
    const auto sample = range(pick(4));
    const auto lo = range(pick(4));
    const int split = sample.size < 2 ? 0 : 1 + pick(sample.size - 1);
    queries << "C " << model.getName();
    sample.write(queries);
    lo.write(queries);
    queries << ' ' << split << '\n';
    const auto &addr = sample.addr;
    const auto size = sample.size;
    int slot = -1, span = -1;
    model.possibleInputParamWithSlot(addr, size, slot, span);
    VarnodeData container = {};
    const bool unjust = model.unjustifiedInputParam(addr, size, container);
    std::cout << "C " << model.characterizeAsInputParam(addr, size) << ' '
              << model.characterizeAsOutput(addr, size) << ' '
              << model.possibleInputParam(addr, size) << ' '
              << model.possibleOutputParam(addr, size) << ' '
              << slot << ' ' << span << ' '
              << (split > 0 && model.checkInputSplit(addr, size, split)) << ' '
              << model.checkInputJoin(addr, size, lo.addr, lo.size) << ' '
              << (unjust ? (container.space ? storage(container.getAddr(), container.size) : "?") : "-") << '\n';
  }

  void score(ProtoModelMerged &merged) {
    ParamActive trials(false);
    queries << "S " << merged.getName();
    const unsigned count = 1 + pick(6);
    for (unsigned i = 0; i < count; ++i) {
      const auto sample = range(pick(4));
      sample.write(queries);
      trials.registerTrial(sample.addr, sample.size);
      trials.getTrial(i).markActive();
    }
    queries << '\n';
    try {
      const auto *selected = merged.selectModel(&trials);
      std::cout << "S " << selected->getName() << '\n';
    } catch (const LowlevelError &) {
      std::cout << "S error\n";
    }
  }

  void trials(ProtoModel &model, unsigned index) {
    const bool output = index % 3 == 0;
    const bool subcall = index % 2 == 0;
    const unsigned count = pick(6) + 1;
    queries << "T " << model.getName() << ' ' << output << ' ' << subcall;
    ParamActive active(subcall);
    for (unsigned i = 0; i < count; ++i) {
      Sample sample = range(pick(4));
      // An in-range trial is more informative than an arbitrary register.
      for (unsigned attempt = 0; attempt < 24 && ((output && !model.possibleOutputParam(sample.addr, sample.size)) ||
           (!output && !model.possibleInputParam(sample.addr, sample.size))); ++attempt) {
        sample = range(pick(3));
      }
      uint32_t flags = pick(3);
      if (pick(6) == 0) flags |= 4;
      if (pick(8) == 0) flags |= 8;
      if (pick(4) == 0) flags |= 16;
      if (pick(4) == 0) flags |= 32;
      sample.write(queries);
      queries << ' ' << flags;
      active.registerTrial(sample.addr, sample.size);
      ParamTrial &trial = active.getTrial(i);
      if ((flags & 3) == 0) trial.markActive();
      if ((flags & 3) == 1) trial.markInactive();
      if ((flags & 3) == 2) trial.markNoUse();
      if (flags & 4) trial.setRemFormed();
      if (flags & 8) trial.setIndCreateFormed();
      if (flags & 16) trial.setAncestorRealistic();
      if (flags & 32) trial.setAncestorSolid();
    }
    queries << '\n';
    try {
      if (output) model.deriveOutputMap(&active);
      else model.deriveInputMap(&active);
    } catch (const LowlevelError &) {
      std::cout << "T error\n";
      return;
    }
    std::cout << "T " << active.isJoinReverse();
    for (int i = 0; i < active.getNumTrials(); ++i) {
      const auto &t = active.getTrial(i);
      std::cout << ' ' << t.getSlot() << ':' << t.getOffset() << ':'
                << t.isUsed() << t.isActive() << t.isDefinitelyNotUsed() << t.isUnref() << t.isChecked()
                << '@' << storage(t.getAddress(), t.getSize());
      if (const auto *e = t.getEntry()) {
        std::cout << '#' << e->getGroup() << ':';
        if (e->getSpace()->getType() == IPTR_JOIN) {
          const auto *join = arch.findJoin(e->getBase());
          std::cout << "join";
          for (int n = 0; n < join->numPieces(); ++n) {
            const auto &piece = join->getPiece(n);
            std::cout << ',' << storage(piece.getAddr(), piece.size);
          }
        } else {
          std::cout << storage(Address(e->getSpace(), e->getBase()), e->getSize());
        }
        std::cout << ':' << e->getType() << ':' << e->getMinSize();
      }
    }
    std::cout << '\n';
  }

public:
  Driver(JudgeArchitecture &a, std::ostream &q) : arch(a), queries(q), random(0x62776b31) {
    std::map<VarnodeData, std::string> all;
    arch.translate->getAllRegisters(all);
    for (const auto &pair : all) registers.push_back({pair.first.getAddr(), static_cast<int>(pair.first.size)});
    if (registers.empty()) registers.push_back({Address(arch.getDefaultCodeSpace(), 0), 1});
  }

  void run(unsigned count) {
    std::cout << "OK\n";
    for (const auto &pair : arch.models()) {
      ProtoModel &m = *pair.second;
      std::cout << "M " << m.getName() << ' ' << m.getExtraPop() << ' '
                << m.hasThisPointer() << ' ' << m.isConstructor() << ' ' << m.isMerged() << '\n';
      for (const auto &sample : registers) {
        queries << "E " << m.getName();
        sample.write(queries);
        queries << '\n';
        std::cout << "E " << m.hasEffect(sample.addr, sample.size) << '\n';
      }
      for (unsigned i = 0; i < count; ++i) {
        prototype(m, i);
        if (i % 4 == 0) containment(m);
        if (i % 16 == 0) {
          if (m.isMerged()) score(static_cast<ProtoModelMerged &>(m));
          else trials(m, i / 16);
        }
      }
    }
  }
};

int main(int argc, char **argv) {
  if (argc != 6) {
    std::cerr << "usage: dproto_judge GHIDRA LANGUAGE:COMPILER RAW QUERY_PATH COUNT\n";
    return 2;
  }
  startDecompilerLibrary(argv[1]);
  try {
    JudgeArchitecture arch(argv[3], argv[2]);
    DocumentStorage store;
    arch.init(store);
    std::ofstream queries(argv[4]);
    if (!queries) return 2;
    Driver(arch, queries).run(std::stoul(argv[5]));
  } catch (const LowlevelError &error) {
    std::cout << "ERR " << error.explain << '\n';
  } catch (const DecoderError &error) {
    std::cout << "ERR " << error.explain << '\n';
  }
}
