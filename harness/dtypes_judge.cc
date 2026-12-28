// Ghidra's type.cc, cast.cc, and grammar.cc are linked from build/oracle/obj.
#include "libdecomp.hh"
#include "architecture.hh"
#include "grammar.hh"
#include "cast.hh"
#include "funcdata.hh"

#include <cstddef>
#include <cstdlib>
#include <iostream>
#include <map>
#include <memory>
#include <new>
#include <sstream>

using namespace ghidra;

namespace {

// Ghidra orders dependency pointers by raw address. During the randomized run,
// monotone allocation gives those addresses the same order as arena indices.
alignas(std::max_align_t) unsigned char allocation[64 * 1024 * 1024];
size_t allocated = 0;
bool monotone = false;

void *allocate(size_t size) {
  if (monotone) {
    const size_t align = alignof(std::max_align_t);
    size_t start = (allocated + align - 1) & ~(align - 1);
    size = size ? size : 1;
    if (size > sizeof(allocation) - start)
      throw std::bad_alloc();
    allocated = start + size;
    return allocation + start;
  }
  if (auto *ptr = std::malloc(size ? size : 1))
    return ptr;
  throw std::bad_alloc();
}

void release(void *ptr) noexcept {
  auto value = reinterpret_cast<uintptr_t>(ptr);
  auto start = reinterpret_cast<uintptr_t>(allocation);
  if (value < start || value - start >= sizeof(allocation))
    std::free(ptr);
}

int sign(int n) { return (0 < n) - (n < 0); }

std::unique_ptr<Architecture> load(Element *root, DocumentStorage &docs) {
  if (root->getName() == "binaryimage") {
    docs.registerTag(root);
  } else {
    for (auto child : root->getChildren()) {
      if (child->getName() == "binaryimage" || child->getName() == "specextensions" ||
          child->getName() == "coretypes")
        docs.registerTag(child);
    }
  }
  auto capa = ArchitectureCapability::getCapability("xml");
  std::unique_ptr<Architecture> arch(capa->buildArchitecture("test", "", &std::cerr));
  arch->init(docs);
  arch->readLoaderSymbols("::");
  return arch;
}

void emit_config(Architecture &arch) {
  auto &f = *arch.types;
  auto space = arch.getDefaultDataSpace();
  auto probe = f.getTypeEnum("__dtypes_organization_probe");
  std::cout << "CFG " << f.getSizeOfPointer() << ' ' << f.getSizeOfAltPointer() << ' '
            << space->getAddrSize() << ' ' << space->getWordSize() << ' ' << space->isBigEndian()
            << ' ' << f.getSizeOfInt() << ' ' << f.getSizeOfLong() << ' ' << f.getSizeOfChar()
            << ' ' << f.getSizeOfWChar() << ' ' << probe->getSize() << ' '
            << (probe->getMetatype() == TYPE_INT) << ' ' << arch.max_basetype_size << ' '
            << arch.defaultfp->getName();
  for (int i = 1; i <= 32; ++i)
    std::cout << ' ' << f.getAlignment(i);
  std::cout << '\n';
}

void emit_type(Datatype *t) {
  if (!t) {
    std::cout << '-';
    return;
  }
  t->printRaw(std::cout);
  std::cout << ':' << t->getSize() << ':' << t->getAlignment() << ':'
            << t->getAlignSize() << ':' << t->getSubMeta();
}

void emit_shape(Datatype *t) {
  emit_type(t);
  if (t->getMetatype() == TYPE_PTR) {
    auto ptr = static_cast<TypePointer *>(t);
    std::cout << "->";
    emit_shape(ptr->getPtrTo());
  } else if (t->getMetatype() == TYPE_ARRAY) {
    std::cout << '[';
    emit_shape(static_cast<TypeArray *>(t)->getBase());
    std::cout << ']';
  } else if (t->getMetatype() == TYPE_CODE) {
    auto proto = static_cast<TypeCode *>(t)->getPrototype();
    if (proto) {
      std::cout << '(';
      for (int i = 0; i < proto->numParams(); ++i) {
        if (i) std::cout << ',';
        emit_shape(proto->getParam(i)->getType());
      }
      std::cout << ")->";
      emit_shape(proto->getOutputType());
    }
  }
}

void emit_layout(Datatype *t, bool shape = false) {
  if (shape) emit_shape(t);
  else emit_type(t);
  if (t->getMetatype() == TYPE_STRUCT || t->getMetatype() == TYPE_UNION) {
    for (int i = 0; i < t->numDepend(); ++i) {
      const TypeField *field = t->getMetatype() == TYPE_STRUCT
          ? &*(static_cast<TypeStruct *>(t)->beginField() + i) : static_cast<TypeUnion *>(t)->getField(i);
      std::cout << '|' << field->offset << ':' << field->name << '=';
      if (shape) emit_shape(field->type);
      else emit_type(field->type);
    }
  } else if (t->isEnumType() && t->getSubMeta() != SUB_UINT_PARTIALENUM) {
    auto en = static_cast<TypeEnum *>(t);
    for (auto it = en->beginEnum(); it != en->endEnum(); ++it)
      std::cout << '|' << it->first << '=' << it->second;
  }
}

void install_core(TypeFactory &f) {
  f.setCoreType("void", 0, TYPE_VOID, false);
  f.setCoreType("bool", 1, TYPE_BOOL, false);
  for (auto meta : {TYPE_UINT, TYPE_INT, TYPE_FLOAT, TYPE_UNKNOWN}) {
    std::vector<int> sizes = meta == TYPE_FLOAT ? std::vector<int>{4, 8, 10, 16}
                                               : std::vector<int>{1, 2, 4, 8};
    std::string name;
    metatype2string(meta, name);
    if (meta == TYPE_UNKNOWN) name = "xunknown";
    for (int sz : sizes) f.setCoreType(name + std::to_string(sz), sz, meta, false);
  }
  f.setCoreType("code", 1, TYPE_CODE, false);
  f.setCoreType("char", 1, TYPE_INT, true);
  f.setCoreType("wchar2", 2, TYPE_INT, true);
  f.setCoreType("wchar4", 4, TYPE_INT, true);
  f.cacheCoreTypes();
}

std::string organization(TypeFactory &f) {
  std::ostringstream xml;
  xml << "<data_organization><integer_size value='" << f.getSizeOfInt()
      << "'/><pointer_size value='" << f.getSizeOfPointer() << "'/><long_size value='"
      << f.getSizeOfLong() << "'/><char_size value='" << f.getSizeOfChar()
      << "'/><wchar_size value='" << f.getSizeOfWChar() << "'/><size_alignment_map>";
  for (int i = 1; i <= 32; ++i)
    xml << "<entry size='" << i << "' alignment='" << f.getAlignment(i) << "'/>";
  return xml.str() + "</size_alignment_map></data_organization>";
}


Varnode *value_leaf(Funcdata &fd, Datatype *type, int mode) {
  if (mode == 2 || mode == 3) {
    uintb value = mode == 2 ? 1 : (uintb(1) << (type->getSize() * 8 - 1));
    auto v = fd.newConstant(type->getSize(), value);
    v->updateType(type, true, true);
    return v;
  }
  auto v = fd.newUnique(type->getSize(), type);
  if (mode == 1) v->setExplicit();
  return v;
}

Varnode *value_node(Funcdata &fd, const Address &address, Datatype *type, int mode,
                   Datatype *left, int lm, Datatype *right, int rm) {
  if (mode < 4) return value_leaf(fd, type, mode);
  static const OpCode ops[] = {CPUI_CAST, CPUI_INT_EQUAL, CPUI_INT_AND, CPUI_INT_RIGHT,
      CPUI_INT_SRIGHT, CPUI_INT_XOR, CPUI_INT_OR, CPUI_INT_DIV, CPUI_INT_REM, CPUI_INT_SDIV,
      CPUI_INT_SREM, CPUI_INT_NEGATE, CPUI_INT_2COMP, CPUI_INT_ADD, CPUI_INT_SUB,
      CPUI_INT_LEFT, CPUI_INT_MULT, CPUI_COPY};
  const auto code = ops[mode - 4];
  const bool unary = code == CPUI_CAST || code == CPUI_INT_NEGATE ||
      code == CPUI_INT_2COMP || code == CPUI_COPY;
  auto op = fd.newOp(unary ? 1 : 2, address);
  fd.opSetOpcode(op, code);
  fd.opSetInput(op, value_leaf(fd, left, lm), 0);
  if (!unary) fd.opSetInput(op, value_leaf(fd, right, rm), 1);
  auto v = fd.newUniqueOut(type->getSize(), op);
  v->updateType(type, true, true);
  return v;
}

void emit_promotions(Architecture &arch, CastStrategyC &cast,
                     const std::vector<Datatype *> &pool, std::istream &in) {
  auto address = Address(arch.getDefaultCodeSpace(), 0x1000);
  Funcdata fd("dtypes_judge", "dtypes_judge", arch.symboltab->getGlobalScope(), address, nullptr);
  fd.setHighLevel();
  Varnode *inputs[2];
  for (auto &vn : inputs) {
    unsigned type, left, right;
    int mode, lm, rm;
    in >> type >> mode >> left >> lm >> right >> rm;
    vn = value_node(fd, address, pool.at(type), mode, pool.at(left), lm, pool.at(right), rm);
  }
  auto compare = fd.newOp(2, address);
  fd.opSetOpcode(compare, CPUI_INT_EQUAL);
  fd.opSetInput(compare, inputs[0], 0);
  fd.opSetInput(compare, inputs[1], 1);
  std::cout << 'G';
  for (unsigned i = 0; i < 2; ++i) {
    std::cout << ' ' << cast.localExtensionType(inputs[i], compare)
              << ' ' << cast.intPromotionType(inputs[i])
              << ' ' << cast.checkIntPromotionForCompare(compare, i);
  }
  std::cout << '|';
  emit_type(cast.arithmeticOutputStandard(compare));
  std::cout << '\n';
}

void random_cases(Architecture &arch) {
  emit_config(arch);
  TypeFactory f(&arch);
  DocumentStorage docs;
  std::istringstream spec(organization(*arch.types));
  XmlDecode decoder(&arch, docs.parseDocument(spec)->getRoot());
  f.decodeDataOrganization(decoder);
  f.setupSizes();
  auto probe = arch.types->findByName("__dtypes_organization_probe");
  std::istringstream enum_spec("<enum size='" + std::to_string(probe->getSize())
      + "' signed='" + (probe->getMetatype() == TYPE_INT ? "true" : "false") + "'/>");
  XmlDecode enum_decoder(&arch, docs.parseDocument(enum_spec)->getRoot());
  f.parseEnumConfig(enum_decoder);
  monotone = true;
  install_core(f);
  monotone = false;
  CastStrategyC c;
  CastStrategyJava java;
  c.setTypeFactory(&f);
  java.setTypeFactory(&f);
  auto ram = arch.getDefaultDataSpace();
  std::vector<Datatype *> pool;
  std::string line;
  unsigned index = 0;
  while (std::getline(std::cin, line)) {
    std::istringstream in(line);
    char op;
    if (!(in >> op)) continue;
    try {
      Datatype *made = nullptr;
      monotone = std::string("NPATRSUEFBQD").find(op) != std::string::npos;
      switch (op) {
      case 'N': {
        std::string name;
        in >> name;
        made = f.findByName(name);
        break;
      }
      case 'P': case 'A': case 'T': {
        unsigned a;
        int size;
        in >> a >> size;
        if (op == 'P') {
          unsigned word;
          in >> word;
          made = f.getTypePointer(size, pool.at(a), word);
        } else if (op == 'A') {
          made = f.getTypeArray(size, pool.at(a));
        } else {
          std::string name;
          in >> name;
          made = f.getTypedef(pool.at(a), name, 0, 0);
        }
        break;
      }
      case 'R': {
        unsigned parent, target, word;
        int size, offset;
        std::string name;
        in >> parent >> target >> size >> word >> offset >> name;
        if (name == "-") {
          auto parent_ptr = f.getTypePointer(size, pool.at(parent), word);
          made = f.getTypePointerRel(parent_ptr, pool.at(target), offset);
        } else {
          made = f.getTypePointerRel(size, pool.at(parent), pool.at(target), word, offset, name);
        }
        break;
      }
      case 'S': case 'U': {
        std::string name;
        unsigned n;
        in >> name >> n;
        std::vector<TypeField> fields;
        for (unsigned i = 0; i < n; ++i) {
          unsigned a;
          std::string name;
          in >> a >> name;
          fields.emplace_back(i, op == 'S' ? -1 : 0, name, pool.at(a));
        }
        int size, align;
        if (op == 'S') {
          auto aggregate = f.getTypeStruct(name);
          TypeStruct::assignFieldOffsets(fields, size, align);
          f.setFields(fields, aggregate, size, align, 0);
          made = aggregate;
        } else {
          auto aggregate = f.getTypeUnion(name);
          TypeUnion::assignFieldOffsets(fields, size, align, aggregate);
          f.setFields(fields, aggregate, size, align, 0);
          made = aggregate;
        }
        break;
      }
      case 'E': {
        std::string name;
        unsigned n;
        in >> name >> n;
        std::map<uintb, std::string> entries;
        for (unsigned i = 0; i < n; ++i) {
          uintb value;
          std::string name;
          in >> value >> name;
          entries.emplace(value, name);
        }
        auto en = f.getTypeEnum(name);
        f.setEnumValues(entries, en);
        made = en;
        break;
      }
      case 'F': {
        unsigned output, count, varargs;
        in >> output >> count >> varargs;
        PrototypePieces p;
        p.model = arch.defaultfp;
        p.outtype = pool.at(output);
        p.firstVarArgSlot = varargs ? count : -1;
        for (unsigned i = 0; i < count; ++i) {
          unsigned input;
          in >> input;
          p.intypes.push_back(pool.at(input));
        }
        made = f.getTypeCode(p);
        break;
      }
      case 'B': {
        unsigned a, b;
        in >> a >> b;
        auto global = arch.symboltab->getGlobalScope();
        auto first = pool.at(a);
        auto second = pool.at(b);
        global->addSymbol("scope_array", first, Address(ram, 32), Address());
        global->addSymbol("scope_struct", second, Address(ram, 32 + first->getSize()), Address());
        made = f.getTypeSpacebase(ram, Address());
        break;
      }
      case 'Y': {
        std::istringstream input(line.substr(2));
        XmlDecode data(&arch, docs.parseDocument(input)->getRoot());
        f.decodeDataOrganization(data);
        std::cout << "Y " << f.getSizeOfInt() << ' ' << f.getSizeOfLong() << ' '
                  << f.getSizeOfChar() << ' ' << f.getSizeOfWChar() << ' ' << f.getSizeOfPointer();
        for (int j = 1; j <= 32; ++j) std::cout << ' ' << f.getAlignment(j);
        std::cout << '\n';
        break;
      }
      case 'Z': {
        std::istringstream input(line.substr(2));
        XmlDecode data(&arch, docs.parseDocument(input)->getRoot());
        auto t = f.decodeType(data);
        std::ostringstream serialized;
        XmlEncode encoder(serialized);
        t->encode(encoder);
        auto xml = serialized.str();
        xml.erase(std::remove(xml.begin(), xml.end(), '\n'), xml.end());
        const size_t first = xml.find_first_not_of(" \t");
        std::cout << "Z " << xml.substr(first) << '\n';
        break;
      }
      case 'Q': {
        unsigned parent;
        int offset, size;
        in >> parent >> offset >> size;
        auto base = pool.at(parent);
        if (base->getMetatype() == TYPE_UNION)
          made = f.getTypePartialUnion(static_cast<TypeUnion *>(base), offset, size);
        else if (base->isEnumType())
          made = f.getTypePartialEnum(static_cast<TypeEnum *>(base), offset, size);
        else
          made = f.getTypePartialStruct(base, offset, size);
        break;
      }
      case 'J': {
        std::vector<Datatype *> sorted;
        f.dependentOrder(sorted);
        std::cout << 'J';
        for (auto type : sorted) {
          std::cout << '|';
          emit_shape(type);
          std::cout << ':' << type->getId();
        }
        std::cout << '\n';
        break;
      }
      case 'I': {
        unsigned a, b;
        in >> a >> b;
        std::cout << "I " << (pool.at(a) == pool.at(b)) << '\n';
        break;
      }
      case 'G': {
        emit_promotions(arch, c, pool, in);
        break;
      }
      case 'O': {
        unsigned a, b;
        int level;
        in >> a >> b >> level;
        auto x = pool.at(a), y = pool.at(b);
        std::cout << "O " << sign(x->compare(*y, level)) << ' '
                  << sign(x->compareDependency(*y)) << '\n';
        break;
      }
      case 'W': {
        unsigned a;
        int8 off;
        in >> a >> off;
        auto t = pool.at(a);
        std::cout << "W " << t->getHoleSize(off);
        for (int i = 0; i < 6 && t; ++i) {
          auto component = t->getSubType(off, &off);
          std::cout << '|';
          emit_type(component);
          std::cout << '@' << off;
          t = component;
        }
        std::cout << '\n';
        break;
      }
      case 'H': {
        unsigned a;
        int8 off;
        in >> a >> off;
        auto t = pool.at(a);
        std::cout << 'H';
        for (bool forward : {true, false}) {
          int8 diff = 0, element = 0;
          auto found = forward ? t->nearestArrayedComponentForward(off, &diff, &element)
                               : t->nearestArrayedComponentBackward(off, &diff, &element);
          std::cout << '|';
          emit_type(found);
          if (found) std::cout << '@' << diff << ':' << element;
        }
        std::cout << '\n';
        break;
      }
      case 'D': {
        unsigned a;
        int8 off, parent_offset = 0;
        bool wrap;
        in >> a >> off >> wrap;
        TypePointer *parent = nullptr;
        auto ptr = static_cast<TypePointer *>(pool.at(a));
        auto result = ptr->downChain(off, parent, parent_offset, wrap, f);
        std::cout << "D ";
        emit_type(result);
        std::cout << '@' << off << '|';
        emit_type(parent);
        std::cout << '@' << parent_offset << '\n';
        break;
      }
      case 'C': {
        unsigned a, b;
        bool care_sign, care_ptr;
        int off;
        in >> a >> b >> care_sign >> care_ptr >> off;
        auto x = pool.at(a), y = pool.at(b);
        std::cout << "C";
        for (CastStrategyC *strategy : {&c, static_cast<CastStrategyC *>(&java)}) {
          std::cout << ' ' << (strategy->castStandard(x, y, care_sign, care_ptr) != nullptr)
                    << ' ' << strategy->isSubpieceCast(x, y, off)
                    << ' ' << strategy->isSubpieceCastEndian(x, y, off, ram->isBigEndian())
                    << ' ' << strategy->isSextCast(x, y) << ' ' << strategy->isZextCast(x, y);
        }
        std::cout << '\n';
        break;
      }
      default:
        throw std::runtime_error("unknown operation");
      }
      monotone = false;
      if (made) {
        pool.push_back(made);
        std::cout << "L ";
        emit_layout(made);
        std::cout << '\n';
      }
    } catch (const LowlevelError &err) {
      throw std::runtime_error(std::to_string(index) + " " + line + ": " + err.explain);
    }
    ++index;
  }
  monotone = false;
}

void fixture(const char *path) {
  DocumentStorage docs;
  auto root = docs.openDocument(path)->getRoot();
  bool has_declarations = false;
  for (auto child : root->getChildren()) {
    if (child->getName() != "script") continue;
    for (auto item : child->getChildren()) {
      if (item->getContent().compare(0, 11, "parse line ") == 0) has_declarations = true;
    }
  }
  if (!has_declarations) {
    std::cout << "EMPTY\n";
    return;
  }
  auto arch = load(root, docs);
  emit_config(*arch);
  for (auto child : root->getChildren()) {
    if (child->getName() != "script") continue;
    for (auto item : child->getChildren()) {
      auto command = item->getContent();
      std::replace(command.begin(), command.end(), '\n', ' ');
      command.erase(std::remove(command.begin(), command.end(), '\r'), command.end());
      if (command.compare(0, 16, "pointer setting ") == 0) {
        std::istringstream args(command.substr(16));
        std::string name, parent, setting;
        int offset;
        args >> name >> parent >> setting;
        args.unsetf(std::ios::basefield);
        args >> offset;
        if (!args || setting != "offset") throw std::runtime_error(command);
        auto t = arch->types->findByName(parent);
        auto ptrto = TypePointerRel::getPtrToFromParent(t, offset, *arch->types);
        auto space = arch->getDefaultDataSpace();
        arch->types->getTypePointerRel(space->getAddrSize(), t, ptrto, space->getWordSize(), offset, name);
        continue;
      }
      if (command.compare(0, 11, "parse line ") != 0) continue;
      std::string declaration = command.substr(11);
      std::istringstream source(declaration);
      CParse parser(arch.get(), 4096);
      if (!parser.parseStream(source, CParse::doc_declaration))
        throw std::runtime_error(declaration + ": " + parser.getError());
      auto decls = parser.getResultDeclarations();
      if (!decls || decls->size() != 1 || !decls->at(0)->isValid())
        throw std::runtime_error(declaration);
      auto decl = decls->at(0);
      if (decl->hasProperty(CParse::f_extern)) {
        PrototypePieces p;
        if (!decl->getPrototype(p, arch.get())) throw std::runtime_error(declaration);
        std::cout << "X " << p.name << ':' << p.model->getName() << ':' << p.firstVarArgSlot << '=';
        emit_shape(p.outtype);
        for (unsigned i = 0; i < p.intypes.size(); ++i) {
          std::cout << '|' << p.innames.at(i) << '=';
          emit_shape(p.intypes.at(i));
        }
      } else {
        auto t = decl->getBaseType();
        if (decl->hasProperty(CParse::f_typedef)) {
          t = decl->buildType(arch.get());
          if (t->getMetatype() == TYPE_STRUCT) t = arch->types->setName(t, decl->getIdentifier());
          else t = arch->types->getTypedef(t, decl->getIdentifier(), 0, 0);
          std::cout << "T ";
        } else {
          std::cout << "L ";
        }
        emit_layout(t, true);
      }
      std::cout << '\n';
    }
  }
}

} // namespace

void *operator new(size_t size) { return allocate(size); }
void *operator new[](size_t size) { return allocate(size); }
void operator delete(void *ptr) noexcept { release(ptr); }
void operator delete[](void *ptr) noexcept { release(ptr); }
void operator delete(void *ptr, size_t) noexcept { release(ptr); }
void operator delete[](void *ptr, size_t) noexcept { release(ptr); }

int main(int argc, char **argv) {
  std::ios::sync_with_stdio(false);
  if (argc < 4) return 2;
  try {
    startDecompilerLibrary(argv[1]);
    if (std::string(argv[2]) == "random") {
      DocumentStorage docs;
      auto arch = load(docs.openDocument(argv[3])->getRoot(), docs);
      random_cases(*arch);
    } else if (std::string(argv[2]) == "fixtures") {
      for (int i = 3; i < argc; ++i) fixture(argv[i]);
    } else {
      return 2;
    }
  } catch (const LowlevelError &error) {
    std::cerr << error.explain << '\n';
    return 1;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
