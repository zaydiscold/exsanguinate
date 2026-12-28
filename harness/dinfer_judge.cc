// Ghidra typeop.cc, coreaction.cc and ruleaction.cc. Reuse the shared SSA reader.
#define main shared_rule_main
#include "rule_judge.cc"
#undef main

namespace {
Datatype *readType(istream &in, TypeFactory &tf) {
  int meta, size;
  if (!(in >> meta >> size)) throw runtime_error("short type");
  if (meta == TYPE_PTR) {
    int word;
    in >> word;
    return tf.getTypePointer(size, readType(in, tf), word);
  }
  if (meta == TYPE_ARRAY) return tf.getTypeArray(size, readType(in, tf));
  if (meta == TYPE_STRUCT || meta == TYPE_UNION) {
    bool un = meta == TYPE_UNION;
    string name = (un ? "Choice" : "Pair") + to_string(size);
    auto prior = tf.findByName(name);
    if (prior) return prior;
    auto field = tf.getBase(un ? size : size/2, TYPE_INT);
    int offset = un ? 0 : size/2;
    vector<TypeField> fields{{0,0,"a",field}, {un ? 1 : offset,offset,"b",tf.getBase(field->getSize(),TYPE_UINT)}};
    if (un) {
      auto dt = tf.getTypeUnion(name);
      tf.setFields(fields,dt,size,size,0);
      return dt;
    }
    auto dt = tf.getTypeStruct(name);
    tf.setFields(fields,dt,size,size/2,0);
    return dt;
  }
  return tf.getBase(size, type_metatype(meta));
}

void printType(ostream &s, Datatype *dt) {
  if (!dt) { s << '-'; return; }
  s << int(dt->getMetatype()) << '.' << dt->getSize();
  if (dt->getMetatype() == TYPE_PTR) {
    auto p = static_cast<TypePointer *>(dt);
    s << '.' << p->getWordSize() << '.';
    printType(s,p->getPtrTo());
    if (p->isPointerRel()) {
      auto rel = static_cast<TypePointerRel *>(p);
      s << '@' << rel->getByteOffset() << '.';
      printType(s,rel->getParent());
    }
  }
  if (dt->getMetatype() == TYPE_ARRAY) {
    s << '.';
    printType(s,static_cast<TypeArray *>(dt)->getBase());
  }
}

void state(Graph &graph, Funcdata &fd) {
  ostringstream buf;
  graph.dump(buf);
  string raw = buf.str();
  string space = "c8:" + to_string(fd.getArch()->createConstFromSpace(fd.getArch()->getDefaultDataSpace()).getOffset());
  for (size_t i = 0; (i = raw.find(space, i)) != string::npos;) raw.replace(i,space.size(),"c8:1");
  cout << raw << '|';
  for (auto b : graph.blocks) for (auto it=b->beginOp();it!=b->endOp();++it) {
    auto op = *it;
    cout << int(op->stopsTypePropagation()) + 2*op->doesSpecialPrinting() + 4*op->isPtrFlow();
    for (int i=-1;i<op->numInput();++i) {
      auto v = i < 0 ? op->getOut() : op->getIn(i);
      if (!v) continue;
      cout << ',' << (int(v->isStackStore()) + 2*v->isPtrFlow() + 4*v->isTypeLock()) << '/';
      printType(cout, v->getType());
    }
    cout << '|';
  }
}

void typedCase(istream &in, Funcdata &fd) {
  string name;
  int index, mode;
  in >> name >> index >> mode;
  Graph graph;
  graph.read(in,fd,mode);
  auto &arch = *fd.getArch();
  fd.setTypeRecovery(true);
  fd.startTypeRecovery();
  for (auto op : graph.ops) {
    if (op->code() == CPUI_LOAD || op->code() == CPUI_STORE || op->code() == CPUI_SEGMENTOP) {
      auto id = find(graph.vars.begin(),graph.vars.end(),op->getIn(0));
      auto v = fd.newVarnodeSpace(arch.getDefaultDataSpace());
      fd.opSetInput(op,v,0);
      if (id != graph.vars.end()) *id = v;
    }
  }
  int id, lock;
  while (in >> id >> lock) graph.vars.at(id)->updateType(readType(in,*arch.types),lock,true);
  if (name == "ActionInferTypes") {
    ActionInferTypes action("analysis");
    action.reset(fd);
    for (int i=0;i<8;++i) {
      action.apply(fd);
      for (auto v : graph.vars) { printType(cout,v->getType()); cout << ','; }
      cout << fd.isTypeRecoveryExceeded() << '|';
    }
    cout << '\n';
    return;
  }
  unique_ptr<Rule> rule(makeRule(name,arch));
  rule->reset(fd);
  auto op = graph.ops.at(index);
  auto result = rule->applyOp(op,fd);
  cout << 'A' << index << ':' << result;
  state(graph,fd);
  cout << '\n';
}
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  ios::sync_with_stdio(false);
  cin.tie(nullptr);
  int line = 0;
  try {
    startDecompilerLibrary(argv[1]);
    DocumentStorage store;
    istringstream image(R"(<binaryimage arch="x86:LE:64:default:gcc"><bytechunk space="ram" offset="0">c3</bytechunk></binaryimage>)");
    store.registerTag(store.parseDocument(image)->getRoot());
    unique_ptr<Architecture> arch(ArchitectureCapability::getCapability("xml")->buildArchitecture("infer", "", &cerr));
    arch->init(store);
    Funcdata fd("infer","infer",arch->symboltab->getGlobalScope(),Address(arch->getDefaultCodeSpace(),0),nullptr);
    fd.startProcessing();
    fd.clear();
    string text;
    while (getline(cin,text)) {
      ++line;
      istringstream in(text);
      typedCase(in,fd);
      fd.clear();
    }
    return 0;
  } catch (const LowlevelError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const DecoderError &e) { cerr << line << ": " << e.explain << '\n'; }
    catch (const exception &e) { cerr << line << ": " << e.what() << '\n'; }
  return 1;
}
