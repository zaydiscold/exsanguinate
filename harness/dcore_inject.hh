// Capture the unbound injection and raw op bank before FlowInfo processes it.
namespace {
string inject_row, prior_bank;
Address inject_addr;

void rawloc(ostream &s, const Varnode *vn) {
  node(s,vn);
}

void rawop(ostream &s, PcodeOp *p) {
  s << ' ' << p->getTime() << ' ' << p->getAddr().getOffset() << ' ' << int(p->code())
    << ' ' << p->flags << ' ' << p->addlflags << ' ' << (p->getOut() != nullptr);
  if (p->getOut()) rawloc(s,p->getOut());
  s << ' ' << p->numInput();
  for (int j=0; j<p->numInput(); ++j) rawloc(s,p->getIn(j));
}

string bank(FlowInfo &flow, bool pre) {
  ostringstream s;
  auto it = flow.visited.find(inject_addr);
  auto &q = flow.qlst;
  if (!pre) s << 'I';
  s << ' ' << flow.obank.getUniqId() << ' ' << (it == flow.visited.end() ? nil : it->second.seqnum.getTime());
  if (pre) s << ' ' << q.size();
  for (auto *fc : q) {
    if (!pre) s << " C";
    auto &a = fc->getEntryAddress();
    s << ' ' << fc->getOp()->getTime() << ' ' << (a.isInvalid() ? 0 : a.getOffset()) << ' ' << fc->getParamshift();
  }
  vector<PcodeOp *> ops(flow.obank.beginDead(), flow.obank.endDead());
  if (pre) {
    s << ' ' << ops.size();
    for (auto *p : ops) s << ' ' << p->getTime();
    std::sort(ops.begin(), ops.end(), [](PcodeOp *a, PcodeOp *b) { return a->getTime() < b->getTime(); });
  }
  for (auto *p : ops) {
    if (!pre) s << " O";
    rawop(s,p);
  }
  return s.str();
}

// Evaluate the compiled snippet with symbolic locations, independent of the real call.
struct Unbound : PcodeEmit {
  ostringstream text;
  int count = 0;
  map<pair<AddrSpace *,uintb>,pair<int,int>> handles;
  void argument(VarnodeData &v, int kind, int slot, AddrSpace *tmp) {
    v.space = tmp;
    v.offset = tmp->getHighest() - 64 * (handles.size() + 1);
    handles[{tmp,v.offset}] = {kind,slot};
  }
  uintb base, target;
  void loc(const VarnodeData &v, bool spaceid = false) {
    auto it = handles.find({v.space,v.offset});
    int kind = 0, slot = 0;
    if (it != handles.end()) { kind = it->second.first; slot = it->second.second; }
    else if (v.offset == base) kind = 3;
    else if (v.offset == target) kind = 4;
    text << ' ' << kind << ' ' << slot << ' ' << space(v.space) << ' '
         << (kind ? 0 : spaceid ? space((AddrSpace *)(uintp)v.offset) : v.offset) << ' ' << v.size;
  }
  void dump(const Address &, OpCode code, VarnodeData *dst, VarnodeData *args, int4 n) override {
    ++count;
    text << ' ' << int(code) << ' ' << (dst != nullptr);
    if (dst) loc(*dst);
    text << ' ' << n;
    for (int j=0; j<n; ++j) loc(args[j], j == 0 && (code == CPUI_LOAD || code == CPUI_STORE));
  }
};
}

namespace ghidra {
void dcore_inject_before(FlowInfo &flow, InjectPayload &payload, InjectContext &ctx, PcodeOp *op) {
  inject_addr = op->getAddr();
  prior_bank = bank(flow,false);
  ostringstream s;
  auto *tmp = flow.glb->getUniqueSpace();
  auto *ram = flow.glb->getDefaultCodeSpace();
  s << "inject " << inject_addr.getOffset() << ' ' << space(ram) << ' ' << space(tmp)
    << ' ' << op->getTime() << bank(flow,true) << ' ' << payload.isIncidentalCopy()
    << ' ' << payload.getParamShift() << ' ' << payload.sizeInput();
  for (int i=0; i<payload.sizeInput(); ++i) s << ' ' << payload.getInput(i).getSize();
  auto &overrides = flow.data.getOverride().indirectover;
  s << ' ' << overrides.size();
  for (auto &e : overrides) s << ' ' << e.first.getOffset() << ' ' << e.second.getOffset();
  s << ' ' << (payload.sizeOutput() ? payload.getOutput(0).getSize() : nil);
  auto ins = ctx.inputlist, outs = ctx.output;
  auto base = ctx.baseaddr, next = ctx.nextaddr, target = ctx.calladdr;
  Unbound emit;
  emit.base = ram->getHighest() / 3 - 17;
  emit.target = ram->getHighest() / 5 - 9;
  ctx.baseaddr = ctx.nextaddr = Address(ram,emit.base);
  ctx.calladdr = Address(ram,emit.target);
  for (int i=0; i<ins.size(); ++i) emit.argument(ctx.inputlist[i],1,i,tmp);
  if (!outs.empty()) emit.argument(ctx.output[0],2,0,tmp);
  payload.inject(ctx,emit);
  ctx.inputlist = ins; ctx.output = outs;
  ctx.baseaddr = base; ctx.nextaddr = next; ctx.calladdr = target;
  s << ' ' << emit.count << emit.text.str();
  inject_row = s.str();
}

void dcore_inject_after(FlowInfo &flow) {
  auto after = bank(flow,false);
  cout << "DCORE " << inject_row << '\t' << (after != prior_bank) << '\t' << after << '\n';
  inject_row.clear();
}
}

namespace {
void generate_injection(Funcdata &fd, int mode, uintb salt) {
  auto &arch = *fd.getArch();
  auto *ram = arch.getDefaultCodeSpace();
  auto *lib = arch.pcodeinjectlib;
  auto *tmp = arch.getUniqueSpace();
  auto &mg = arch.userops;
  static map<int,int> ids;
  const char *snippets[] = {
    "result = alpha + beta;",
    "local t:4 = alpha ^ beta; result = t + alpha;",
    "result = *:4 alpha; *:4 beta = result;",
    "if (alpha == beta) goto <same>; EAX = beta; <same> result = alpha;",
    "result = alpha; EDX = beta;",
    "EAX = EBX; call [EDX];",
    "EAX = EAX + 1; ECX = EAX; EDX = *:4 ESP;",
    "if (EAX != 0) goto <skip>; EDX = 1; <skip> call [EBX];",
    "EAX = inst_start; EBX = inst_next; EDX = inst_dest + 4; call [ECX];",
    "EDX = EAX; return [EAX]; EAX = EBX;"
  };
  bool user = mode < 45;
  if (!ids.count(mode)) {
    XmlDecode decoder(&arch);
    string body = string("<body><![CDATA[") + snippets[mode-40] + "]]></body></pcode>";
    if (user) {
      auto found = std::find_if(mg.useroplist.begin(),mg.useroplist.end(),
                                [](UserPcodeOp *u){ return dynamic_cast<UnspecializedPcodeOp *>(u) != nullptr; });
      if (found == mg.useroplist.end()) throw LowlevelError("No free user operation");
      int key = (*found)->getIndex();
      string name = (*found)->getName();
      istringstream spec("<callotherfixup targetop='" + name + "'><pcode>"
                         "<input name='alpha' size='4'/><input name='beta' size='4'/>"
                         "<output name='result' size='4'/>" + body + "</callotherfixup>");
      decoder.ingestStream(spec);
      mg.decodeCallOtherFixup(decoder,&arch);
      ids[mode] = key;
    } else {
      istringstream spec("<callfixup name='generated" + std::to_string(mode) + "'><pcode>" + body + "</callfixup>");
      decoder.ingestStream(spec);
      ids[mode] = lib->decodeInject("generated","",InjectPayload::CALLFIXUP_TYPE,decoder);
    }
  }
  int key = ids.at(mode);
  auto *payload = lib->getPayload(user ? static_cast<InjectedUserOp *>(mg.getOp(key))->getInjectId() : key);
  payload->incidentalCopy = (salt & 2) != 0;
  payload->paramshift = (mode == 45 || mode == 47 || mode == 48) ? 1 + salt % 3 : 0;
  Address pc(ram, salt % 0x10000000);
  FlowInfo flow(fd,fd.obank,fd.bblocks,fd.qlst);
  auto copy = [&](int n) {
    auto *o = fd.newOp(1,pc);
    fd.opSetOpcode(o,CPUI_COPY);
    fd.opSetInput(o,fd.newConstant(4,salt+n),0);
    fd.newVarnodeOut(4,Address(tmp,64*n),o);
    return o;
  };
  auto *previous = (salt & 4) ? copy(1) : nullptr;
  auto *op = fd.newOp(user ? 3 : 1,pc);
  auto *first = previous ? previous : op;
  fd.opMarkStartBasic(first);
  first->setFlag(PcodeOp::startmark);
  flow.visited[pc].seqnum = first->getSeqNum();
  flow.visited[pc].size = 1;
  if (user) {
    fd.opSetOpcode(op,CPUI_CALLOTHER);
    fd.opSetInput(op,fd.newConstant(4,key),0);
    fd.opSetInput(op,fd.newVarnode(4,Address(tmp,128+salt%1024)),1);
    fd.opSetInput(op,fd.newConstant(4,salt),2);
    fd.newVarnodeOut(4,Address(tmp,2048+salt%1024),op);
  } else {
    fd.opSetOpcode(op,CPUI_CALL);
    fd.opSetInput(op,fd.newCodeRef(pc+64),0);
    flow.setupCallSpecs(op,nullptr);
    fd.qlst.back()->setInjectId(key);
  }
  if (salt & 8) copy(2);
  if (salt & 16) {
    auto *other = fd.newOp(1,pc);
    fd.opSetOpcode(other,CPUI_CALL);
    fd.opSetInput(other,fd.newCodeRef(pc+128),0);
    flow.setupCallSpecs(other,nullptr);
  }
  if (!user && (salt & 32)) fd.getOverride().insertIndirectOverride(pc, pc + ((salt & 64) ? 64 : 256));
  flow.injectlist.push_back(op);
  flow.injectPcode();
}
}
