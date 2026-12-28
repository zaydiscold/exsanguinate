// Generated p-code cases for the coreaction.cc differential judge.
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
  if (mode >= 1950) {
    fd.startProcessing();
    auto *fc = fd.getCallSpecs(0);
    auto *call = fc->getOp();
    const auto choice = mode - 1950;
    auto *space = arch.getDefaultCodeSpace();
    auto *model = arch.defaultfp;
    auto *void_type = arch.types->getTypeVoid();
    fc->setInternal(model, void_type);
    if (choice % 4 == 2) fc->setOverride(true);
    if (choice != 0) fd.opSetOpcode(call, CPUI_CALLIND);
    auto *value = fd.newConstant(4, salt & ~3ULL);
    if (choice >= 8) {
      PrototypePieces prototype;
      prototype.model = model;
      prototype.outtype = void_type;
      prototype.firstVarArgSlot = -1;
      auto *code = arch.types->getTypeCode(prototype);
      value = fd.newVarnode(4, arch.translate->getRegister("EAX").getAddr());
      value->updateType(arch.types->getTypePointer(4, code, 1), true, true);
      fd.startTypeRecovery();
    } else if (choice >= 2) {
      const auto addr = Address(space, value->getOffset());
      auto *symbol = arch.symboltab->getGlobalScope()->addFunction(addr, "target" + std::to_string(salt));
      auto *callee = symbol->getFunction();
      callee->getFuncProto().setModel(model);
      if (choice == 3) callee->getFuncProto().setNoReturn(true);
      if (choice == 4) callee->getFuncProto().setInline(true);
      if (choice == 5) {
        auto *copy = fd.newOp(1, call->getAddr());
        fd.opSetOpcode(copy, CPUI_COPY);
        fd.opSetInput(copy, value, 0);
        value = fd.newUniqueOut(4, copy);
        fd.opInsertBefore(copy, call);
      }
    }
    if (choice != 0) fd.opSetInput(call, value, 0);
    flow_finished[&fd] = false;
    ActionDeindirect action("base");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 1900) {
    arch.commentdb->clearType(fd.getAddress(), ~0U);
    fd.startProcessing();
    auto &proto = fd.getFuncProto();
    auto *call = fd.getCallSpecs(0);
    auto *space = arch.getDefaultCodeSpace();
    const auto choice = mode - 1900;
    proto.setInputErrors(choice % 4 == 1 || choice % 4 == 3);
    proto.setOutputErrors(choice % 4 >= 2);
    call->setInputErrors(choice >= 4);
    call->setOutputErrors(choice >= 8);
    if (choice >= 8) fd.getOverride().insertDeadcodeDelay(arch.getStackSpace(), choice & 3);
    std::unique_ptr<Funcdata> target;
    if (choice % 2 != 0) {
      const auto name = "target" + std::to_string(salt);
      target.reset(new Funcdata(name, name, arch.symboltab->getGlobalScope(), Address(space, 6), nullptr));
      call->setFuncdata(target.get());
    }
    if (choice == 3 || choice == 7) {
      auto *model = arch.getModel("dcall-unknown");
      if (!model) model = arch.createUnknownModel("dcall-unknown");
      proto.setModel(model);
      proto.setInputLock(true);
    }
    fd.opInsertInput(call->getOp(), fd.newConstant(4, salt), call->getOp()->numInput());
    flow_finished[&fd] = false;
    ActionPrototypeWarnings action("base");
    action.reset(fd);
    action.perform(fd);
    return;
  }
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
  if (mode >= 1400 && mode < 1450) {
    fd.startProcessing();
    auto *fc = fd.getCallSpecs(0);
    std::unique_ptr<Funcdata> target;
    if (mode % 4 == 0) fc->setInternal(arch.getModel("__regparm3"), arch.types->getTypeVoid());
    if (mode % 4 >= 2) {
      target.reset(new Funcdata("target", "target", arch.symboltab->getGlobalScope(),
                               Address(arch.getDefaultCodeSpace(), 6), nullptr));
      target->getFuncProto().setModel(arch.getModel("__regparm3"));
      target->getFuncProto().setModelLock(mode % 2 == 0);
      fc->setFuncdata(target.get());
    }
    arch.evalfp_called = arch.getModel(mode % 2 == 0 ? "__cdecl" : "__cdeclf");
    fd.opInsertInput(fc->getOp(), fd.newConstant(4, salt), fc->getOp()->numInput());
    flow_finished[&fd] = false;
    ActionDefaultParams action("base");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 1300 && mode < 1400) {
    fd.startProcessing();
    auto *fc = fd.getCallSpecs(0);
    auto *model = mode % 2 == 0 ? arch.defaultfp : arch.getModel("__regparm3");
    fc->setInternal(model, arch.types->getTypeVoid());
    if (mode % 4 != 3) {
      PrototypePieces pieces;
      pieces.model = model;
      pieces.firstVarArgSlot = mode % 3 == 0 ? 1 : -1;
      pieces.outtype = mode % 4 == 0 ? arch.types->getBase(4, TYPE_INT) : arch.types->getTypeVoid();
      pieces.intypes.push_back(arch.types->getBase(4, TYPE_UINT));
      pieces.innames.push_back("arg");
      fc->setPieces(pieces);
    }
    fd.opInsertInput(fc->getOp(), fd.newConstant(4, salt), fc->getOp()->numInput());
    flow_finished[&fd] = false;
    if (mode < 1350) {
      ActionFuncLink action("protorecovery");
      action.reset(fd);
      action.perform(fd);
    } else {
      ActionFuncLinkOutOnly action("noproto");
      action.reset(fd);
      action.perform(fd);
    }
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
  const auto new_block = [&]() {
    auto *block = cfg.newBlockBasic(&fd);
    block->index = cfg.getSize() - 1;
    return block;
  };
  uintb pc = salt % 0x1000000;
  auto *entry = new_block();
  fd.setBasicBlockRange(entry, Address(space, pc), Address(space, pc + 32));
  cfg.setStartBlock(entry);

  auto add = [&](BlockBasic *b, OpCode code, VarnodeData dst, const vector<Varnode *> &ins) {
    return emit(fd, b, code, dst, ins, pc++);
  };
  auto constant = [&](uintb val) { return fd.newConstant(sp.size, val & calc_mask(sp.size)); };
  auto loc = [&](VarnodeData data) { return fd.newVarnode(data.size, data.getAddr()); };

  if (mode >= 500 && mode < 600) {
    auto *a = new_block();
    auto *b = new_block();
    auto *join = new_block();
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
  if (mode >= 1700 && mode < 1750) {
    auto *model = arch.defaultfp;
    const auto reg = arch.translate->getRegister("EAX");
    model->internalstorage = {reg};
    auto *input = mode % 4 == 3 ? fd.setInputVarnode(loc(sp)) : constant(salt);
    auto *internal = add(entry, CPUI_COPY, reg, {input})->getOut();
    add(entry, CPUI_STORE, noout, {fd.newVarnodeSpace(space), constant(16), internal});
    flow_finished[&fd] = false;
    ActionInternalStorage action("base");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 1800) {
    for (uint4 i = 0; i <= salt % 11; ++i) {
      add(entry, CPUI_COPY, temp, {constant(salt + i)});
      temp.offset += temp.size;
    }
    flow_finished[&fd] = false;
    if (mode < 1850) {
      ActionStartTypes action("typerecovery");
      action.reset(fd);
      if (mode % 4 == 0) fd.startTypeRecovery();
      action.perform(fd);
    } else {
      ActionStartCleanUp action("cleanup");
      if (mode % 4 == 0) fd.startCleanUp();
      action.reset(fd);
      action.perform(fd);
    }
    return;
  }
  if (mode >= 1750) {
    auto *segment = arch.userops.getSegmentOp(space->getIndex());
    if (!segment) {
      const uint4 index = arch.userops.useroplist.size();
      segment = new SegmentOp("dcall-segment", &arch, index);
      segment->spc = space;
      segment->innerinsize = 2;
      arch.userops.registerOp(segment);
    }
    segment->baseinsize = mode % 4 == 2 ? 0 : 2;
    const uintb userop = mode % 4 == 3 ? segment->getIndex() + 1 : segment->getIndex();
    add(entry, CPUI_CALLOTHER, temp, {constant(userop), constant(salt), constant(salt >> 8)});
    flow_finished[&fd] = false;
    segment_finished[&fd] = false;
    ActionSegmentize action("base");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 1600 && mode < 1700) {
    const uint4 entries = uint4(2) << (mode % 3);
    auto *base = fd.setInputVarnode(loc(sp));
    auto *normal = add(entry, CPUI_INT_AND, temp, {base, constant(entries - 1)})->getOut();
    temp.offset += sp.size;
    const uintb target_pc = pc + 64;
    auto *dest = add(entry, CPUI_INT_ADD, temp, {normal, constant(target_pc)})->getOut();
    auto *branch = add(entry, CPUI_BRANCHIND, noout, {dest});
    auto *table = fd.installJumpTable(branch->getAddr());
    table->setIndirectOp(branch);
    for (uint4 i = 0; i < entries; ++i) {
      auto *b = new_block();
      fd.setBasicBlockRange(b, Address(space, target_pc + i), Address(space, target_pc + i));
      emit(fd, b, CPUI_RETURN, noout, {constant(0)}, target_pc + i);
      cfg.addEdge(entry, b);
      table->addresstable.emplace_back(space, target_pc + i);
      table->block2addr.emplace_back(i, i);
    }
    table->lastBlock = entries - 1;
    fd.calcNZMask();
    flow_finished[&fd] = false;
    ActionSwitchNorm action("switchnorm");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 1450 && mode < 1600) {
    fd.flags |= Funcdata::double_precis_on;
    PrototypePieces pieces;
    pieces.model = arch.defaultfp;
    pieces.firstVarArgSlot = -1;
    pieces.outtype = arch.types->getTypeVoid();
    pieces.intypes.push_back(arch.types->getBase(8, TYPE_UINT));
    pieces.innames.push_back("arg");
    fd.getFuncProto().setPieces(pieces);
    auto *param = fd.getFuncProto().getParam(0);
    auto *whole = fd.setInputVarnode(fd.newVarnode(param->getSize(), param->getAddress()));
    temp.size = 4;
    auto *lo = add(entry, CPUI_SUBPIECE, temp, {whole, constant(0)})->getOut();
    if (mode % 4 == 0) lo->setPrecisLo();
    temp.offset += sp.size;
    add(entry, CPUI_SUBPIECE, temp, {whole, constant(mode % 4 == 3 ? 2 : 4)});
    flow_finished[&fd] = false;
    ActionParamDouble action("protorecovery");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 1200 && mode < 1300) {
    auto *left = new_block();
    auto *right = new_block();
    fd.setBasicBlockRange(left, Address(space, pc + 16), Address(space, pc + 18));
    fd.setBasicBlockRange(right, Address(space, pc + 20), Address(space, pc + 22));
    cfg.addEdge(entry, left);
    cfg.addEdge(entry, right);
    auto *branch = emit(fd, entry, CPUI_CBRANCH, noout, {fd.newCodeRef(Address(space, pc + 20)), constant(salt & 1)}, pc);
    auto *a = emit(fd, left, CPUI_RETURN, noout, {constant(0)}, pc + 18);
    auto *b = emit(fd, right, CPUI_RETURN, noout, {constant(0)}, pc + 22);
    const Address &target = mode % 4 == 0 ? a->getAddr() : b->getAddr();
    fd.getOverride().insertForceGoto(branch->getAddr(), mode % 4 == 3 ? Address(space, pc + 160) : target);
    flow_finished[&fd] = false;
    ActionForceGoto action("blockrecovery");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 1100 && mode < 1200) {
    fd.heritage.pass = 1;
    arch.readonlypropagate = true;
    const int variant = mode % 8;
    if (variant == 0 || variant == 1 || variant == 2) {
      auto *src = fd.setInputVarnode(loc(sp));
      auto *value = add(entry, CPUI_INT_XOR, temp, {src, constant(salt)})->getOut();
      if (variant == 0) value->setConsume(0);
      else value->setAutoLiveHold();
      temp.offset += sp.size;
      add(entry, CPUI_INT_ADD, temp, {value, constant(1)});
    } else if (variant == 3 || variant == 4 || variant == 5) {
      auto *mem = loc({space, variant == 3 ? 0U : 0x102000U, 4});
      mem->setFlags(variant == 5 ? Varnode::volatil : Varnode::readonly);
      add(entry, CPUI_INT_XOR, temp, {mem, constant(salt)});
    } else {
      auto *value = add(entry, CPUI_COPY, {space, 32, 4}, {constant(salt)})->getOut();
      value->setFlags(variant == 6 ? Varnode::volatil : Varnode::readonly);
    }
    flow_finished[&fd] = false;
    ActionVarnodeProps action("base");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 1000 && mode < 1100) {
    auto *base = fd.setInputVarnode(loc(sp));
    auto *ptr = add(entry, CPUI_INT_ADD, sp, {base, constant(salt)})->getOut();
    if (mode % 4 != 1) {
      temp.offset += sp.size;
      add(entry, CPUI_INT_SUB, temp, {ptr, constant(20)});
    }
    temp.offset += sp.size;
    add(entry, CPUI_INT_XOR, temp, {ptr, constant(55)});
    if (mode % 4 == 0) ptr->setFlags(Varnode::spacebase);
    flow_finished[&fd] = false;
    ActionSpacebase action("base");
    action.reset(fd);
    action.perform(fd);
    return;
  }
  if (mode >= 900 && mode < 1000) {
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
        specs.back()->setInternal(arch.defaultfp, arch.types->getTypeVoid());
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
      tail = new_block();
      fd.setBasicBlockRange(tail, Address(space, pc), Address(space, pc + 32));
      cfg.addEdge(entry, tail);
      if (mode == 17) {
        auto *path = new_block();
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
    auto *middle = new_block();
    auto *tail = new_block();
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
