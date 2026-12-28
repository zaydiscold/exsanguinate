// ActionConditionalExe from condexe.cc is a whole-function action, outside the rule pool.
if (name == "ActionConditionalExe") {
  ActionConditionalExe action("analysis");
  action.reset(fd);
  int changes = action.perform(fd);
  graph.blocks.clear();
  auto &cfg = fd.getBasicBlocks();
  for (int i = 0; i < cfg.getSize(); ++i)
    graph.blocks.push_back(static_cast<BlockBasic *>(cfg.getBlock(i)));
  if (changes) {
    cout << "A0:" << changes;
    graph.dump(cout);
    cout << '|';
  }
  cout << 'Z' << changes;
  graph.dump(cout);
  cout << '\n';
  return;
}
