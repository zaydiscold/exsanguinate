// Every function's basic blocks (calls do not end a block): F entry, then start, end (exclusive), successors with flow type.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.block.*;
import java.io.*;
public class ListBlocks extends GhidraScript {
  public void run() throws Exception {
    BasicBlockModel m = new BasicBlockModel(currentProgram);
    try (PrintWriter w = new PrintWriter(new FileWriter(getScriptArgs()[0]))) {
      for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
        if (f.isExternal()) continue;
        w.println("F " + Long.toHexString(f.getEntryPoint().getOffset()) + " " + f.getName());
        CodeBlockIterator it = m.getCodeBlocksContaining(f.getBody(), monitor);
        while (it.hasNext()) {
          CodeBlock b = it.next();
          StringBuilder s = new StringBuilder(Long.toHexString(b.getMinAddress().getOffset()) + " " + Long.toHexString(b.getMaxAddress().getOffset() + 1));
          CodeBlockReferenceIterator d = b.getDestinations(monitor);
          while (d.hasNext()) { CodeBlockReference r = d.next(); if (!r.getFlowType().isCall()) s.append(" " + Long.toHexString(r.getDestinationAddress().getOffset()) + ":" + r.getFlowType()); }
          w.println(s);
        }
      }
    }
  }
}
