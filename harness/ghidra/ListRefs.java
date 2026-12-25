// Every reference from an instruction inside a function to an address in memory: from, to, type.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
public class ListRefs extends GhidraScript {
  public void run() throws Exception {
    try (PrintWriter w = new PrintWriter(new FileWriter(getScriptArgs()[0]))) {
      for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
        if (f.isExternal()) continue;
        String e = Long.toHexString(f.getEntryPoint().getOffset());
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (it.hasNext()) {
          Instruction i = it.next();
          for (Reference r : i.getReferencesFrom()) {
            if (!r.getToAddress().isMemoryAddress() || r.getToAddress().isExternalAddress()) continue;
            w.println(e + " " + Long.toHexString(i.getMinAddress().getOffset()) + " " + Long.toHexString(r.getToAddress().getOffset()) + " " + r.getReferenceType());
          }
        }
      }
    }
  }
}
