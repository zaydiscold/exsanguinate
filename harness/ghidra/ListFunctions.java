// Every function Ghidra found: entry address, body size, name, thunk flag, memory block.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;
public class ListFunctions extends GhidraScript {
  public void run() throws Exception {
    try (PrintWriter w = new PrintWriter(new FileWriter(getScriptArgs()[0]))) {
      for (Function f : currentProgram.getFunctionManager().getFunctions(true))
        w.println("0x" + Long.toHexString(f.getEntryPoint().getOffset()) + "\t" + f.getBody().getNumAddresses() + "\t" + f.getName() + "\t" + (f.isThunk() ? "thunk" : "-") + "\t" + currentProgram.getMemory().getBlock(f.getEntryPoint()).getName());
    }
  }
}
