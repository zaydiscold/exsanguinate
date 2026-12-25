// Decode every 4-byte word of a raw AArch64 file and print address and text. Only the loop is timed.
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import java.io.*;
public class ListWords extends GhidraScript {
  public void run() throws Exception {
    String out = getScriptArgs()[0];
    Address base = currentProgram.getMemory().getMinAddress();
    long n = currentProgram.getMemory().getSize() / 4;
    PseudoDisassembler d = new PseudoDisassembler(currentProgram);
    for (int pass = 0; pass < 3; pass++) {
      long bad = 0, t0 = System.nanoTime();
      try (PrintWriter w = new PrintWriter(new BufferedWriter(new FileWriter(out), 1 << 20))) {
        for (long i = 0; i < n; i++) {
          Address a = base.add(i * 4);
          PseudoInstruction ins = null;
          try { ins = d.disassemble(a); } catch (Exception e) { }
          w.print(Long.toHexString(i * 4)); w.print(' ');
          if (ins == null) { bad++; w.println("<unknown>"); } else w.println(ins.toString());
        }
      }
      println("PASS " + pass + " words " + n + " bad " + bad + " ms " + (System.nanoTime() - t0) / 1000000);
    }
  }
}
