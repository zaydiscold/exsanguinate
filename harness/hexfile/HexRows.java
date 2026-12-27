//@category Interchange
import ghidra.app.script.GhidraScript;
import java.util.HexFormat;

public class HexRows extends GhidraScript {
    public void run() throws Exception {
        for (var block : currentProgram.getMemory().getBlocks()) {
            if (!block.isInitialized() || block.getSize() > 1024) throw new Exception("Unexpected fixture");
            byte[] data = new byte[(int)block.getSize()];
            if (block.getBytes(block.getStart(), data) != data.length) throw new Exception("Short read");
            println("HEXROW " + block.getStart().getOffset() + " " + HexFormat.of().formatHex(data));
        }
        var entries = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (entries.hasNext()) println("HEXENTRY " + entries.next().getOffset());
    }
}
