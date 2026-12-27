//@category Interchange
import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.IntelHexExporter;
import java.io.File;
import java.util.HexFormat;

public class HexExportRows extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (var block : currentProgram.getMemory().getBlocks()) {
            if (!block.isInitialized() || block.getSize() > 1024) {
                throw new IllegalStateException("Unexpected memory block in synthetic fixture");
            }
            byte[] data = new byte[(int) block.getSize()];
            if (block.getBytes(block.getStart(), data) != data.length) {
                throw new IllegalStateException("Short fixture read");
            }
            println("HEXROW " + block.getStart().getOffset() + " " + HexFormat.of().formatHex(data));
        }
        var entries = currentProgram.getSymbolTable().getExternalEntryPointIterator();
        while (entries.hasNext()) {
            println("HEXENTRY " + entries.next().getOffset());
        }
        var args = getScriptArgs();
        if (args.length == 1 &&
            !new IntelHexExporter().export(new File(args[0]), currentProgram, null, monitor)) {
            throw new IllegalStateException("Installed Intel HEX exporter failed");
        }
    }
}
