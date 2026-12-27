// Export entry points only, avoiding ambiguity with the bundled ListFunctions script.
//@category Exsanguinate
import ghidra.app.script.GhidraScript;
import java.io.PrintWriter;
import java.io.File;

public class SangFunctionStarts extends GhidraScript {
    @Override
    public void run() throws Exception {
        try (var out = new PrintWriter(new File(getScriptArgs()[0]))) {
            for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
                out.println(Long.toHexString(f.getEntryPoint().getOffset()));
            }
        }
    }
}
