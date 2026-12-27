// Export C for the local unsigned scalar fixture only.
//@category Exsanguinate
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import java.nio.file.Files;
import java.nio.file.Path;

public class SangScalars extends GhidraScript {
    @Override
    public void run() throws Exception {
        Path dest = Path.of(getScriptArgs()[0]);
        DecompInterface decomp = new DecompInterface();
        int count = 0;
        try {
            if (!decomp.openProgram(currentProgram)) {
                throw new IllegalStateException(decomp.getLastMessage());
            }
            for (var fn : currentProgram.getFunctionManager().getFunctions(true)) {
                String name = fn.getName().replaceFirst("^_", "");
                if (!name.matches("demo_[a-z]+")) continue;
                var result = decomp.decompileFunction(fn, 15, monitor);
                if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
                    Files.writeString(dest.resolve(name + ".c"), result.getDecompiledFunction().getC());
                    count++;
                }
            }
        } finally {
            decomp.dispose();
        }
        println("SANG_SCALARS " + count);
    }
}
