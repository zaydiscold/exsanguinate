import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Symbol;

public class symmapDump extends GhidraScript {
    public void run() throws Exception {
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false)) {
            if (s.getName().startsWith("judge_"))
                println("SYMMAP " + Long.toHexString(s.getAddress().getOffset()) + " " + s.getName());
        }
    }
}
