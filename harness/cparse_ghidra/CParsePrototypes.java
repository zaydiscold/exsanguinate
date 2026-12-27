// Check the signatures read by Ghidra's XML loader and its C parser.
// @category Exsanguinate
import ghidra.app.script.GhidraScript;
import ghidra.app.util.cparser.C.CParser;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;

public class CParsePrototypes extends GhidraScript {
    private String shape(DataType type) {
        int width = type.getLength();
        int pointers = 0;
        while (type instanceof Pointer pointer) {
            type = pointer.getDataType();
            pointers++;
        }
        return width + " " + pointers + " " + (type == null ? "unknown" : type.getName());
    }

    private void describe(FunctionDefinition fn) {
        String name = fn.getName();
        println("CP_RETURN " + name + " " + fn.hasVarArgs() + " " + shape(fn.getReturnType()));
        var args = fn.getArguments();
        for (int i = 0; i < args.length; i++) {
            var param = args[i].getName();
            if (param == null || param.isEmpty()) param = "-";
            println("CP_ARG " + name + " " + i + " " + param + " " + shape(args[i].getDataType()));
        }
    }

    public void run() throws Exception {
        var manager = currentProgram.getDataTypeManager();
        for (String name : getScriptArgs()) {
            var type = manager.getDataType("/functions/" + name);
            if (!(type instanceof FunctionDefinition fn)) throw new IllegalStateException("Missing " + name);
            describe(fn);
        }
        // PROGRAM XML cannot encode a variadic flag. Compare the fixture's
        // variadic declaration against the native Ghidra C parser directly.
        if (manager.getDataType("/functions/trace_values") != null) {
            throw new IllegalStateException("Unexpected fixed declaration for trace_values");
        }
        var variadic = new CParser(manager).parse("void trace_values(const char *format, ...);");
        if (!(variadic instanceof FunctionDefinition fn)) {
            throw new IllegalStateException("C parser did not return a function");
        }
        describe(fn);
    }
}
