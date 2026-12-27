// Read back imported C types from the Ghidra program database.
// @category Exsanguinate
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Composite;

public class CParseLayouts extends GhidraScript {
    public void run() throws Exception {
        var manager = currentProgram.getDataTypeManager();
        for (String path : getScriptArgs()) {
            var type = manager.getDataType(path);
            if (type == null) throw new IllegalStateException("Missing " + path);
            String name = type.getName();
            println("CP_LAYOUT " + name + " " + type.getLength());
            if (type instanceof ghidra.program.model.data.Enum values) {
                for (String key : values.getNames()) {
                    println("CP_ENUM " + name + " " + key + " " + values.getValue(key));
                }
            }
            if (type instanceof Composite record) {
                println("CP_ALIGNMENT " + name + " " + record.getAlignment() + " " +
                    record.isPackingEnabled());
                for (var field : record.getDefinedComponents()) {
                    if (field.getFieldName() == null) continue;
                    println("CP_FIELD " + name + " " + field.getFieldName() + " " +
                        field.getOffset() + " " + field.getLength());
                    var base = field.getDataType();
                    while (base instanceof Array || base instanceof Pointer) {
                        base = base instanceof Array a ? a.getDataType() : ((Pointer) base).getDataType();
                    }
                    if (base != null) {
                        println("CP_BASE " + name + " " + field.getFieldName() + " " + base.getPathName());
                    }
                }
            }
        }
    }
}
