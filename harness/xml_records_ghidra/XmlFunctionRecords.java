// Verify typed function records across fresh Ghidra PROGRAM XML imports.
//@category Exsanguinate
import java.io.File;
import java.math.BigInteger;
import java.util.Arrays;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.XmlExporter;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.symbol.SourceType;

public class XmlFunctionRecords extends GhidraScript {
    private static final CategoryPath TYPES = new CategoryPath("/Fixture");
    private static final String NOTE = "café <field> & \"note\"";
    private static final BigInteger WIDE = new BigInteger("fedcba98765432100123456789abcdef", 16);

    private static void require(boolean condition, String field) {
        if (!condition) throw new IllegalStateException("Unexpected " + field);
    }

    private Function create(String name, long entry, long end) throws Exception {
        require(disassemble(toAddr(entry)), "disassembly of " + name);
        return currentProgram.getFunctionManager().createFunction(name, toAddr(entry),
            new AddressSet(toAddr(entry), toAddr(end)), SourceType.USER_DEFINED);
    }

    private void seed() throws Exception {
        var types = currentProgram.getDataTypeManager();
        var code = types.addDataType(new TypedefDataType(TYPES, "ResultCode", WordDataType.dataType), null);
        var packet = new StructureDataType(TYPES, "Packet", 0);
        packet.add(WordDataType.dataType, "first", NOTE);
        packet.add(WordDataType.dataType, "second", null);
        var packetType = types.addDataType(packet, null);

        var storage = create("storage_sample", 0, 5);
        var reg = new ParameterImpl("item", IntegerDataType.dataType, currentProgram.getRegister("ECX"),
            currentProgram);
        reg.setComment(NOTE);
        var arg = new ParameterImpl("count", IntegerDataType.dataType, 4, currentProgram);
        arg.setComment("stack argument");
        storage.replaceParameters(Function.FunctionUpdateType.CUSTOM_STORAGE, true, SourceType.USER_DEFINED,
            reg, arg);
        storage.setReturnType(code, SourceType.USER_DEFINED);
        var local = new LocalVariableImpl("scratch", packetType, -8, currentProgram);
        local.setComment(NOTE);
        storage.addLocalVariable(local, SourceType.USER_DEFINED);
        storage.setComment("function " + NOTE);
        storage.setSignatureSource(SourceType.DEFAULT);

        var signature = create("signature_sample", 16, 16);
        signature.replaceParameters(Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true,
            SourceType.USER_DEFINED, new ParameterImpl("input", IntegerDataType.dataType, currentProgram));
        signature.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);

        var context = currentProgram.getProgramContext();
        context.setValue(currentProgram.getRegister("XMM0"), toAddr(32), toAddr(35), WIDE);
    }

    private void verify(boolean edited) throws Exception {
        var storage = getFunctionAt(toAddr(0));
        require(storage != null && storage.getName().equals("storage_sample"), "function name");
        require(storage.getBody().getNumAddresses() == 6, "function body");
        require(storage.hasCustomVariableStorage(), "custom storage");
        checkType(storage.getReturnType(), "ResultCode", 2);
        require(storage.getComment().equals("function " + NOTE), "function comment");
        var parameters = storage.getParameters();
        require(parameters.length == 2, "parameter count");
        require(parameters[0].getName().equals("item") && parameters[0].getRegister().getName().equals("ECX")
            && NOTE.equals(parameters[0].getComment()), "register parameter");
        require(parameters[1].getName().equals("count") && parameters[1].getStackOffset() == 4
            && "stack argument".equals(parameters[1].getComment()), "stack parameter");
        var local = Arrays.stream(storage.getLocalVariables())
            .filter(v -> v.getName().equals(edited ? "edited_scratch" : "scratch")).findFirst().orElseThrow();
        require(local.getStackOffset() == -8 && local.getComment().equals(edited ? "edited " + NOTE : NOTE),
            "typed stack local");
        checkType(local.getDataType(), "Packet", 4);

        var signature = getFunctionAt(toAddr(16));
        require(signature != null && signature.getName().equals("signature_sample")
            && signature.getReturnType().getLength() == 4, "parsed signature");
        require(signature.getParameterCount() == 1 && signature.getParameter(0).getName().equals("input"),
            "signature parameter");
        var context = currentProgram.getProgramContext();
        var register = currentProgram.getRegister("XMM0");
        require(WIDE.equals(context.getValue(register, toAddr(32), false))
            && WIDE.equals(context.getValue(register, toAddr(35), false))
            && context.getValue(register, toAddr(36), false) == null, "128-bit register context range");
    }

    private void checkType(DataType type, String name, int length) {
        require(type.getName().equals(name) && type.getCategoryPath().equals(TYPES)
            && type.getLength() == length, "type " + name);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args[0].equals("seed")) {
            seed();
            verify(false);
            require(new XmlExporter().export(new File(args[1]), currentProgram, null, monitor), "export");
            println("XML_FUNCTIONS_SEEDED");
        } else {
            verify(args[0].equals("edited"));
            println("XML_FUNCTIONS_VERIFIED");
        }
    }
}
