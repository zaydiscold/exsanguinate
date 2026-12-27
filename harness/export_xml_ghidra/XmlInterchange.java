// Compare a small hand-authored data set before and after a fresh Ghidra XML import.
//@category Exsanguinate
import java.io.File;
import java.util.Arrays;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.XmlExporter;
import ghidra.docking.settings.FormatSettingsDefinition;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class XmlInterchange extends GhidraScript {
    private static final String TEXT = "café <note> & \"quoted\"";
    private static final CategoryPath PATH = new CategoryPath("/Sample");
    private static final long LARGE = 0x123456789abcdefL;

    private static void check(boolean valid, String field) {
        if (!valid) throw new IllegalStateException("Unexpected " + field);
    }

    private void seed() throws Exception {
        var listing = currentProgram.getListing();
        var marks = currentProgram.getBookmarkManager();
        for (var kind : CommentType.values()) {
            listing.setComment(toAddr(1), kind, kind + " " + TEXT + "\nline 2");
        }
        marks.setBookmark(toAddr(2), "Note", "", TEXT);
        marks.setBookmark(toAddr(2), "Note", "second", "same address");
        marks.setBookmark(toAddr(2), "Warning", "second", "different type");
        createLabel(toAddr(3), "sample_label", true, SourceType.USER_DEFINED);

        var props = currentProgram.getUsrPropertyManager();
        props.createVoidPropertyMap("flag").add(toAddr(4));
        props.createStringPropertyMap("caption").add(toAddr(4), TEXT);
        props.createIntPropertyMap("count").add(toAddr(4), -37);
        props.createLongPropertyMap("large").add(toAddr(5), LARGE);
        var options = currentProgram.getOptions("Sample");
        options.setString("value", TEXT);
        options.setBoolean("enabled", true);
        options.setDouble("ratio", 1.25);

        var manager = currentProgram.getDataTypeManager();
        var mode = new EnumDataType(PATH, "Mode", 1);
        mode.add("OFF", 0, "rest");
        mode.add("ON", 1, TEXT);
        var packet = new StructureDataType(PATH, "Packet", 0);
        packet.setDescription(TEXT);
        packet.add(mode, "mode", "first");
        packet.add(ByteDataType.dataType, "count", TEXT);
        createData(toAddr(16), packet);
        var payload = new UnionDataType(PATH, "Payload");
        payload.add(WordDataType.dataType, "word", "two bytes");
        payload.add(ByteDataType.dataType, "low", "first byte");
        createData(toAddr(20), payload);
        createData(toAddr(24), new TypedefDataType(PATH, "SampleCount", WordDataType.dataType));
        var functionType = new FunctionDefinitionDataType(PATH, "Choose");
        functionType.setReturnType(ByteDataType.dataType);
        functionType.setArguments(new ParameterDefinition[] {
            new ParameterDefinitionImpl("index", WordDataType.dataType, TEXT)
        });
        manager.addDataType(functionType, null);
        var scalar = createDWord(toAddr(28));
        FormatSettingsDefinition.DEF.setChoice(scalar, FormatSettingsDefinition.DECIMAL);
        createAsciiString(toAddr(32));
        currentProgram.getReferenceManager().addMemoryReference(toAddr(24), toAddr(32), RefType.DATA,
            SourceType.USER_DEFINED, 0);
        currentProgram.getEquateTable().createEquate("SampleZero", 0).addReference(toAddr(28), 0);
        var entry = toAddr(64);
        currentProgram.getSymbolTable().addExternalEntryPoint(entry);
        var f = currentProgram.getFunctionManager().createFunction("example", entry,
            new AddressSet(entry, entry), SourceType.USER_DEFINED);
        f.setComment("regular " + TEXT);
        f.setRepeatableComment("repeat " + TEXT);
        f.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
    }

    private void verify() throws Exception {
        var listing = currentProgram.getListing();
        var marks = currentProgram.getBookmarkManager();
        for (var kind : CommentType.values()) {
            check((kind + " " + TEXT + "\nline 2").equals(listing.getComment(kind, toAddr(1))), kind.name());
        }
        check(marks.getBookmarkCount() == 3, "bookmark count");
        check(TEXT.equals(marks.getBookmark(toAddr(2), "Note", "").getComment()), "note");
        check("same address".equals(marks.getBookmark(toAddr(2), "Note", "second").getComment()), "category");
        check("different type".equals(marks.getBookmark(toAddr(2), "Warning", "second").getComment()), "type");
        check("sample_label".equals(currentProgram.getSymbolTable().getPrimarySymbol(toAddr(3)).getName()), "label");
        var props = currentProgram.getUsrPropertyManager();
        check(props.getVoidPropertyMap("flag").hasProperty(toAddr(4)), "void property");
        check(TEXT.equals(props.getStringPropertyMap("caption").getString(toAddr(4))), "string property");
        check(props.getIntPropertyMap("count").getInt(toAddr(4)) == -37, "int property");
        check(props.getLongPropertyMap("large").getLong(toAddr(5)) == LARGE, "long property");
        var options = currentProgram.getOptions("Sample");
        check(TEXT.equals(options.getString("value", "")), "string option");
        check(options.getBoolean("enabled", false), "bool option");
        check(options.getDouble("ratio", 0) == 1.25, "double option");

        var manager = currentProgram.getDataTypeManager();
        var packet = (Structure) manager.getDataType(PATH, "Packet");
        check(packet.getLength() == 2 && TEXT.equals(packet.getDescription()), "struct");
        check("mode".equals(packet.getComponent(0).getFieldName()) &&
            TEXT.equals(packet.getComponent(1).getComment()), "struct members");
        var mode = (ghidra.program.model.data.Enum) packet.getComponent(0).getDataType();
        check(mode.getValue("ON") == 1 && mode.getValue("OFF") == 0, "enum");
        check(((Union)manager.getDataType(PATH, "Payload")).getNumComponents() == 2, "union");
        check(manager.getDataType(PATH, "SampleCount") instanceof TypeDef, "typedef");
        var fn = (FunctionDefinition) manager.getDataType(PATH, "Choose");
        check(fn.getArguments().length == 1 && fn.getReturnType().getLength() == 1, "function type");
        for (var name : new String[]{"Packet", "Payload", "SampleCount"}) {
            int address = name.equals("Packet") ? 16 : name.equals("Payload") ? 20 : 24;
            check(name.equals(getDataAt(toAddr(address)).getDataType().getName()), "data " + name);
        }
        check(FormatSettingsDefinition.DEF.getFormat(getDataAt(toAddr(28))) ==
            FormatSettingsDefinition.DECIMAL, "display format");
        check("hello".equals(getDataAt(toAddr(32)).getValue()), "defined string");
        var reference = currentProgram.getReferenceManager().getReference(toAddr(24), toAddr(32), 0);
        check(reference != null && reference.getSource() == SourceType.USER_DEFINED && reference.isPrimary(),
            "primary data reference");
        var equate = currentProgram.getEquateTable().getEquate("SampleZero");
        check(equate != null && equate.getValue() == 0 && equate.getReferences().length == 1 &&
            equate.getReferences()[0].getAddress().equals(toAddr(28)), "equate reference");
        check(currentProgram.getSymbolTable().isExternalEntryPoint(toAddr(64)), "entry point");
        var f = getFunctionAt(toAddr(64));
        check("example".equals(f.getName()) && f.getReturnType().getLength() == 4, "function");
        check(("regular " + TEXT).equals(f.getComment()) &&
            ("repeat " + TEXT).equals(f.getRepeatableComment()), "function comments");
        byte[] expected = new byte[128];
        System.arraycopy("hello".getBytes(java.nio.charset.StandardCharsets.US_ASCII), 0, expected, 32, 5);
        check(Arrays.equals(getBytes(toAddr(0), 128), expected), "bytes");
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args[0].equals("seed")) {
            seed();
            verify();
            check(new XmlExporter().export(new File(args[1]), currentProgram, null, monitor), "XML export");
            println("XML_SEEDED");
        } else {
            verify();
            println("XML_VERIFIED");
        }
    }
}
