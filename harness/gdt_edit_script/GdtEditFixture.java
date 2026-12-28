import com.google.gson.GsonBuilder;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import java.io.File;
import java.util.ArrayList;
import java.util.TreeMap;

/** Headless archive producer and independent, read-only DataTypeManager oracle. */
public class GdtEditFixture {
    private static final CategoryPath LAB = new CategoryPath("/lab/types");

    private static DataType add(FileDataTypeManager manager, DataType type) {
        return manager.addDataType(type, DataTypeConflictHandler.DEFAULT_HANDLER);
    }

    private static void create(File file) throws Exception {
        var manager = FileDataTypeManager.createFileArchive(file,
            new LanguageID("x86:LE:64:default"), new CompilerSpecID("gcc"));
        try {
            int tx = manager.startTransaction("Create synthetic type archive");
            try {
                // Make both data tables span multiple leaves.
                for (int i = 0; i < 300; ++i) {
                    var n = new StructureDataType(LAB, "Neighbor" + i, 0, manager);
                    n.setDescription("neighbor " + i);
                    n.add(ByteDataType.dataType, "code", "keep " + i);
                    add(manager, n);
                }
                var word = new UnionDataType(LAB, "Word", manager);
                word.add(UnsignedIntegerDataType.dataType, "integer", "first alternative");
                word.add(FloatDataType.dataType, "real", null);
                var value = add(manager, word);
                for (var path : new CategoryPath[] { LAB, new CategoryPath("/other") }) {
                    var item = new StructureDataType(path, "Sample", 0, manager);
                    item.setDescription("Sample record");
                    item.setPackingEnabled(true);
                    item.add(UnsignedCharDataType.dataType, "tag", "before");
                    item.add(value, "reading", "middle");
                    item.add(new PointerDataType(value, manager), "next", "after");
                    item.addBitField(UnsignedIntegerDataType.dataType, 3, "flags", null);
                    item.addBitField(UnsignedIntegerDataType.dataType, 0, null, null);
                    add(manager, item);
                }
                var gap = new StructureDataType("Gapped", 12);
                gap.replaceAtOffset(0, UnsignedCharDataType.dataType, 1, "first", null);
                gap.replaceAtOffset(8, UnsignedIntegerDataType.dataType, 4, null, null);
                add(manager, gap);
                var large = new StructureDataType(LAB, "Indirect", 0, manager);
                large.setDescription("D".repeat(6000));
                large.add(ByteDataType.dataType, "longNote", "C".repeat(6000));
                add(manager, large);
            } finally {
                manager.endTransaction(tx, true);
            }
            manager.save();
        } finally {
            manager.close();
        }
    }

    private record Field(int ordinal, int offset, int length, String name, String comment,
                         String type, long typeId, int bitOffset, int bitSize) {}
    private record Layout(long key, String uid, String kind, String description, int length,
                          int alignment, String packing, int count, ArrayList<Field> fields) {}

    private static void read(File file) throws Exception {
        var manager = FileDataTypeManager.openFileArchive(file, false);
        try {
            var types = new TreeMap<String, Layout>();
            var iterator = manager.getAllDataTypes();
            while (iterator.hasNext()) {
                if (!(iterator.next() instanceof Composite c)) continue;
                var fields = new ArrayList<Field>();
                for (var f : c.getDefinedComponents()) {
                    var type = f.getDataType();
                    var bit = type instanceof BitFieldDataType b ? b : null;
                    fields.add(new Field(f.getOrdinal(), f.getOffset(), f.getLength(),
                        f.getFieldName(), f.getComment(), type.getPathName(), manager.getID(type),
                        bit == null ? -1 : bit.getBitOffset(),
                        bit == null ? -1 : bit.getDeclaredBitSize()));
                }
                var layout = new Layout(manager.getID(c), c.getUniversalID().toString(),
                    c instanceof Union ? "union" : "struct", c.getDescription(), c.getLength(),
                    c.getAlignment(), c.getPackingType().toString(), c.getNumComponents(), fields);
                if (types.put(c.getPathName(), layout) != null) throw new AssertionError("duplicate");
            }
            var gson = new GsonBuilder().serializeNulls().create();
            System.out.println("GDT_LAYOUT " + gson.toJson(types));
        } finally {
            manager.close();
        }
    }

    public static void main(String[] args) throws Exception {
        Application.initializeApplication(new GhidraApplicationLayout(new File(args[0])),
            new HeadlessGhidraApplicationConfiguration());
        if (args[1].equals("create")) create(new File(args[2]));
        else if (!args[1].equals("read")) throw new IllegalArgumentException(args[1]);
        for (int i = 2; i < args.length; i++) read(new File(args[i]));
    }
}
