// Standalone Ghidra reference for the on-disk composite and component layouts.
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import com.google.gson.Gson;
import db.DBHandle;
import db.buffers.LocalBufferFile;
import ghidra.framework.store.local.ItemDeserializer;
import ghidra.util.task.TaskMonitor;

class HeaderReference {
    private static void inspect(Path archive, Path raw) throws Exception {
        var item = new ItemDeserializer(archive.toFile());
        try (var output = Files.newOutputStream(raw)) {
            if (item.getLength() > 128L * 1024 * 1024) {
                throw new IllegalArgumentException("Archive too large");
            }
            item.saveItem(output, TaskMonitor.DUMMY);
        } finally {
            item.dispose();
        }
        var file = new LocalBufferFile(raw.toFile(), true);
        try {
            var handle = new DBHandle(file);
            try {
                var composite = handle.getTable("Composite Data Types");
                var names = List.of(composite.getSchema().getFieldNames());
                var align = names.indexOf("Alignment");
                var types = new ArrayList<Object[]>();
                var rows = composite.iterator();
                while (rows.hasNext()) {
                    var r = rows.next();
                    types.add(new Object[] {r.getKey(), r.getString(names.indexOf("Name")),
                        r.getBooleanValue(names.indexOf("Is Union")) ? "union" : "struct",
                        r.getIntValue(names.indexOf("Length")), align < 0 ? -1 : r.getIntValue(align)});
                }
                var component = handle.getTable("Component Data Types");
                names = List.of(component.getSchema().getFieldNames());
                var fields = new ArrayList<Object[]>();
                rows = component.iterator();
                while (rows.hasNext()) {
                    var r = rows.next();
                    fields.add(new Object[] {r.getLongValue(names.indexOf("Parent")),
                        r.getIntValue(names.indexOf("Ordinal")), r.getString(names.indexOf("Field Name")),
                        r.getIntValue(names.indexOf("Offset")), r.getIntValue(names.indexOf("Component Size")),
                        r.getLongValue(names.indexOf("Data Type ID"))});
                }
                System.out.println("HEADER " + new Gson().toJson(Map.of("types", types, "fields", fields)));
            } finally {
                handle.close();
            }
        } finally {
            file.dispose();
        }
    }

    public static void main(String[] args) throws Exception {
        for (String name : args) {
            Path raw = Files.createTempFile("cheader-", ".db");
            try {
                inspect(Path.of(name), raw);
            } finally {
                Files.deleteIfExists(raw);
            }
        }
    }
}
