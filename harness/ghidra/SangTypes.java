// Standalone reference reader for the primary Composite Data Types table.
import java.io.IOException;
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

public class SangTypes {
    private static void inspect(Path archive, Path raw) throws Exception {
        var item = new ItemDeserializer(archive.toFile());
        try (var output = Files.newOutputStream(raw)) {
            if (item.getLength() > 128L * 1024 * 1024) {
                throw new IOException("Fixture too large: " + archive);
            }
            item.saveItem(output, TaskMonitor.DUMMY);
        } finally {
            item.dispose();
        }
        var file = new LocalBufferFile(raw.toFile(), true);
        try {
            var handle = new DBHandle(file);
            try {
                var table = handle.getTable("Composite Data Types");
                if (table == null) {
                    throw new IOException("No composite table in " + archive);
                }
                var schema = table.getSchema();
                var fields = List.of(schema.getFieldNames());
                int name = fields.indexOf("Name");
                int union = fields.indexOf("Is Union");
                int length = fields.indexOf("Length");
                int count = fields.indexOf("Number Of Components");
                if (name < 0 || union < 0 || length < 0 || count < 0) {
                    throw new IOException("Unexpected schema in " + archive + ": " + fields);
                }
                var rows = new ArrayList<Map<String, Object>>();
                var records = table.iterator();
                while (records.hasNext()) {
                    var r = records.next();
                    rows.add(Map.of("name", r.getString(name),
                        "kind", r.getBooleanValue(union) ? "union" : "struct",
                        "size", r.getIntValue(length), "components", r.getIntValue(count)));
                }
                if (rows.size() != table.getRecordCount()) {
                    throw new IOException("Record count mismatch in " + archive);
                }
                System.out.println("SANG_TYPES " + new Gson().toJson(Map.of(
                    "schema", schema.getVersion(), "fields", fields, "rows", rows)));
            } finally {
                handle.close();
            }
        } finally {
            file.dispose();
        }
    }

    public static void main(String[] args) throws Exception {
        for (String arg : args) {
            Path raw = Files.createTempFile("sang-types-", ".db");
            try {
                inspect(Path.of(arg), raw);
            } finally {
                Files.deleteIfExists(raw);
            }
        }
    }
}
