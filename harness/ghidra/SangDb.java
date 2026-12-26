// Standalone command-line oracle for packed archives. See harness/db_check.py.
import java.io.DataInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
import java.util.TreeMap;
import com.google.gson.Gson;
import db.DBHandle;
import db.Table;
import db.buffers.LocalBufferFile;
import ghidra.framework.store.local.ItemDeserializer;
import ghidra.util.task.TaskMonitor;

public class SangDb {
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
        var db = new TreeMap<String, Object>();
        // The public API omits the file ID, format version and original free-list head.
        try (var header = new DataInputStream(Files.newInputStream(raw))) {
            header.readLong();
            db.put("file_id", "0x%016x".formatted(header.readLong()));
            db.put("version", header.readInt());
            db.put("block_size", header.readInt());
            db.put("first_free", header.readInt());
        }
        var file = new LocalBufferFile(raw.toFile(), true);
        try {
            db.put("buffer_size", file.getBufferSize());
            db.put("buffer_count", file.getIndexCount());
            db.put("free_count", file.getFreeIndexes().length);
            var parameters = new TreeMap<String, Integer>();
            for (String name : file.getParameterNames()) {
                parameters.put(name, file.getParameter(name));
            }
            db.put("parameters", parameters);
            var tables = new ArrayList<Map<String, Object>>();
            var handle = new DBHandle(file);
            try {
                for (Table table : handle.getTables()) {
                    tables.add(Map.of("name", table.getName(), "records", table.getRecordCount()));
                }
            } finally {
                handle.close();
            }
            System.out.println("SANG_DB " + new Gson().toJson(Map.of("db", db, "tables", tables)));
        } finally {
            file.dispose();
        }
    }

    public static void main(String[] args) throws Exception {
        for (String path : args) {
            Path raw = Files.createTempFile("sang-db-", ".db");
            try {
                inspect(Path.of(path), raw);
            } finally {
                Files.deleteIfExists(raw);
            }
        }
    }
}
