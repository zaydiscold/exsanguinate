// Generate a saved trace without a target and read it back through Ghidra.
//@category Exsanguinate
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.Map;
import com.google.gson.GsonBuilder;
import db.DBHandle;
import db.buffers.LocalBufferFile;
import ghidra.app.script.GhidraScript;
import ghidra.framework.data.OpenMode;
import ghidra.framework.store.local.ItemDeserializer;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.util.DefaultLanguageService;
import ghidra.trace.database.DBTrace;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.target.TraceObject.ConflictResolution;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.trace.model.target.schema.XmlSchemaContext;
import ghidra.trace.model.thread.TraceThread;
import ghidra.trace.model.time.schedule.TraceSchedule;

public class SangTrace extends GhidraScript {
    private static final String SCHEMA = """
        <context>
          <schema name="Root"><interface name="EventScope"/><attribute name="Threads" schema="ThreadContainer"/></schema>
          <schema name="ThreadContainer" canonical="yes"><element schema="Worker"/></schema>
          <schema name="Worker"><interface name="Thread"/></schema>
        </context>
        """;

    private static final String NESTED = """
        <context>
          <schema name="Root">
            <interface name="EventScope"/>
            <attribute name="Processes" schema="Processes"/>
            <attribute name="Selected" schema="Worker"/>
            <attribute-alias from="_event_thread" to="Selected"/>
          </schema>
          <schema name="Processes" canonical="yes"><element schema="Process"/></schema>
          <schema name="Process"><attribute name="Tasks" schema="Tasks"/></schema>
          <schema name="Tasks" canonical="yes">
            <element index="other" schema="Other"/>
            <element schema="Worker"/>
          </schema>
          <schema name="Other"/>
          <schema name="Worker">
            <interface name="Thread"/>
            <attribute name="Caption" schema="STRING"/>
            <attribute-alias from="_display" to="Caption"/>
          </schema>
        </context>
        """;

    private void seed(Path packed, String kind) throws Exception {
        var language = DefaultLanguageService.getLanguageService()
            .getLanguage(new LanguageID("x86:LE:64:default"));
        var trace = new DBTrace("Offline sample", language.getDefaultCompilerSpec(), this);
        try {
            try (var tx = trace.openTransaction("Scripted events")) {
                if (kind.equals("sample")) {
                    events(trace);
                } else if (kind.equals("nested")) {
                    nested(trace);
                } else if (kind.equals("large")) {
                    var ctx = XmlSchemaContext.deserialize(SCHEMA);
                    trace.getObjectManager().createRootObject(ctx.getSchema(ctx.name("Root")));
                    var workers = new ArrayList<TraceThread>();
                    for (int i = 0; i < 512; i++) {
                        workers.add(trace.getThreadManager().addThread(
                            "Threads[" + i + "]", "worker " + i, Lifespan.nowOn(0)));
                    }
                    for (int i = 0; i < 4097; i++) {
                        var snap = trace.getTimeManager().createSnapshot("step " + i);
                        snap.setRealTime(1700000000000L + i);
                        snap.setEventThread(workers.get(i % workers.size()));
                        if (i == 100) {
                            snap.setDescription("wide ".repeat(8200));
                        }
                    }
                } else if (!kind.equals("empty")) {
                    throw new IllegalArgumentException(kind);
                }
            }
            trace.saveToPackedFile(packed.toFile(), monitor);
        } finally {
            trace.release(this);
        }
    }

    private void events(DBTrace trace) throws Exception {
        var ctx = XmlSchemaContext.deserialize(SCHEMA);
        trace.getObjectManager().createRootObject(ctx.getSchema(ctx.name("Root")));
        var threads = trace.getThreadManager();
        var main = threads.addThread("Threads[11]", "main", Lifespan.nowOn(0));
        var worker = threads.addThread("Threads[42]", "café & worker", Lifespan.nowOn(5));
        var time = trace.getTimeManager();
        var first = time.createSnapshot("start");
        first.setRealTime(1700000000000L);
        first.setEventThread(main);
        var second = time.getSnapshot(5, true);
        second.setDescription("work <tag> & \"quoted\"\nnext");
        second.setRealTime(1700000000123L);
        second.setEventThread(worker);
        second.setVersion(37);
        worker.setName(8, "renamed 🚀");
        var resumed = time.getSnapshot(8, true);
        resumed.setRealTime(1700000000456L);
        resumed.setDescription("resumed");
        trace.getObjectManager().getRootObject()
            .setValue(Lifespan.at(8), "_event_thread", worker.getObject());
        var last = time.getSnapshot(99, true);
        last.setDescription(null);
        last.setRealTime(1700000000789L);
        var scratch = time.getSnapshot(-3, true);
        scratch.setDescription("scratch");
        scratch.setSchedule(TraceSchedule.parse("5:3"));
        scratch.setRealTime(-17);
        scratch.setEventThread(worker);
    }

    private void nested(DBTrace trace) throws Exception {
        var ctx = XmlSchemaContext.deserialize(NESTED);
        trace.getObjectManager().createRootObject(ctx.getSchema(ctx.name("Root")));
        var root = trace.getObjectManager().getRootObject();
        var threads = trace.getThreadManager();
        var a = threads.addThread("Processes[1].Tasks[7]", "queue A", Lifespan.nowOn(0));
        var b = threads.addThread("Processes[2].Tasks[7]", "queue B", Lifespan.nowOn(0));
        threads.addThread("Processes[2].Tasks[8]", "idle", Lifespan.nowOn(0));
        // Neither unattached nor temporally disconnected objects belong in getAllThreads().
        trace.getObjectManager().createObject(KeyPath.parse("Processes[2].Tasks[9]"));
        var detached = threads.addThread("Processes[3].Tasks[7]", "detached", Lifespan.span(0, 3));
        var container = trace.getObjectManager().createObject(KeyPath.parse("Processes[3].Tasks"));
        container.remove(Lifespan.span(0, 3));
        container.insert(Lifespan.nowOn(4), ConflictResolution.DENY);
        root.setValue(Lifespan.span(1, 3), "_event_thread", a.getObject());
        a.setName(3, "queue A2");
        for (int i = 0; i <= 4; i++) {
            var snap = trace.getTimeManager().createSnapshot("tick " + i);
            snap.setRealTime(1700000001000L + i);
            if (i == 2) {
                snap.setEventThread(b);
            } else if (i == 4) {
                snap.setEventThread(detached);
            }
        }
    }

    private void read(Path packed, Path result) throws Exception {
        var raw = result.resolveSibling("reopen.db");
        var item = new ItemDeserializer(packed.toFile());
        try (var out = Files.newOutputStream(raw)) {
            item.saveItem(out, monitor);
        } finally {
            item.dispose();
        }
        var file = new LocalBufferFile(raw.toFile(), true);
        try {
            var handle = new DBHandle(file);
            var trace = new DBTrace(handle, OpenMode.IMMUTABLE, monitor, this);
            try {
                var threads = trace.getThreadManager().getAllThreads().stream()
                    .sorted(Comparator.comparingLong(TraceThread::getKey))
                    .map(t -> Map.of("key", t.getKey(), "path", t.getPath())).toList();
                var snaps = new ArrayList<Map<String,Object>>();
                for (var snap : trace.getTimeManager().getAllSnapshots()) {
                    var row = new LinkedHashMap<String,Object>();
                    row.put("snapshot", snap.getKey());
                    row.put("real_time_ms", snap.getRealTime());
                    row.put("schedule", snap.getScheduleString());
                    row.put("version", snap.getVersion());
                    row.put("description", snap.getDescription());
                    var thread = snap.getEventThread();
                    row.put("event_thread", thread == null ? null :
                        Map.of("key", thread.getKey(), "path", thread.getPath(),
                               "name", thread.getName(snap.getKey())));
                    snaps.add(row);
                }
                var gson = new GsonBuilder().serializeNulls().create();
                Files.writeString(result, gson.toJson(Map.of(
                    "name", trace.getName(), "threads", threads, "snapshots", snaps)));
            } finally {
                trace.release(this);
            }
        } finally {
            file.dispose();
            Files.deleteIfExists(raw);
        }
    }

    @Override
    public void run() throws Exception {
        var args = getScriptArgs();
        var directory = Path.of(args[0]);
        for (int i = 1; i < args.length; i++) {
            var kind = args[i];
            var packed = directory.resolve(kind + ".gzf");
            seed(packed, kind);
            read(packed, directory.resolve(kind + ".json"));
        }
        println("SANG_TRACE_READY");
    }
}
