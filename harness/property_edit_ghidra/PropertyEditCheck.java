// Synthetic fixture and independent checks against Ghidra's live property APIs.
//@category Exsanguinate
import java.io.File;
import java.util.Date;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.XmlExporter;

public class PropertyEditCheck extends GhidraScript {
    private static final String KEY = "Sample.caption";
    private static final String TEXT = "café <new> & \"quoted\"\nline 2";

    private static void check(boolean ok, String field) {
        if (!ok) throw new IllegalStateException("Unexpected " + field);
    }

    private void seed() throws Exception {
        var props = currentProgram.getUsrPropertyManager();
        var captions = props.createStringPropertyMap(KEY);
        captions.add(toAddr(0), "at zero");
        captions.add(toAddr(16), "unchanged");
        props.createVoidPropertyMap("flag").add(toAddr(16));
        props.createIntPropertyMap("count").add(toAddr(17), 42);
        props.createLongPropertyMap("wide").add(toAddr(18), 0x20000000000001L);
        var opts = currentProgram.getOptions("Sample");
        opts.setString("caption", "global text");
        opts.setBoolean("enabled", true);
        opts.setInt("nested.limit", -34);
        opts.setLong("large", 987654321L);
        opts.setDate("time", new Date(1000L));
        opts.setDouble("ratio", 1.25);
        currentProgram.getBookmarkManager().setBookmark(toAddr(4), "Note", "tag", "unchanged");
    }

    private void verify(boolean edited) throws Exception {
        var props = currentProgram.getUsrPropertyManager();
        var captions = props.getStringPropertyMap(KEY);
        check((edited ? TEXT : "at zero").equals(captions.getString(toAddr(0))), "address zero");
        check("unchanged".equals(captions.getString(toAddr(16))), "second address");
        check(props.getVoidPropertyMap("flag").hasProperty(toAddr(16)), "void flag");
        check(props.getIntPropertyMap("count").getInt(toAddr(17)) ==
            (edited ? Integer.MIN_VALUE : 42), "int");
        check(props.getLongPropertyMap("wide").getLong(toAddr(18)) ==
            (edited ? Long.MIN_VALUE : 0x20000000000001L), "long");
        var opts = currentProgram.getOptions("Sample");
        check((edited ? "edited option" : "global text").equals(opts.getString("caption", null)), "option");
        check(opts.getBoolean("enabled", edited) == !edited, "boolean");
        check(opts.getInt("nested.limit", 0) == (edited ? Integer.MAX_VALUE : -34), "nested option");
        check(opts.getLong("large", 0) == (edited ? Long.MAX_VALUE : 987654321L), "long option");
        check(opts.getDate("time", null).getTime() == (edited ? 1700000000123L : 1000L), "date");
        check(opts.getDouble("ratio", 0) == 1.25, "read-only double");
        check("unchanged".equals(currentProgram.getBookmarkManager()
            .getBookmark(toAddr(4), "Note", "tag").getComment()), "bookmark");
        byte[] sample = getBytes(toAddr(0), 64);
        for (int i = 0; i < sample.length; i++) check(sample[i] == i, "bytes");
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if ("seed".equals(args[0])) {
            seed();
            verify(false);
            check(new XmlExporter().export(new File(args[1]), currentProgram, null, monitor), "export");
        } else {
            verify("edited".equals(args[0]));
        }
        println("PROPERTY_OK " + args[0]);
    }
}
