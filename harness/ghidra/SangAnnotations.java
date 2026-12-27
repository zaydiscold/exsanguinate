// Seed a synthetic program or verify a fresh XML import.
//@category Exsanguinate
import java.io.File;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.exporter.XmlExporter;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.SourceType;

public class SangAnnotations extends GhidraScript {
    private static final String TEXT = "A&B <tag> \"quoted\" 'single' café";
    private static final String CATEGORY = "one & two";
    private static final String LABEL = "label_A&B";

    private static void require(boolean condition, String field) {
        if (!condition) {
            throw new IllegalStateException("Round trip changed " + field);
        }
    }

    @Override
    public void run() throws Exception {
        var listing = currentProgram.getListing();
        var marks = currentProgram.getBookmarkManager();
        var types = CommentType.values();
        String[] args = getScriptArgs();
        boolean seed = args[0].equals("seed");
        boolean edited = args[0].equals("edited");
        require(seed || edited || args[0].equals("verify"), "script mode");
        for (int i = 0; i < types.length; i++) {
            String value = types[i] + " " + TEXT + "\nline two";
            if (edited && types[i] == CommentType.PRE) {
                value = "Blood & <edit> café";
            }
            if (seed) {
                listing.setComment(toAddr(i), types[i], value);
            }
            var addresses = listing.getCommentAddressIterator(types[i], currentProgram.getMemory(), true);
            require(addresses.hasNext() && addresses.next().equals(toAddr(i)) && !addresses.hasNext(),
                types[i] + " address");
            require(value.equals(listing.getComment(types[i], toAddr(i))), types[i] + " comment");
        }
        if (seed) {
            marks.setBookmark(toAddr(5), "Note", CATEGORY, TEXT);
            createLabel(toAddr(6), LABEL, true, SourceType.USER_DEFINED);
            if (!new XmlExporter().export(new File(args[1]), currentProgram, null, monitor)) {
                throw new IllegalStateException("XML export failed");
            }
            println("SANG_EXPORTED");
            return;
        }
        var memory = currentProgram.getMemory();
        byte[] bytes = new byte[16];
        require(memory.getNumAddresses() == 16 && memory.getBytes(toAddr(0), bytes) == 16 &&
            java.util.Arrays.equals(bytes, new byte[16]),
            "initialized memory");
        var mark = marks.getBookmark(toAddr(5), "Note", CATEGORY);
        require(marks.getBookmarkCount() == 1 && mark != null && (edited ? "check <this> & café" : TEXT).equals(mark.getComment()),
            "bookmark");
        var symbols = currentProgram.getSymbolTable();
        require(symbols.getNumSymbols() == 1, "symbol count");
        var symbol = symbols.getPrimarySymbol(toAddr(6));
        require(symbol != null && (edited ? "renamed_C&D" : LABEL).equals(symbol.getName()) && symbol.isGlobal() &&
            symbol.getSource() == SourceType.USER_DEFINED, "primary global label");
        println("SANG_VERIFIED");
    }
}
