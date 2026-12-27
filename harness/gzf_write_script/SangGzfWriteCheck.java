// Inspect a newly packed synthetic program through Ghidra's public APIs.
//@category Exsanguinate
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;

public class SangGzfWriteCheck extends GhidraScript {
    private static String text(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public void run() throws Exception {
        var p = currentProgram;
        var base = p.getImageBase();
        var memory = p.getMemory();
        var initialized = new byte[64];
        if (memory.getBytes(base, initialized) != initialized.length ||
                memory.getBlock("extra").isInitialized()) {
            throw new AssertionError("Unexpected memory layout");
        }
        try (var out = new PrintWriter(getScriptArgs()[0], StandardCharsets.UTF_8)) {
            out.println("memory\t" + Base64.getEncoder().encodeToString(initialized));
            var listing = p.getListing();
            for (var type : CommentType.values()) {
                var addresses = listing.getCommentAddressIterator(type, memory, true);
                while (addresses.hasNext()) {
                    var at = addresses.next();
                    out.printf("comment\t0x%s\t%s\t%s%n", Long.toHexString(at.getOffset()),
                        type.name(), text(listing.getComment(type, at)));
                }
            }
            var marks = p.getBookmarkManager().getBookmarksIterator();
            while (marks.hasNext()) {
                var mark = marks.next();
                out.printf("bookmark\t0x%s\t%s\t%s\t%s%n", Long.toHexString(mark.getAddress().getOffset()),
                    text(mark.getTypeString()), text(mark.getCategory()), text(mark.getComment()));
            }
        }
        println("GZF_EDITS_READ");
    }
}
