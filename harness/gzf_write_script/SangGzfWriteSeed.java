// Add enough annotations to span several leaves and exercise indirect neighbors.
//@category Exsanguinate
import java.io.File;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;

public class SangGzfWriteSeed extends GhidraScript {
    @Override
    public void run() throws Exception {
        var p = currentProgram;
        var start = p.getMemory().getBlock("extra").getStart();
        var listing = p.getListing();
        for (int i = 0; i < 90; ++i) {
            var at = start.add(100 + i);
            listing.setComment(at, CommentType.POST, "row-" + i + "-" + "x".repeat(180));
        }
        listing.setComment(start.add(122), CommentType.REPEATABLE, "chained-" + "y".repeat(5100));
        p.getBookmarkManager().setBookmark(start.add(31), "Note", "Adjacent", "kept");
        p.getBookmarkManager().setBookmark(start.add(32), "Note", "Large", "z".repeat(5100));
        end(true);
        try {
            p.saveToPackedFile(new File(getScriptArgs()[0]), monitor);
        } finally {
            start();
        }
        println("GZF_DENSE_CREATED");
    }
}
